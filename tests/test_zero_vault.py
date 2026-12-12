"""Comprehensive unittest suite for ZeroVault.

Covers:
1. Client-side authenticated encryption (scrypt + AES-256-GCM / OpenSSL AES-256-CBC-HMAC-SHA256)
   including wrong-passphrase, ciphertext/tag/IV/salt bit-flip, truncated envelope,
   and cross-environment AAD swap rejection.
2. .env parser and roundtrip-safe serializer (comments, quotes, multiline, empty values).
3. SHA-256 hash-chained audit log integrity verification and SQLite tamper/deletion detection.
4. End-to-end live HTTP Vault server + RBAC enforcement + zero-knowledge DB verification
   + CLI push-env / pull-env / encrypt / decrypt / verify-audit flows.
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from zero_vault.audit import AuditChain, GENESIS_HASH
from zero_vault.cli import main as cli_main
from zero_vault.crypto import (
    DecryptionError,
    EncryptedEnvelope,
    HAS_CRYPTOGRAPHY,
    VaultCrypto,
    build_secret_aad,
    format_dotenv,
    parse_dotenv,
)
from zero_vault.server import create_server
from zero_vault.storage import hash_token


def _flip_b64_bit(encoded: str, byte_index: int = 0) -> str:
    raw = bytearray(base64.b64decode(encoded))
    raw[byte_index % len(raw)] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def _http_json(
    url: str,
    *,
    method: str = "GET",
    token: str | None = None,
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    headers = {"Accept": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    data: bytes | None = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode("utf-8", errors="replace")
        finally:
            exc.close()
        return exc.code, json.loads(raw) if raw else {}


class TestVaultCrypto(unittest.TestCase):
    """Client-side zero-knowledge encryption and tamper-detection tests."""

    def setUp(self) -> None:
        self.crypto = VaultCrypto()
        self.passphrase = "correct-horse-battery-staple-!9"
        self.aad = build_secret_aad("payments", "prod", "STRIPE_SECRET_KEY")

    def test_roundtrip_text_empty_unicode_and_large_payload(self) -> None:
        samples = [
            "sk_live_51N9xYzSuperSecretKey",
            "",
            "p@ssw0rd with spaces, quotes '\" and unicode: \u2603 \u03c0 \U0001f512",
            "line1\nline2\nline3\tindented",
            "A" * 16384,
        ]
        for sample in samples:
            with self.subTest(sample_len=len(sample)):
                env = self.crypto.encrypt(sample, self.passphrase, aad=self.aad)
                restored = self.crypto.decrypt_text(env, self.passphrase, aad=self.aad)
                self.assertEqual(restored, sample)

    def test_semantic_security_fresh_salt_and_nonce(self) -> None:
        env1 = self.crypto.encrypt("same-secret", self.passphrase, aad=self.aad)
        env2 = self.crypto.encrypt("same-secret", self.passphrase, aad=self.aad)
        self.assertNotEqual(env1.salt, env2.salt)
        self.assertNotEqual(env1.nonce, env2.nonce)
        self.assertNotEqual(env1.ciphertext, env2.ciphertext)

    def test_wrong_passphrase_rejected(self) -> None:
        env = self.crypto.encrypt("top-secret-value", self.passphrase, aad=self.aad)
        with self.assertRaises(DecryptionError):
            self.crypto.decrypt_text(env, "wrong-passphrase", aad=self.aad)

    def test_ciphertext_bit_flip_rejected(self) -> None:
        env = self.crypto.encrypt("integrity-protected-payload", self.passphrase, aad=self.aad)
        tampered = env.to_dict()
        tampered["ciphertext"] = _flip_b64_bit(tampered["ciphertext"], byte_index=3)
        with self.assertRaises(DecryptionError):
            self.crypto.decrypt(tampered, self.passphrase, aad=self.aad)

    def test_tag_iv_and_salt_bit_flips_rejected(self) -> None:
        env = self.crypto.encrypt("authenticated-header-test", self.passphrase, aad=self.aad)
        for field in ("tag", "nonce", "salt"):
            with self.subTest(tampered_field=field):
                tampered = env.to_dict()
                tampered[field] = _flip_b64_bit(tampered[field], byte_index=0)
                with self.assertRaises(DecryptionError):
                    self.crypto.decrypt(tampered, self.passphrase, aad=self.aad)

    def test_aad_cross_environment_and_key_swap_rejected(self) -> None:
        dev_aad = build_secret_aad("payments", "dev", "DATABASE_URL")
        prod_aad = build_secret_aad("payments", "prod", "DATABASE_URL")
        other_key_aad = build_secret_aad("payments", "dev", "OTHER_URL")

        env = self.crypto.encrypt("postgres://dev-host/db", self.passphrase, aad=dev_aad)

        # Valid under original AAD
        self.assertEqual(
            self.crypto.decrypt_text(env, self.passphrase, aad=dev_aad),
            "postgres://dev-host/db",
        )
        # Rejected if swapped into prod or another key
        with self.assertRaises(DecryptionError):
            self.crypto.decrypt_text(env, self.passphrase, aad=prod_aad)
        with self.assertRaises(DecryptionError):
            self.crypto.decrypt_text(env, self.passphrase, aad=other_key_aad)

    def test_truncated_and_malformed_envelopes_rejected(self) -> None:
        env = self.crypto.encrypt("secret", self.passphrase, aad=self.aad)

        # Missing required key
        missing_tag = env.to_dict()
        del missing_tag["tag"]
        with self.assertRaises(DecryptionError):
            self.crypto.decrypt(missing_tag, self.passphrase, aad=self.aad)

        # Truncated ciphertext bytes
        trunc = env.to_dict()
        raw_ct = base64.b64decode(trunc["ciphertext"])
        trunc["ciphertext"] = base64.b64encode(raw_ct[: max(1, len(raw_ct) // 2)]).decode("ascii")
        with self.assertRaises(DecryptionError):
            self.crypto.decrypt(trunc, self.passphrase, aad=self.aad)

        # Malformed JSON
        with self.assertRaises(DecryptionError):
            self.crypto.decrypt("{not-valid-json", self.passphrase, aad=self.aad)

    def test_envelope_json_roundtrip(self) -> None:
        env = self.crypto.encrypt("json-roundtrip-secret", self.passphrase, aad=self.aad)
        serialized = env.to_json()
        parsed = EncryptedEnvelope.from_json(serialized)
        self.assertEqual(parsed, env)
        self.assertEqual(
            self.crypto.decrypt_text(serialized, self.passphrase, aad=self.aad),
            "json-roundtrip-secret",
        )

    def test_backend_selection_and_openssl_compatibility(self) -> None:
        ossl = VaultCrypto(backend="openssl")
        env_ossl = ossl.encrypt("dual-backend-secret", self.passphrase, aad=self.aad)
        self.assertEqual(env_ossl.alg, "AES-256-CBC-HMAC-SHA256")
        self.assertEqual(
            self.crypto.decrypt_text(env_ossl, self.passphrase, aad=self.aad),
            "dual-backend-secret",
        )

        if HAS_CRYPTOGRAPHY:
            gcm = VaultCrypto(backend="aesgcm")
            env_gcm = gcm.encrypt("dual-backend-secret", self.passphrase, aad=self.aad)
            self.assertEqual(env_gcm.alg, "AES-256-GCM")
            self.assertEqual(
                gcm.decrypt_text(env_gcm, self.passphrase, aad=self.aad),
                "dual-backend-secret",
            )


class TestDotenv(unittest.TestCase):
    """Tests for .env parsing and roundtrip-safe serialization."""

    def test_parse_comments_quotes_multiline_and_empty(self) -> None:
        raw = """
# Leading comment
   # Indented comment

APP_ENV=production
export API_URL=https://api.quards.io/v1 # inline comment
EMPTY_BARE=
EMPTY_QUOTED=""
SINGLE_LITERAL='literal\\n$NOT_EXPANDED # not a comment'
DOUBLE_ESCAPED="hello\\nworld\\t\\"quoted\\"\\\\end"
MULTILINE_KEY="-----BEGIN KEY-----
abc123
def456
-----END KEY-----"
MULTILINE_SINGLE='line A
line B'
"""
        parsed = parse_dotenv(raw)
        self.assertEqual(parsed["APP_ENV"], "production")
        self.assertEqual(parsed["API_URL"], "https://api.quards.io/v1")
        self.assertEqual(parsed["EMPTY_BARE"], "")
        self.assertEqual(parsed["EMPTY_QUOTED"], "")
        self.assertEqual(parsed["SINGLE_LITERAL"], "literal\\n$NOT_EXPANDED # not a comment")
        self.assertEqual(parsed["DOUBLE_ESCAPED"], 'hello\nworld\t"quoted"\\end')
        self.assertEqual(
            parsed["MULTILINE_KEY"],
            "-----BEGIN KEY-----\nabc123\ndef456\n-----END KEY-----",
        )
        self.assertEqual(parsed["MULTILINE_SINGLE"], "line A\nline B")

    def test_format_and_parse_roundtrip_edge_cases(self) -> None:
        original = {
            "SIMPLE": "value_123",
            "EMPTY": "",
            "WITH_SPACES": "  padded secret  ",
            "WITH_HASH": "token#not-a-comment",
            "WITH_QUOTES": 'say "hello" \\ world',
            "MULTILINE": "first line\nsecond line\nthird\tline",
            "EQUALS_SIGN": "a=b=c==",
        }
        serialized = format_dotenv(original, header="Generated test .env")
        reparsed = parse_dotenv(serialized)
        self.assertEqual(reparsed, original)


class TestAuditChain(unittest.TestCase):
    """Tests for SHA-256 hash-chained audit ledger and tamper detection."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "audit.db"
        self.conn = sqlite3.connect(self.db_path)
        self.chain = AuditChain(self.conn)

    def tearDown(self) -> None:
        self.conn.close()
        self.tmpdir.cleanup()

    def _populate(self, count: int = 6) -> None:
        for i in range(1, count + 1):
            self.chain.append(
                actor=f"tok_{i}:svc",
                action="secret.put",
                resource=f"app/prod/KEY_{i}",
                meta={"version": i},
            )

    def test_valid_chain_links_from_genesis(self) -> None:
        self._populate(5)
        entries = self.chain.list_entries()
        self.assertEqual(len(entries), 5)
        self.assertEqual(entries[0].prev_hash, GENESIS_HASH)
        for idx in range(1, len(entries)):
            self.assertEqual(entries[idx].prev_hash, entries[idx - 1].entry_hash)

        res = self.chain.verify_chain()
        self.assertTrue(res.valid)
        self.assertEqual(res.checked_entries, 5)
        self.assertEqual(res.head_hash, entries[-1].entry_hash)
        self.assertIsNone(res.first_invalid_seq)

    def test_detects_tampered_historical_row_exact_seq(self) -> None:
        self._populate(6)
        # Attacker secretly alters seq 3 in SQLite to hide an access
        self.conn.execute(
            "UPDATE audit_log SET action = 'secret.get', actor = 'harmless' WHERE seq = 3"
        )
        self.conn.commit()

        res = self.chain.verify_chain()
        self.assertFalse(res.valid)
        self.assertEqual(res.first_invalid_seq, 3)
        self.assertEqual(res.checked_entries, 2)
        self.assertIn("seq 3", res.reason or "")

    def test_detects_deleted_historical_row_exact_seq(self) -> None:
        self._populate(6)
        # Attacker deletes seq 2 directly in SQLite
        self.conn.execute("DELETE FROM audit_log WHERE seq = 2")
        self.conn.commit()

        res = self.chain.verify_chain()
        self.assertFalse(res.valid)
        self.assertEqual(res.first_invalid_seq, 2)
        self.assertIn("deleted", (res.reason or "").lower())

    def test_detects_broken_prev_hash_link(self) -> None:
        self._populate(4)
        self.conn.execute(
            "UPDATE audit_log SET prev_hash = ? WHERE seq = 4",
            ("f" * 64,),
        )
        self.conn.commit()

        res = self.chain.verify_chain()
        self.assertFalse(res.valid)
        self.assertEqual(res.first_invalid_seq, 4)
        self.assertIn("prev_hash", res.reason or "")


class TestVaultServerEndToEnd(unittest.TestCase):
    """End-to-end tests against a live multi-threaded ZeroVault HTTP server."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)
        self.db_path = self.tmp / "vault.db"
        self.server, admin_token = create_server(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            quiet=True,
        )
        assert admin_token is not None
        self.admin_token = admin_token
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()
        self.tmpdir.cleanup()

    def test_full_zero_knowledge_rbac_cli_and_audit_flow(self) -> None:
        # 1. Health check works without authentication
        status, health = _http_json(f"{self.base_url}/health")
        self.assertEqual(status, 200)
        self.assertEqual(health["status"], "ok")

        # 2. Unauthenticated and invalid tokens get 401
        status, _ = _http_json(f"{self.base_url}/v1/secrets/payments/dev")
        self.assertEqual(status, 401)
        status, _ = _http_json(
            f"{self.base_url}/v1/secrets/payments/dev",
            token="zv_bogus_invalid_token_1234567890",
        )
        self.assertEqual(status, 401)

        # 3. Admin mints scoped dev:read and dev:write tokens
        status, dev_read_resp = _http_json(
            f"{self.base_url}/v1/tokens",
            method="POST",
            token=self.admin_token,
            body={
                "name": "ci-dev-reader",
                "role": "read",
                "project": "payments",
                "env": "dev",
            },
        )
        self.assertEqual(status, 201)
        dev_read_token = dev_read_resp["token"]

        status, dev_write_resp = _http_json(
            f"{self.base_url}/v1/tokens",
            method="POST",
            token=self.admin_token,
            body={
                "name": "ci-dev-writer",
                "role": "write",
                "project": "payments",
                "env": "dev",
            },
        )
        self.assertEqual(status, 201)
        dev_write_token = dev_write_resp["token"]

        # CLI mint-token smoke test
        mint_buf = io.StringIO()
        with contextlib.redirect_stdout(mint_buf):
            rc = cli_main(
                [
                    "mint-token",
                    "--server",
                    self.base_url,
                    "--token",
                    self.admin_token,
                    "--name",
                    "cli-minted-reader",
                    "--role",
                    "read",
                    "--project",
                    "payments",
                    "--env",
                    "dev",
                ]
            )
        self.assertEqual(rc, 0)
        minted_payload = json.loads(mint_buf.getvalue())
        self.assertEqual(minted_payload["role"], "read")
        self.assertTrue(minted_payload["token"].startswith("zv_"))

        # Confirm NO plaintext tokens are stored in SQLite (only SHA-256 hashes)
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            token_hashes = {
                row[0] for row in conn.execute("SELECT token_hash FROM tokens").fetchall()
            }
        self.assertIn(hash_token(self.admin_token), token_hashes)
        self.assertIn(hash_token(dev_read_token), token_hashes)
        self.assertIn(hash_token(dev_write_token), token_hashes)

        raw_db_bytes = self.db_path.read_bytes()
        for raw_tok in (self.admin_token, dev_read_token, dev_write_token):
            self.assertNotIn(raw_tok.encode("utf-8"), raw_db_bytes)

        # 4. Enforce RBAC boundaries on dev:read token
        crypto = VaultCrypto()
        passphrase = "vault-master-passphrase-2026"
        sample_env = crypto.encrypt(
            "should-be-blocked",
            passphrase,
            aad=build_secret_aad("payments", "dev", "BLOCKED"),
        )
        # dev:read CANNOT write (403)
        status, _ = _http_json(
            f"{self.base_url}/v1/secrets/payments/dev/BLOCKED",
            method="PUT",
            token=dev_read_token,
            body={"envelope": sample_env.to_dict()},
        )
        self.assertEqual(status, 403)

        # dev:read CANNOT delete (403)
        status, _ = _http_json(
            f"{self.base_url}/v1/secrets/payments/dev/BLOCKED",
            method="DELETE",
            token=dev_read_token,
        )
        self.assertEqual(status, 403)

        # dev:read CANNOT read prod (403)
        status, _ = _http_json(
            f"{self.base_url}/v1/secrets/payments/prod",
            method="GET",
            token=dev_read_token,
        )
        self.assertEqual(status, 403)

        # dev:read CANNOT read another project (403)
        status, _ = _http_json(
            f"{self.base_url}/v1/secrets/analytics/dev",
            method="GET",
            token=dev_read_token,
        )
        self.assertEqual(status, 403)

        # dev:read CANNOT mint tokens or verify admin audit (403)
        status, _ = _http_json(
            f"{self.base_url}/v1/tokens",
            method="POST",
            token=dev_read_token,
            body={"name": "escalate", "role": "admin"},
        )
        self.assertEqual(status, 403)
        status, _ = _http_json(
            f"{self.base_url}/v1/audit/verify",
            method="GET",
            token=dev_read_token,
        )
        self.assertEqual(status, 403)

        # Server rejects non-envelope / plaintext payloads (400)
        status, _ = _http_json(
            f"{self.base_url}/v1/secrets/payments/dev/RAW_PLAINTEXT",
            method="PUT",
            token=dev_write_token,
            body={"value": "plaintext-must-be-rejected"},
        )
        self.assertEqual(status, 400)

        # 5. Push encrypted .env secrets using CLI `push-env` with dev:write token
        plaintext_secrets = {
            "STRIPE_SECRET_KEY": "sk_test_UltraSensitiveStripeSecret998877",
            "DATABASE_URL": "postgres://vaultuser:SuperSecretDbPass!@db.internal:5432/payments",
            "JWT_SIGNING_KEY": "-----BEGIN SECRET-----\nline-one\nline-two\n-----END SECRET-----",
        }
        source_env_file = self.tmp / "dev.env"
        source_env_file.write_text(format_dotenv(plaintext_secrets), encoding="utf-8")

        out_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf):
            rc = cli_main(
                [
                    "push-env",
                    "--file",
                    str(source_env_file),
                    "--project",
                    "payments",
                    "--env",
                    "dev",
                    "--server",
                    self.base_url,
                    "--token",
                    dev_write_token,
                    "--passphrase",
                    passphrase,
                ]
            )
        self.assertEqual(rc, 0)
        self.assertIn("3 secret(s) encrypted locally", out_buf.getvalue())

        # 6. ZERO-KNOWLEDGE PROOF: inspect SQLite rows and raw DB file bytes
        #    Confirm ZERO plaintext secret values or passphrase exist in SQLite!
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute("PRAGMA wal_checkpoint(FULL);")
            secret_rows = conn.execute("SELECT key, version, envelope_json FROM secrets").fetchall()
            audit_rows = conn.execute("SELECT action, resource, meta_json FROM audit_log").fetchall()

        self.assertEqual(len(secret_rows), 3)
        all_db_text = json.dumps({"secrets": secret_rows, "audit": audit_rows})
        raw_db_bytes = self.db_path.read_bytes()
        for secret_val in (*plaintext_secrets.values(), passphrase):
            self.assertNotIn(secret_val, all_db_text)
            self.assertNotIn(secret_val.encode("utf-8"), raw_db_bytes)

        # 7. Pull & decrypt locally using CLI `pull-env` with dev:read token
        pulled_env_file = self.tmp / "pulled.env"
        pull_buf = io.StringIO()
        with contextlib.redirect_stdout(pull_buf):
            rc = cli_main(
                [
                    "pull-env",
                    "--project",
                    "payments",
                    "--env",
                    "dev",
                    "--output",
                    str(pulled_env_file),
                    "--server",
                    self.base_url,
                    "--token",
                    dev_read_token,
                    "--passphrase",
                    passphrase,
                ]
            )
        self.assertEqual(rc, 0)
        decrypted_map = parse_dotenv(pulled_env_file.read_text(encoding="utf-8"))
        self.assertEqual(decrypted_map, plaintext_secrets)

        # 8. Verify single-key GET, version increment on update, and DELETE
        status, single = _http_json(
            f"{self.base_url}/v1/secrets/payments/dev/STRIPE_SECRET_KEY",
            token=dev_read_token,
        )
        self.assertEqual(status, 200)
        self.assertEqual(single["version"], 1)

        updated_env = crypto.encrypt(
            "sk_test_RotatedStripeKey2026",
            passphrase,
            aad=build_secret_aad("payments", "dev", "STRIPE_SECRET_KEY"),
        )
        status, put_resp = _http_json(
            f"{self.base_url}/v1/secrets/payments/dev/STRIPE_SECRET_KEY",
            method="PUT",
            token=dev_write_token,
            body={"envelope": updated_env.to_dict()},
        )
        self.assertEqual(status, 200)
        self.assertEqual(put_resp["version"], 2)

        status, del_resp = _http_json(
            f"{self.base_url}/v1/secrets/payments/dev/STRIPE_SECRET_KEY",
            method="DELETE",
            token=dev_write_token,
        )
        self.assertEqual(status, 200)
        self.assertTrue(del_resp["deleted"])

        status, _ = _http_json(
            f"{self.base_url}/v1/secrets/payments/dev/STRIPE_SECRET_KEY",
            token=dev_read_token,
        )
        self.assertEqual(status, 404)

        # 9. Cross-environment swap attack: attacker copies dev ciphertext into prod in SQLite
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            row = conn.execute(
                """
                SELECT version, envelope_json, alg, salt, nonce, updated_at, updated_by
                FROM secrets
                WHERE project = 'payments' AND env = 'dev' AND key = 'DATABASE_URL'
                """
            ).fetchone()
            assert row is not None
            conn.execute(
                """
                INSERT INTO secrets
                    (project, env, key, version, envelope_json, alg, salt, nonce, updated_at, updated_by)
                VALUES ('payments', 'prod', 'DATABASE_URL', ?, ?, ?, ?, ?, ?, ?)
                """,
                row,
            )
            conn.commit()

        # Admin pulls prod/DATABASE_URL and tries to decrypt under prod AAD -> MUST FAIL!
        status, swapped = _http_json(
            f"{self.base_url}/v1/secrets/payments/prod/DATABASE_URL",
            token=self.admin_token,
        )
        self.assertEqual(status, 200)
        with self.assertRaises(DecryptionError):
            crypto.decrypt_text(
                swapped["envelope"],
                passphrase,
                aad=build_secret_aad("payments", "prod", "DATABASE_URL"),
            )

        # 10. Verify /v1/audit/verify returns valid=True
        status, verify_res = _http_json(
            f"{self.base_url}/v1/audit/verify",
            token=self.admin_token,
        )
        self.assertEqual(status, 200)
        self.assertTrue(verify_res["valid"])
        self.assertGreaterEqual(verify_res["checked_entries"], 10)
        self.assertIsNone(verify_res["first_invalid_seq"])

        # Offline CLI verify-audit against SQLite DB returns 0 on valid chain
        offline_buf = io.StringIO()
        with contextlib.redirect_stdout(offline_buf):
            rc = cli_main(["verify-audit", "--db", str(self.db_path)])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(offline_buf.getvalue())["valid"])

        # 11. Tamper with an audit row directly in SQLite and confirm /v1/audit/verify catches it!
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute(
                "UPDATE audit_log SET resource = 'forged/resource' WHERE seq = 4"
            )
            conn.commit()

        status, tampered_res = _http_json(
            f"{self.base_url}/v1/audit/verify",
            token=self.admin_token,
        )
        self.assertEqual(status, 200)
        self.assertFalse(tampered_res["valid"])
        self.assertEqual(tampered_res["first_invalid_seq"], 4)

        # CLI verify-audit also returns non-zero exit code on tampered chain
        cli_err_buf = io.StringIO()
        with contextlib.redirect_stdout(cli_err_buf):
            rc = cli_main(
                [
                    "verify-audit",
                    "--server",
                    self.base_url,
                    "--token",
                    self.admin_token,
                ]
            )
        self.assertEqual(rc, 1)

    def test_cli_encrypt_decrypt_standalone(self) -> None:
        enc_buf = io.StringIO()
        with contextlib.redirect_stdout(enc_buf):
            rc = cli_main(
                [
                    "encrypt",
                    "--value",
                    "standalone-cli-secret",
                    "--passphrase",
                    "cli-passphrase-123",
                    "--aad",
                    "demo:staging:TOKEN",
                ]
            )
        self.assertEqual(rc, 0)
        envelope_json = enc_buf.getvalue().strip()

        dec_buf = io.StringIO()
        with contextlib.redirect_stdout(dec_buf):
            rc = cli_main(
                [
                    "decrypt",
                    "--envelope",
                    envelope_json,
                    "--passphrase",
                    "cli-passphrase-123",
                    "--aad",
                    "demo:staging:TOKEN",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(dec_buf.getvalue().strip(), "standalone-cli-secret")

        # Wrong AAD returns exit code 1
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc = cli_main(
                [
                    "decrypt",
                    "--envelope",
                    envelope_json,
                    "--passphrase",
                    "cli-passphrase-123",
                    "--aad",
                    "demo:prod:TOKEN",
                ]
            )
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
