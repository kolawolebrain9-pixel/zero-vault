"""Command-line interface for ZeroVault.

Subcommands:
- ``serve``         Run the zero-knowledge Vault HTTP API server
- ``mint-token``    Mint a scoped RBAC token via an admin token
- ``push-env``      Encrypt a local ``.env`` file client-side and upload envelopes
- ``pull-env``      Fetch encrypted envelopes and decrypt locally into ``.env``
- ``verify-audit``  Verify SHA-256 hash-chain integrity (via API or offline SQLite DB)
- ``encrypt``       Encrypt a single value client-side into an authenticated envelope
- ``decrypt``       Authenticate and decrypt a JSON envelope locally
"""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .crypto import (
    CryptoError,
    DecryptionError,
    VaultCrypto,
    build_secret_aad,
    format_dotenv,
    parse_dotenv,
)
from .server import create_server
from .storage import VaultStorage


class VaultClientError(Exception):
    """Raised when an HTTP request to the Vault API fails."""

    def __init__(self, status: int, message: str, payload: dict[str, Any] | None = None) -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.payload = payload or {}


class VaultClient:
    """Zero-dependency HTTP client for the ZeroVault API."""

    def __init__(self, base_url: str, token: str, *, timeout: float = 15.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {self.token}",
        }
        data: bytes | None = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            try:
                raw_err = exc.read().decode("utf-8", errors="replace")
            finally:
                exc.close()
            try:
                err_payload = json.loads(raw_err)
                msg = err_payload.get("detail") or err_payload.get("error") or raw_err
            except json.JSONDecodeError:
                err_payload = {"raw": raw_err}
                msg = raw_err or exc.reason
            raise VaultClientError(exc.code, str(msg), err_payload) from exc
        except urllib.error.URLError as exc:
            raise VaultClientError(0, f"Connection error: {exc.reason}") from exc

    def mint_token(
        self,
        *,
        name: str,
        role: str,
        project: str = "*",
        env: str = "*",
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/v1/tokens",
            {"name": name, "role": role, "project": project, "env": env},
        )

    def put_secret(
        self,
        *,
        project: str,
        env: str,
        key: str,
        envelope: dict[str, Any],
    ) -> dict[str, Any]:
        p = urllib.parse.quote(project, safe="")
        e = urllib.parse.quote(env, safe="")
        k = urllib.parse.quote(key, safe="")
        return self._request("PUT", f"/v1/secrets/{p}/{e}/{k}", {"envelope": envelope})

    def list_secrets(self, *, project: str, env: str) -> dict[str, Any]:
        p = urllib.parse.quote(project, safe="")
        e = urllib.parse.quote(env, safe="")
        return self._request("GET", f"/v1/secrets/{p}/{e}")

    def verify_audit(self) -> dict[str, Any]:
        return self._request("GET", "/v1/audit/verify")


def _resolve_secret_arg(cli_value: str | None, env_var: str, prompt: str) -> str:
    if cli_value:
        return cli_value
    env_val = os.environ.get(env_var)
    if env_val:
        return env_val
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    raise ValueError(f"Missing required value; pass option or set {env_var}")


def _cmd_serve(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.WARNING if args.quiet else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    admin_token = args.admin_token or os.environ.get("ZV_ADMIN_TOKEN")
    server, minted = create_server(
        host=args.host,
        port=args.port,
        db_path=args.db,
        bootstrap_admin_token=admin_token,
        quiet=args.quiet,
    )
    print(f"ZeroVault listening on http://{args.host}:{server.server_port} (db={args.db})")
    if minted is not None:
        print("Bootstrap admin token (save securely; shown once):")
        print(f"  {minted}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down ZeroVault server...")
    finally:
        server.server_close()
    return 0


def _cmd_mint_token(args: argparse.Namespace) -> int:
    token = _resolve_secret_arg(args.token, "ZV_TOKEN", "Admin bearer token: ")
    client = VaultClient(args.server, token)
    res = client.mint_token(
        name=args.name,
        role=args.role,
        project=args.project,
        env=args.env,
    )
    print(json.dumps(res, indent=2))
    return 0


def _cmd_push_env(args: argparse.Namespace) -> int:
    token = _resolve_secret_arg(args.token, "ZV_TOKEN", "Vault bearer token: ")
    passphrase = _resolve_secret_arg(args.passphrase, "ZV_PASSPHRASE", "Vault passphrase: ")

    env_path = Path(args.file)
    if not env_path.is_file():
        print(f"Error: file not found: {env_path}", file=sys.stderr)
        return 1

    secrets_map = parse_dotenv(env_path.read_text(encoding="utf-8"))
    crypto = VaultCrypto()
    client = VaultClient(args.server, token)

    pushed = 0
    for key, value in secrets_map.items():
        aad = build_secret_aad(args.project, args.env, key)
        envelope = crypto.encrypt(value, passphrase, aad=aad)
        resp = client.put_secret(
            project=args.project,
            env=args.env,
            key=key,
            envelope=envelope.to_dict(),
        )
        pushed += 1
        print(
            f"Pushed {args.project}/{args.env}/{key} "
            f"(v{resp['version']}, alg={envelope.alg})"
        )

    print(f"Done: {pushed} secret(s) encrypted locally and synced.")
    return 0


def _cmd_pull_env(args: argparse.Namespace) -> int:
    token = _resolve_secret_arg(args.token, "ZV_TOKEN", "Vault bearer token: ")
    passphrase = _resolve_secret_arg(args.passphrase, "ZV_PASSPHRASE", "Vault passphrase: ")

    crypto = VaultCrypto()
    client = VaultClient(args.server, token)
    data = client.list_secrets(project=args.project, env=args.env)
    encrypted_map = data.get("secrets", {})

    decrypted: dict[str, str] = {}
    for key, entry in encrypted_map.items():
        aad = build_secret_aad(args.project, args.env, key)
        decrypted[key] = crypto.decrypt_text(entry["envelope"], passphrase, aad=aad)

    rendered = format_dotenv(
        decrypted,
        header=f"ZeroVault decrypted export for {args.project}/{args.env}",
    )

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        try:
            os.chmod(out_path, 0o600)
        except OSError:
            pass
        print(f"Wrote {len(decrypted)} decrypted secret(s) to {out_path} (mode 0600)")
    else:
        sys.stdout.write(rendered)
    return 0


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    if args.db:
        with VaultStorage(args.db) as storage:
            res = storage.verify_audit().to_dict()
    else:
        token = _resolve_secret_arg(args.token, "ZV_TOKEN", "Admin bearer token: ")
        client = VaultClient(args.server, token)
        res = client.verify_audit()

    print(json.dumps(res, indent=2))
    return 0 if res.get("valid") else 1


def _cmd_encrypt(args: argparse.Namespace) -> int:
    passphrase = _resolve_secret_arg(args.passphrase, "ZV_PASSPHRASE", "Passphrase: ")
    plaintext = args.value if args.value is not None else sys.stdin.read()
    crypto = VaultCrypto()
    envelope = crypto.encrypt(plaintext, passphrase, aad=args.aad or "")
    print(envelope.to_json())
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    passphrase = _resolve_secret_arg(args.passphrase, "ZV_PASSPHRASE", "Passphrase: ")
    if args.envelope is not None:
        raw_env = (
            Path(args.envelope[1:]).read_text(encoding="utf-8")
            if args.envelope.startswith("@")
            else args.envelope
        )
    else:
        raw_env = sys.stdin.read()

    crypto = VaultCrypto()
    plaintext = crypto.decrypt_text(raw_env.strip(), passphrase, aad=args.aad or "")
    sys.stdout.write(plaintext)
    if not plaintext.endswith("\n"):
        sys.stdout.write("\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zero-vault",
        description="ZeroVault — Zero-knowledge secret & .env manager with tamper-evident audit log",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # serve
    p_serve = sub.add_parser("serve", help="Run the ZeroVault HTTP API server")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8443, help="Bind port (default: 8443)")
    p_serve.add_argument("--db", default="zero_vault.db", help="SQLite database path")
    p_serve.add_argument("--admin-token", default=None, help="Explicit bootstrap admin token")
    p_serve.add_argument("--quiet", action="store_true", help="Suppress per-request logs")
    p_serve.set_defaults(func=_cmd_serve)

    # mint-token
    p_mint = sub.add_parser("mint-token", help="Mint a scoped RBAC token (requires admin token)")
    p_mint.add_argument("--server", default=os.environ.get("ZV_SERVER", "http://127.0.0.1:8443"))
    p_mint.add_argument("--token", default=None, help="Admin bearer token (or ZV_TOKEN)")
    p_mint.add_argument("--name", required=True, help="Human-readable token label")
    p_mint.add_argument("--role", required=True, choices=["read", "write", "admin"])
    p_mint.add_argument("--project", default="*", help="Project scope or '*'")
    p_mint.add_argument("--env", default="*", help="Environment scope (e.g. dev/staging/prod) or '*'")
    p_mint.set_defaults(func=_cmd_mint_token)

    # push-env
    p_push = sub.add_parser("push-env", help="Encrypt a .env file locally and push envelopes")
    p_push.add_argument("--file", "-f", required=True, help="Path to local .env file")
    p_push.add_argument("--project", "-p", required=True, help="Target project name")
    p_push.add_argument("--env", "-e", required=True, help="Target environment (e.g. dev/prod)")
    p_push.add_argument("--server", default=os.environ.get("ZV_SERVER", "http://127.0.0.1:8443"))
    p_push.add_argument("--token", default=None, help="Bearer token with write scope (or ZV_TOKEN)")
    p_push.add_argument("--passphrase", default=None, help="Client encryption passphrase (or ZV_PASSPHRASE)")
    p_push.set_defaults(func=_cmd_push_env)

    # pull-env
    p_pull = sub.add_parser("pull-env", help="Pull encrypted envelopes and decrypt locally to .env")
    p_pull.add_argument("--project", "-p", required=True, help="Target project name")
    p_pull.add_argument("--env", "-e", required=True, help="Target environment")
    p_pull.add_argument("--output", "-o", default=None, help="Output .env path (default: stdout)")
    p_pull.add_argument("--server", default=os.environ.get("ZV_SERVER", "http://127.0.0.1:8443"))
    p_pull.add_argument("--token", default=None, help="Bearer token with read scope (or ZV_TOKEN)")
    p_pull.add_argument("--passphrase", default=None, help="Client decryption passphrase (or ZV_PASSPHRASE)")
    p_pull.set_defaults(func=_cmd_pull_env)

    # verify-audit
    p_audit = sub.add_parser("verify-audit", help="Verify SHA-256 hash-chained audit log integrity")
    p_audit.add_argument("--db", default=None, help="Offline SQLite DB path to verify directly")
    p_audit.add_argument("--server", default=os.environ.get("ZV_SERVER", "http://127.0.0.1:8443"))
    p_audit.add_argument("--token", default=None, help="Admin bearer token for remote verify")
    p_audit.set_defaults(func=_cmd_verify_audit)

    # encrypt
    p_enc = sub.add_parser("encrypt", help="Encrypt a value locally into an authenticated envelope")
    p_enc.add_argument("--value", default=None, help="Plaintext value (reads stdin if omitted)")
    p_enc.add_argument("--passphrase", default=None, help="Encryption passphrase (or ZV_PASSPHRASE)")
    p_enc.add_argument("--aad", default="", help="Optional Additional Authenticated Data (e.g. proj:env:key)")
    p_enc.set_defaults(func=_cmd_encrypt)

    # decrypt
    p_dec = sub.add_parser("decrypt", help="Decrypt and verify a JSON ciphertext envelope locally")
    p_dec.add_argument("--envelope", default=None, help="JSON envelope string or @path (reads stdin if omitted)")
    p_dec.add_argument("--passphrase", default=None, help="Decryption passphrase (or ZV_PASSPHRASE)")
    p_dec.add_argument("--aad", default="", help="Additional Authenticated Data used during encryption")
    p_dec.set_defaults(func=_cmd_decrypt)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (VaultClientError, DecryptionError, CryptoError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
