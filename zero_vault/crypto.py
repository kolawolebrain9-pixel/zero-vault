"""Client-side zero-knowledge authenticated encryption and .env utilities.

ZeroVault performs all cryptographic key derivation, encryption, decryption,
and integrity verification strictly on the client. Plaintext secrets and user
passphrases never leave the client process.

Cryptographic Design:
- KDF: ``hashlib.scrypt`` (N=16384, r=8, p=1, dklen=64) with a fresh 16-byte
  CSPRNG salt per envelope, split into a 32-byte encryption key and a 32-byte
  MAC key.
- AEAD Primary Backend (when ``cryptography`` is installed):
  ``AES-256-GCM`` with a 12-byte random nonce and AAD binding
  (version || salt || nonce || caller_aad).
- AEAD Fallback Backend (stdlib + system OpenSSL):
  OpenSSL ``aes-256-cbc`` with a 16-byte random IV + Encrypt-then-MAC using
  ``HMAC-SHA256`` over length-prefixed (version, salt, iv, caller_aad,
  ciphertext), verified in constant time via ``hmac.compare_digest`` BEFORE
  any decryption attempt.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import struct
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

try:
    from cryptography.exceptions import InvalidTag as _InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM

    HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - exercised when cryptography is absent
    _AESGCM = None
    _InvalidTag = Exception
    HAS_CRYPTOGRAPHY = False


ENVELOPE_VERSION = 1
KDF_NAME = "scrypt"
DEFAULT_SCRYPT_N = 16384
DEFAULT_SCRYPT_R = 8
DEFAULT_SCRYPT_P = 1
SCRYPT_DKLEN = 64

SALT_LEN = 16
GCM_NONCE_LEN = 12
GCM_TAG_LEN = 16
CBC_IV_LEN = 16
HMAC_TAG_LEN = 32

ALG_AES_256_GCM = "AES-256-GCM"
ALG_AES_256_CBC_HMAC_SHA256 = "AES-256-CBC-HMAC-SHA256"
SUPPORTED_ALGS = frozenset({ALG_AES_256_GCM, ALG_AES_256_CBC_HMAC_SHA256})

_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SAFE_UNQUOTED_VALUE_RE = re.compile(r"^[A-Za-z0-9_./:@+-]+$")


class CryptoError(Exception):
    """Base exception for cryptographic errors in ZeroVault."""


class DecryptionError(CryptoError):
    """Raised when decryption, authentication, or envelope validation fails."""


def build_secret_aad(project: str, env: str, key: str) -> str:
    """Construct canonical AAD binding a ciphertext to (project, env, key)."""
    return f"{project}:{env}:{key}"


def _to_bytes(value: str | bytes) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    raise TypeError(f"Expected str or bytes, got {type(value).__name__}")


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(text: Any, field_name: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise DecryptionError(f"Invalid or missing base64 field: {field_name}")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise DecryptionError(f"Malformed base64 in field '{field_name}'") from exc


def _length_prefix(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _build_gcm_aad(version: int, salt: bytes, nonce: bytes, aad: bytes) -> bytes:
    return (
        struct.pack(">I", version)
        + _length_prefix(salt)
        + _length_prefix(nonce)
        + _length_prefix(aad)
    )


def _build_etm_mac_input(
    version: int,
    salt: bytes,
    iv: bytes,
    aad: bytes,
    ciphertext: bytes,
) -> bytes:
    return (
        struct.pack(">I", version)
        + _length_prefix(salt)
        + _length_prefix(iv)
        + _length_prefix(aad)
        + _length_prefix(ciphertext)
    )


def derive_keys(
    passphrase: str | bytes,
    salt: bytes,
    *,
    n: int = DEFAULT_SCRYPT_N,
    r: int = DEFAULT_SCRYPT_R,
    p: int = DEFAULT_SCRYPT_P,
) -> tuple[bytes, bytes]:
    """Derive a 32-byte encryption key and 32-byte MAC key using scrypt."""
    pwd_bytes = _to_bytes(passphrase)
    if not pwd_bytes:
        raise CryptoError("Passphrase must not be empty")
    if len(salt) != SALT_LEN:
        raise DecryptionError(f"Salt must be {SALT_LEN} bytes, got {len(salt)}")
    if n < 1024 or (n & (n - 1)) != 0 or n > (1 << 20):
        raise DecryptionError(f"Invalid scrypt N parameter: {n}")
    if r < 1 or r > 64 or p < 1 or p > 16:
        raise DecryptionError(f"Invalid scrypt r/p parameters: r={r}, p={p}")

    # OpenSSL scrypt requires maxmem > 128 * n * r; allocate generous ceiling
    # capped at 256 MiB to guard against memory exhaustion from malicious envelopes.
    required_mem = 128 * n * r * 2
    maxmem = min(max(required_mem, 32 * 1024 * 1024), 256 * 1024 * 1024)
    try:
        dk = hashlib.scrypt(
            pwd_bytes,
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=maxmem,
            dklen=SCRYPT_DKLEN,
        )
    except ValueError as exc:
        raise DecryptionError(f"Key derivation failed: {exc}") from exc

    return dk[:32], dk[32:]


@dataclass(frozen=True)
class EncryptedEnvelope:
    """Self-describing authenticated ciphertext envelope."""

    version: int
    kdf: str
    kdf_params: dict[str, int]
    alg: str
    salt: str
    nonce: str
    ciphertext: str
    tag: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "kdf": self.kdf,
            "kdf_params": dict(self.kdf_params),
            "alg": self.alg,
            "salt": self.salt,
            "nonce": self.nonce,
            "ciphertext": self.ciphertext,
            "tag": self.tag,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EncryptedEnvelope:
        if not isinstance(data, Mapping):
            raise DecryptionError("Envelope must be a JSON object")

        required = {
            "version",
            "kdf",
            "kdf_params",
            "alg",
            "salt",
            "nonce",
            "ciphertext",
            "tag",
        }
        missing = required - set(data.keys())
        if missing:
            raise DecryptionError(f"Truncated envelope; missing fields: {sorted(missing)}")

        version = data["version"]
        if version != ENVELOPE_VERSION or isinstance(version, bool):
            raise DecryptionError(f"Unsupported envelope version: {version!r}")

        kdf = data["kdf"]
        if kdf != KDF_NAME:
            raise DecryptionError(f"Unsupported KDF: {kdf!r}")

        kdf_params = data["kdf_params"]
        if not isinstance(kdf_params, Mapping):
            raise DecryptionError("Invalid kdf_params object")
        try:
            parsed_params = {
                "n": int(kdf_params["n"]),
                "r": int(kdf_params["r"]),
                "p": int(kdf_params["p"]),
            }
        except (KeyError, TypeError, ValueError) as exc:
            raise DecryptionError("Missing or invalid scrypt parameters") from exc

        alg = data["alg"]
        if alg not in SUPPORTED_ALGS:
            raise DecryptionError(f"Unsupported cipher algorithm: {alg!r}")

        for field in ("salt", "nonce", "tag"):
            if not isinstance(data[field], str) or not data[field]:
                raise DecryptionError(f"Missing or invalid field: {field}")

        # Ciphertext can be empty string in AES-GCM when encrypting b"", so only check str
        if not isinstance(data["ciphertext"], str):
            raise DecryptionError("Invalid ciphertext field")

        return cls(
            version=version,
            kdf=kdf,
            kdf_params=parsed_params,
            alg=alg,
            salt=data["salt"],
            nonce=data["nonce"],
            ciphertext=data["ciphertext"],
            tag=data["tag"],
        )

    @classmethod
    def from_json(cls, raw: str) -> EncryptedEnvelope:
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise DecryptionError(f"Malformed envelope JSON: {exc}") from exc
        return cls.from_dict(parsed)


def _openssl_aes_256_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    proc = subprocess.run(
        [
            "openssl",
            "enc",
            "-aes-256-cbc",
            "-K",
            key.hex(),
            "-iv",
            iv.hex(),
            "-nosalt",
        ],
        input=plaintext,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise CryptoError(f"OpenSSL AES-256-CBC encryption failed: {err}")
    return proc.stdout


def _openssl_aes_256_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    proc = subprocess.run(
        [
            "openssl",
            "enc",
            "-aes-256-cbc",
            "-d",
            "-K",
            key.hex(),
            "-iv",
            iv.hex(),
            "-nosalt",
        ],
        input=ciphertext,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise DecryptionError("AES-256-CBC decryption failed")
    return proc.stdout


class VaultCrypto:
    """Client-side authenticated encryption engine for ZeroVault."""

    def __init__(
        self,
        *,
        backend: str = "auto",
        scrypt_n: int = DEFAULT_SCRYPT_N,
        scrypt_r: int = DEFAULT_SCRYPT_R,
        scrypt_p: int = DEFAULT_SCRYPT_P,
    ) -> None:
        if backend not in ("auto", "aesgcm", "openssl"):
            raise ValueError(f"Unknown backend: {backend!r}")
        if backend == "aesgcm" and not HAS_CRYPTOGRAPHY:
            raise CryptoError("Backend 'aesgcm' requires the 'cryptography' package")
        self._backend = (
            "aesgcm"
            if (backend == "aesgcm" or (backend == "auto" and HAS_CRYPTOGRAPHY))
            else "openssl"
        )
        self.scrypt_n = scrypt_n
        self.scrypt_r = scrypt_r
        self.scrypt_p = scrypt_p

    @property
    def backend(self) -> str:
        """Active encryption backend ('aesgcm' or 'openssl')."""
        return self._backend

    def encrypt(
        self,
        plaintext: str | bytes,
        passphrase: str | bytes,
        *,
        aad: str | bytes = b"",
    ) -> EncryptedEnvelope:
        """Encrypt plaintext with authenticated encryption bound to ``aad``."""
        pt_bytes = _to_bytes(plaintext)
        aad_bytes = _to_bytes(aad)
        salt = secrets.token_bytes(SALT_LEN)
        enc_key, mac_key = derive_keys(
            passphrase,
            salt,
            n=self.scrypt_n,
            r=self.scrypt_r,
            p=self.scrypt_p,
        )
        kdf_params = {"n": self.scrypt_n, "r": self.scrypt_r, "p": self.scrypt_p}

        if self._backend == "aesgcm":
            assert _AESGCM is not None
            nonce = secrets.token_bytes(GCM_NONCE_LEN)
            full_aad = _build_gcm_aad(ENVELOPE_VERSION, salt, nonce, aad_bytes)
            ct_and_tag = _AESGCM(enc_key).encrypt(nonce, pt_bytes, full_aad)
            ct, tag = ct_and_tag[:-GCM_TAG_LEN], ct_and_tag[-GCM_TAG_LEN:]
            return EncryptedEnvelope(
                version=ENVELOPE_VERSION,
                kdf=KDF_NAME,
                kdf_params=kdf_params,
                alg=ALG_AES_256_GCM,
                salt=_b64encode(salt),
                nonce=_b64encode(nonce),
                ciphertext=_b64encode(ct),
                tag=_b64encode(tag),
            )

        # Fallback: OpenSSL AES-256-CBC + Encrypt-then-MAC (HMAC-SHA256)
        iv = secrets.token_bytes(CBC_IV_LEN)
        ciphertext = _openssl_aes_256_cbc_encrypt(enc_key, iv, pt_bytes)
        mac_input = _build_etm_mac_input(
            ENVELOPE_VERSION, salt, iv, aad_bytes, ciphertext
        )
        tag = hmac.new(mac_key, mac_input, hashlib.sha256).digest()
        return EncryptedEnvelope(
            version=ENVELOPE_VERSION,
            kdf=KDF_NAME,
            kdf_params=kdf_params,
            alg=ALG_AES_256_CBC_HMAC_SHA256,
            salt=_b64encode(salt),
            nonce=_b64encode(iv),
            ciphertext=_b64encode(ciphertext),
            tag=_b64encode(tag),
        )

    def decrypt(
        self,
        envelope: EncryptedEnvelope | Mapping[str, Any] | str,
        passphrase: str | bytes,
        *,
        aad: str | bytes = b"",
    ) -> bytes:
        """Authenticate and decrypt an envelope, raising DecryptionError on any tamper."""
        if isinstance(envelope, str):
            env = EncryptedEnvelope.from_json(envelope)
        elif isinstance(envelope, EncryptedEnvelope):
            env = envelope
        elif isinstance(envelope, Mapping):
            env = EncryptedEnvelope.from_dict(envelope)
        else:
            raise DecryptionError(f"Unsupported envelope type: {type(envelope).__name__}")

        aad_bytes = _to_bytes(aad)
        salt = _b64decode(env.salt, "salt")
        nonce = _b64decode(env.nonce, "nonce")
        tag = _b64decode(env.tag, "tag")
        if env.ciphertext == "":
            ciphertext = b""
        else:
            ciphertext = _b64decode(env.ciphertext, "ciphertext")

        enc_key, mac_key = derive_keys(
            passphrase,
            salt,
            n=env.kdf_params["n"],
            r=env.kdf_params["r"],
            p=env.kdf_params["p"],
        )

        if env.alg == ALG_AES_256_GCM:
            if not HAS_CRYPTOGRAPHY or _AESGCM is None:
                raise DecryptionError(
                    "Envelope uses AES-256-GCM which requires the 'cryptography' package"
                )
            if len(nonce) != GCM_NONCE_LEN or len(tag) != GCM_TAG_LEN:
                raise DecryptionError("Invalid AES-GCM nonce or tag length")
            full_aad = _build_gcm_aad(env.version, salt, nonce, aad_bytes)
            try:
                return _AESGCM(enc_key).decrypt(nonce, ciphertext + tag, full_aad)
            except _InvalidTag as exc:
                raise DecryptionError(
                    "Authentication failed: wrong passphrase, modified ciphertext, or AAD mismatch"
                ) from exc

        if env.alg == ALG_AES_256_CBC_HMAC_SHA256:
            if len(nonce) != CBC_IV_LEN or len(tag) != HMAC_TAG_LEN:
                raise DecryptionError("Invalid AES-CBC IV or HMAC tag length")
            if not ciphertext or (len(ciphertext) % 16) != 0:
                raise DecryptionError("Truncated or invalid AES-CBC ciphertext length")

            # Strict Encrypt-then-MAC: verify HMAC in constant time BEFORE decrypting
            mac_input = _build_etm_mac_input(
                env.version, salt, nonce, aad_bytes, ciphertext
            )
            expected_tag = hmac.new(mac_key, mac_input, hashlib.sha256).digest()
            if not hmac.compare_digest(expected_tag, tag):
                raise DecryptionError(
                    "Authentication failed: wrong passphrase, modified ciphertext, or AAD mismatch"
                )

            return _openssl_aes_256_cbc_decrypt(enc_key, nonce, ciphertext)

        raise DecryptionError(f"Unsupported algorithm: {env.alg}")

    def decrypt_text(
        self,
        envelope: EncryptedEnvelope | Mapping[str, Any] | str,
        passphrase: str | bytes,
        *,
        aad: str | bytes = b"",
    ) -> str:
        """Decrypt an envelope and decode as UTF-8 text."""
        raw = self.decrypt(envelope, passphrase, aad=aad)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DecryptionError("Decrypted payload is not valid UTF-8") from exc


def parse_dotenv(content: str) -> dict[str, str]:
    """Parse a ``.env`` string into an ordered dictionary of key/value strings.

    Supports:
    - Blank lines and ``#`` full-line comments
    - Optional ``export `` prefix
    - Single-quoted literal strings (including multiline)
    - Double-quoted strings with escapes (``\\n``, ``\\r``, ``\\t``, ``\\"``, ``\\\\``)
      and multiline values
    - Unquoted values with whitespace-preceded inline ``#`` comments stripped
    - Empty values (``KEY=``, ``KEY=""``, ``KEY=''``)
    """
    result: dict[str, str] = {}
    length = len(content)
    idx = 0
    line_no = 1

    while idx < length:
        # Skip horizontal whitespace and blank/comment lines
        while idx < length and content[idx] in (" ", "\t", "\r"):
            idx += 1
        if idx >= length:
            break
        if content[idx] == "\n":
            idx += 1
            line_no += 1
            continue
        if content[idx] == "#":
            nl = content.find("\n", idx)
            if nl == -1:
                break
            idx = nl + 1
            line_no += 1
            continue

        # Optional `export ` prefix
        if content.startswith("export", idx) and idx + 6 < length and content[idx + 6] in (" ", "\t"):
            idx += 6
            while idx < length and content[idx] in (" ", "\t"):
                idx += 1

        # Read key up to `=`
        eq_pos = content.find("=", idx)
        nl_pos = content.find("\n", idx)
        if eq_pos == -1 or (nl_pos != -1 and nl_pos < eq_pos):
            raise ValueError(f"Invalid .env syntax at line {line_no}: missing '='")

        key = content[idx:eq_pos].strip()
        if not _ENV_KEY_RE.match(key):
            raise ValueError(f"Invalid .env key {key!r} at line {line_no}")

        idx = eq_pos + 1
        while idx < length and content[idx] in (" ", "\t"):
            idx += 1

        if idx >= length or content[idx] in ("\n", "\r"):
            result[key] = ""
            if idx < length and content[idx] == "\r":
                idx += 1
            if idx < length and content[idx] == "\n":
                idx += 1
                line_no += 1
            continue

        quote = content[idx]
        if quote in ('"', "'"):
            idx += 1
            buf: list[str] = []
            closed = False
            while idx < length:
                ch = content[idx]
                if ch == "\n":
                    line_no += 1
                if quote == '"' and ch == "\\":
                    if idx + 1 >= length:
                        raise ValueError(f"Unterminated escape in {key!r} at line {line_no}")
                    nxt = content[idx + 1]
                    escape_map = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
                    buf.append(escape_map.get(nxt, "\\" + nxt))
                    idx += 2
                    continue
                if ch == quote:
                    closed = True
                    idx += 1
                    break
                buf.append(ch)
                idx += 1
            if not closed:
                raise ValueError(f"Unterminated quoted value for {key!r} at line {line_no}")
            result[key] = "".join(buf)

            # Skip trailing whitespace / inline comment to end of line
            while idx < length and content[idx] in (" ", "\t", "\r"):
                idx += 1
            if idx < length and content[idx] == "#":
                nl = content.find("\n", idx)
                idx = length if nl == -1 else nl
            if idx < length and content[idx] == "\n":
                idx += 1
                line_no += 1
            elif idx < length:
                raise ValueError(f"Unexpected trailing characters after quoted value for {key!r} at line {line_no}")
        else:
            nl = content.find("\n", idx)
            raw_val = content[idx:] if nl == -1 else content[idx:nl]
            raw_val = raw_val.rstrip("\r")
            # Strip inline comment preceded by whitespace
            comment_match = re.search(r"[ \t]+#", raw_val)
            if comment_match:
                raw_val = raw_val[: comment_match.start()]
            result[key] = raw_val.strip()
            if nl == -1:
                break
            idx = nl + 1
            line_no += 1

    return result


def format_dotenv(
    secrets_map: Mapping[str, str],
    *,
    sort_keys: bool = True,
    header: str | None = None,
) -> str:
    """Serialize a mapping of secrets to a roundtrip-safe ``.env`` string."""
    lines: list[str] = []
    if header:
        for hline in header.splitlines():
            lines.append(f"# {hline}" if hline else "#")

    keys = sorted(secrets_map.keys()) if sort_keys else list(secrets_map.keys())
    for key in keys:
        if not _ENV_KEY_RE.match(key):
            raise ValueError(f"Invalid .env key: {key!r}")
        value = secrets_map[key]
        if value == "":
            lines.append(f'{key}=""')
        elif _SAFE_UNQUOTED_VALUE_RE.match(value):
            lines.append(f"{key}={value}")
        else:
            escaped = (
                value.replace("\\", "\\\\")
                .replace('"', '\\"')
                .replace("\r", "\\r")
                .replace("\n", "\\n")
                .replace("\t", "\\t")
            )
            lines.append(f'{key}="{escaped}"')

    return "\n".join(lines) + ("\n" if lines else "")
