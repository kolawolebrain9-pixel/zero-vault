"""SQLite zero-knowledge vault storage backend.

ZeroVault's server-side store is strictly zero-knowledge:
- ``secrets`` holds ONLY client-encrypted JSON envelopes, KDF/cipher metadata,
  and monotonic version numbers — never plaintext secret values or passphrases.
- ``tokens`` holds ONLY SHA-256 hashes of scoped RBAC bearer tokens — never
  plaintext tokens.
- ``audit_log`` holds the SHA-256 hash-chained tamper-evident ledger.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .audit import AuditChain, AuditVerificationResult, utc_now_iso
from .crypto import DecryptionError, EncryptedEnvelope

VALID_ROLES = frozenset({"read", "write", "admin"})
_ROLE_LEVEL = {"read": 1, "write": 2, "admin": 3}

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_SCOPE_RE = re.compile(r"^(\*|[A-Za-z0-9][A-Za-z0-9_.-]{0,127})$")


class StorageError(Exception):
    """Base error for vault storage and validation failures."""


def hash_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest of a bearer token for at-rest storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def validate_identifier(value: str, label: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER_RE.match(value):
        raise StorageError(
            f"Invalid {label}: {value!r}. Must match [A-Za-z0-9][A-Za-z0-9_.-]{{0,127}}"
        )
    return value


def validate_scope(value: str, label: str) -> str:
    if not isinstance(value, str) or not _SCOPE_RE.match(value):
        raise StorageError(f"Invalid {label} scope: {value!r}. Must be '*' or a valid identifier")
    return value


@dataclass(frozen=True)
class TokenRecord:
    """Scoped RBAC token metadata (never contains the plaintext bearer secret)."""

    token_id: str
    token_hash: str
    name: str
    role: str
    project: str
    env: str
    created_at: str
    revoked: bool = False

    def allows(
        self,
        required_role: str,
        *,
        project: str | None = None,
        env: str | None = None,
    ) -> bool:
        """Check whether this token grants ``required_role`` for ``(project, env)``."""
        if self.revoked:
            return False
        if required_role not in _ROLE_LEVEL:
            return False
        if _ROLE_LEVEL[self.role] < _ROLE_LEVEL[required_role]:
            return False
        if project is not None and self.project != "*" and self.project != project:
            return False
        if env is not None and self.env != "*" and self.env != env:
            return False
        return True

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "name": self.name,
            "role": self.role,
            "project": self.project,
            "env": self.env,
            "created_at": self.created_at,
            "revoked": self.revoked,
        }


@dataclass(frozen=True)
class SecretRecord:
    """Stored ciphertext envelope and version metadata."""

    project: str
    env: str
    key: str
    version: int
    envelope: dict[str, Any]
    alg: str
    salt: str
    nonce: str
    updated_at: str
    updated_by: str

    def to_api_dict(self) -> dict[str, Any]:
        return {
            "project": self.project,
            "env": self.env,
            "key": self.key,
            "version": self.version,
            "envelope": dict(self.envelope),
            "updated_at": self.updated_at,
            "updated_by": self.updated_by,
        }


class VaultStorage:
    """Thread-safe SQLite zero-knowledge vault store."""

    SCHEMA_SQL = """
    CREATE TABLE IF NOT EXISTS secrets (
        project TEXT NOT NULL,
        env TEXT NOT NULL,
        key TEXT NOT NULL,
        version INTEGER NOT NULL,
        envelope_json TEXT NOT NULL,
        alg TEXT NOT NULL,
        salt TEXT NOT NULL,
        nonce TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        PRIMARY KEY (project, env, key)
    );

    CREATE TABLE IF NOT EXISTS tokens (
        token_id TEXT PRIMARY KEY,
        token_hash TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        role TEXT NOT NULL,
        project TEXT NOT NULL,
        env TEXT NOT NULL,
        created_at TEXT NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0
    );

    CREATE INDEX IF NOT EXISTS idx_secrets_project_env
        ON secrets (project, env);
    """

    def __init__(self, db_path: str | Path = "zero_vault.db") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(self.SCHEMA_SQL)
            self._conn.commit()
        self.audit = AuditChain(self._conn, lock=self._lock)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> VaultStorage:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Token management (SHA-256 hashed at rest)
    # ------------------------------------------------------------------
    def has_admin_token(self) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM tokens WHERE role = 'admin' AND revoked = 0 LIMIT 1"
            ).fetchone()
            return row is not None

    def create_token(
        self,
        *,
        name: str,
        role: str,
        project: str = "*",
        env: str = "*",
        actor: str = "system",
        raw_token: str | None = None,
    ) -> tuple[TokenRecord, str]:
        """Mint a scoped RBAC token, storing ONLY its SHA-256 hash."""
        if not isinstance(name, str) or not name.strip():
            raise StorageError("Token name must be a non-empty string")
        if role not in VALID_ROLES:
            raise StorageError(f"Invalid role {role!r}; expected one of {sorted(VALID_ROLES)}")
        validate_scope(project, "project")
        validate_scope(env, "env")

        plaintext_token = raw_token or f"zv_{secrets.token_urlsafe(32)}"
        if len(plaintext_token) < 16:
            raise StorageError("Token secret must be at least 16 characters")

        token_id = f"tok_{secrets.token_hex(8)}"
        digest = hash_token(plaintext_token)
        created_at = utc_now_iso()

        with self._lock:
            try:
                self._conn.execute(
                    """
                    INSERT INTO tokens
                        (token_id, token_hash, name, role, project, env, created_at, revoked)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (token_id, digest, name.strip(), role, project, env, created_at),
                )
                self._conn.commit()
            except sqlite3.IntegrityError as exc:
                raise StorageError("Duplicate token hash collision") from exc

            self.audit.append(
                actor=actor,
                action="token.create",
                resource=f"token/{token_id}",
                meta={
                    "name": name.strip(),
                    "role": role,
                    "project": project,
                    "env": env,
                },
            )

        record = TokenRecord(
            token_id=token_id,
            token_hash=digest,
            name=name.strip(),
            role=role,
            project=project,
            env=env,
            created_at=created_at,
            revoked=False,
        )
        return record, plaintext_token

    def authenticate_token(self, raw_token: str) -> TokenRecord | None:
        """Resolve a raw bearer token via constant-time SHA-256 hash verification."""
        if not raw_token:
            return None
        candidate_hash = hash_token(raw_token)
        with self._lock:
            row = self._conn.execute(
                """
                SELECT token_id, token_hash, name, role, project, env, created_at, revoked
                FROM tokens
                WHERE token_hash = ?
                """,
                (candidate_hash,),
            ).fetchone()
        if row is None:
            return None
        stored_hash = str(row["token_hash"])
        if not hmac.compare_digest(stored_hash, candidate_hash):
            return None
        if bool(row["revoked"]):
            return None
        return TokenRecord(
            token_id=str(row["token_id"]),
            token_hash=stored_hash,
            name=str(row["name"]),
            role=str(row["role"]),
            project=str(row["project"]),
            env=str(row["env"]),
            created_at=str(row["created_at"]),
            revoked=bool(row["revoked"]),
        )

    def revoke_token(self, token_id: str, *, actor: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE tokens SET revoked = 1 WHERE token_id = ? AND revoked = 0",
                (token_id,),
            )
            self._conn.commit()
            changed = cur.rowcount > 0
            if changed:
                self.audit.append(
                    actor=actor,
                    action="token.revoke",
                    resource=f"token/{token_id}",
                    meta={},
                )
            return changed

    # ------------------------------------------------------------------
    # Zero-knowledge secret envelope storage
    # ------------------------------------------------------------------
    def put_secret(
        self,
        *,
        project: str,
        env: str,
        key: str,
        envelope: Mapping[str, Any] | EncryptedEnvelope,
        actor: str,
    ) -> SecretRecord:
        """Store a validated encrypted envelope and increment its version."""
        validate_identifier(project, "project")
        validate_identifier(env, "env")
        validate_identifier(key, "key")

        try:
            validated = (
                envelope
                if isinstance(envelope, EncryptedEnvelope)
                else EncryptedEnvelope.from_dict(envelope)
            )
        except DecryptionError as exc:
            raise StorageError(f"Rejected invalid encrypted envelope: {exc}") from exc

        envelope_dict = validated.to_dict()
        envelope_json = validated.to_json()
        now = utc_now_iso()

        with self._lock:
            existing = self._conn.execute(
                "SELECT version FROM secrets WHERE project = ? AND env = ? AND key = ?",
                (project, env, key),
            ).fetchone()
            next_version = 1 if existing is None else int(existing["version"]) + 1

            self._conn.execute(
                """
                INSERT INTO secrets
                    (project, env, key, version, envelope_json, alg, salt, nonce, updated_at, updated_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project, env, key) DO UPDATE SET
                    version = excluded.version,
                    envelope_json = excluded.envelope_json,
                    alg = excluded.alg,
                    salt = excluded.salt,
                    nonce = excluded.nonce,
                    updated_at = excluded.updated_at,
                    updated_by = excluded.updated_by
                """,
                (
                    project,
                    env,
                    key,
                    next_version,
                    envelope_json,
                    validated.alg,
                    validated.salt,
                    validated.nonce,
                    now,
                    actor,
                ),
            )
            self._conn.commit()

            self.audit.append(
                actor=actor,
                action="secret.put",
                resource=f"{project}/{env}/{key}",
                meta={"version": next_version, "alg": validated.alg},
            )

        return SecretRecord(
            project=project,
            env=env,
            key=key,
            version=next_version,
            envelope=envelope_dict,
            alg=validated.alg,
            salt=validated.salt,
            nonce=validated.nonce,
            updated_at=now,
            updated_by=actor,
        )

    def get_secret(
        self,
        *,
        project: str,
        env: str,
        key: str,
        actor: str,
    ) -> SecretRecord | None:
        validate_identifier(project, "project")
        validate_identifier(env, "env")
        validate_identifier(key, "key")

        with self._lock:
            row = self._conn.execute(
                """
                SELECT project, env, key, version, envelope_json, alg, salt, nonce, updated_at, updated_by
                FROM secrets
                WHERE project = ? AND env = ? AND key = ?
                """,
                (project, env, key),
            ).fetchone()
            self.audit.append(
                actor=actor,
                action="secret.get",
                resource=f"{project}/{env}/{key}",
                meta={"found": row is not None},
            )

        if row is None:
            return None
        return self._row_to_secret(row)

    def list_secrets(
        self,
        *,
        project: str,
        env: str,
        actor: str,
    ) -> list[SecretRecord]:
        validate_identifier(project, "project")
        validate_identifier(env, "env")

        with self._lock:
            rows = self._conn.execute(
                """
                SELECT project, env, key, version, envelope_json, alg, salt, nonce, updated_at, updated_by
                FROM secrets
                WHERE project = ? AND env = ?
                ORDER BY key ASC
                """,
                (project, env),
            ).fetchall()
            self.audit.append(
                actor=actor,
                action="secret.list",
                resource=f"{project}/{env}",
                meta={"count": len(rows)},
            )

        return [self._row_to_secret(r) for r in rows]

    def delete_secret(
        self,
        *,
        project: str,
        env: str,
        key: str,
        actor: str,
    ) -> bool:
        validate_identifier(project, "project")
        validate_identifier(env, "env")
        validate_identifier(key, "key")

        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM secrets WHERE project = ? AND env = ? AND key = ?",
                (project, env, key),
            )
            self._conn.commit()
            deleted = cur.rowcount > 0
            self.audit.append(
                actor=actor,
                action="secret.delete",
                resource=f"{project}/{env}/{key}",
                meta={"deleted": deleted},
            )
            return deleted

    def record_auth_event(
        self,
        *,
        actor: str,
        action: str,
        resource: str,
        meta: dict[str, Any] | None = None,
    ) -> None:
        self.audit.append(actor=actor, action=action, resource=resource, meta=meta)

    def verify_audit(self) -> AuditVerificationResult:
        return self.audit.verify_chain()

    @staticmethod
    def _row_to_secret(row: sqlite3.Row) -> SecretRecord:
        return SecretRecord(
            project=str(row["project"]),
            env=str(row["env"]),
            key=str(row["key"]),
            version=int(row["version"]),
            envelope=json.loads(str(row["envelope_json"])),
            alg=str(row["alg"]),
            salt=str(row["salt"]),
            nonce=str(row["nonce"]),
            updated_at=str(row["updated_at"]),
            updated_by=str(row["updated_by"]),
        )
