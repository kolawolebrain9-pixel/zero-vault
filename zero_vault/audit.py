"""SHA-256 hash-chained tamper-evident audit log for ZeroVault.

Every security-relevant vault operation appends an immutable record linking to
the previous record's SHA-256 digest:

    entry_hash = SHA-256(canonical_json([
        prev_hash, seq, timestamp, actor, action, resource, meta_json
    ]))

Any retrospective modification, insertion, reordering, or deletion of historical
entries breaks the cryptographic chain and is detected down to the exact
sequence number by ``AuditChain.verify_chain()``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

GENESIS_HASH = "0" * 64


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with microsecond precision."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def canonical_meta_json(meta: dict[str, Any] | None) -> str:
    """Deterministically serialize audit metadata to canonical compact JSON."""
    return json.dumps(meta or {}, sort_keys=True, separators=(",", ":"))


def compute_entry_hash(
    *,
    prev_hash: str,
    seq: int,
    timestamp: str,
    actor: str,
    action: str,
    resource: str,
    meta_json: str,
) -> str:
    """Compute the SHA-256 digest committing to all fields of an audit entry."""
    canonical_record = json.dumps(
        [prev_hash, seq, timestamp, actor, action, resource, meta_json],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical_record).hexdigest()


@dataclass(frozen=True)
class AuditEntry:
    """Single immutable record in the hash-chained audit log."""

    seq: int
    timestamp: str
    actor: str
    action: str
    resource: str
    meta: dict[str, Any]
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "actor": self.actor,
            "action": self.action,
            "resource": self.resource,
            "meta": dict(self.meta),
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


@dataclass(frozen=True)
class AuditVerificationResult:
    """Outcome of walking and verifying the entire audit hash chain."""

    valid: bool
    checked_entries: int
    head_hash: str
    first_invalid_seq: int | None = None
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "checked_entries": self.checked_entries,
            "head_hash": self.head_hash,
            "first_invalid_seq": self.first_invalid_seq,
            "reason": self.reason,
        }


class AuditChain:
    """Append-only SHA-256 hash-chained audit ledger backed by SQLite."""

    SCHEMA_SQL = """
    CREATE TABLE IF NOT EXISTS audit_log (
        seq INTEGER PRIMARY KEY,
        timestamp TEXT NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        resource TEXT NOT NULL,
        meta_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
    );
    """

    def __init__(
        self,
        conn: sqlite3.Connection,
        lock: threading.RLock | None = None,
    ) -> None:
        self._conn = conn
        self._lock = lock or threading.RLock()
        self.init_schema()

    def init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(self.SCHEMA_SQL)
            self._conn.commit()

    def append(
        self,
        *,
        actor: str,
        action: str,
        resource: str,
        meta: dict[str, Any] | None = None,
        timestamp: str | None = None,
    ) -> AuditEntry:
        """Append a new hash-linked audit entry atomically."""
        ts = timestamp or utc_now_iso()
        meta_dict = dict(meta or {})
        meta_json = canonical_meta_json(meta_dict)

        with self._lock:
            row = self._conn.execute(
                "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            if row is None:
                next_seq = 1
                prev_hash = GENESIS_HASH
            else:
                next_seq = int(row[0]) + 1
                prev_hash = str(row[1])

            entry_hash = compute_entry_hash(
                prev_hash=prev_hash,
                seq=next_seq,
                timestamp=ts,
                actor=actor,
                action=action,
                resource=resource,
                meta_json=meta_json,
            )
            self._conn.execute(
                """
                INSERT INTO audit_log
                    (seq, timestamp, actor, action, resource, meta_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (next_seq, ts, actor, action, resource, meta_json, prev_hash, entry_hash),
            )
            self._conn.commit()

        return AuditEntry(
            seq=next_seq,
            timestamp=ts,
            actor=actor,
            action=action,
            resource=resource,
            meta=meta_dict,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def list_entries(self, *, limit: int = 100, offset: int = 0) -> list[AuditEntry]:
        """Return audit entries ordered ascending by sequence number."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT seq, timestamp, actor, action, resource, meta_json, prev_hash, entry_hash
                FROM audit_log
                ORDER BY seq ASC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()

        entries: list[AuditEntry] = []
        for row in rows:
            try:
                parsed_meta = json.loads(row[5])
            except json.JSONDecodeError:
                parsed_meta = {"_raw": row[5]}
            entries.append(
                AuditEntry(
                    seq=int(row[0]),
                    timestamp=str(row[1]),
                    actor=str(row[2]),
                    action=str(row[3]),
                    resource=str(row[4]),
                    meta=parsed_meta if isinstance(parsed_meta, dict) else {},
                    prev_hash=str(row[6]),
                    entry_hash=str(row[7]),
                )
            )
        return entries

    def verify_chain(self) -> AuditVerificationResult:
        """Walk the entire audit ledger and pinpoint the first invalid sequence if tampered."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT seq, timestamp, actor, action, resource, meta_json, prev_hash, entry_hash
                FROM audit_log
                ORDER BY seq ASC
                """
            ).fetchall()

        expected_seq = 1
        expected_prev_hash = GENESIS_HASH
        checked = 0

        for row in rows:
            seq = int(row[0])
            timestamp = str(row[1])
            actor = str(row[2])
            action = str(row[3])
            resource = str(row[4])
            meta_json = str(row[5])
            prev_hash = str(row[6])
            entry_hash = str(row[7])

            if seq != expected_seq:
                return AuditVerificationResult(
                    valid=False,
                    checked_entries=checked,
                    head_hash=expected_prev_hash,
                    first_invalid_seq=expected_seq,
                    reason=(
                        f"Missing or deleted audit entry at seq {expected_seq} "
                        f"(next stored seq is {seq})"
                    ),
                )

            if not hmac.compare_digest(prev_hash, expected_prev_hash):
                return AuditVerificationResult(
                    valid=False,
                    checked_entries=checked,
                    head_hash=expected_prev_hash,
                    first_invalid_seq=seq,
                    reason=f"Broken prev_hash chain link at seq {seq}",
                )

            recomputed = compute_entry_hash(
                prev_hash=prev_hash,
                seq=seq,
                timestamp=timestamp,
                actor=actor,
                action=action,
                resource=resource,
                meta_json=meta_json,
            )
            if not hmac.compare_digest(entry_hash, recomputed):
                return AuditVerificationResult(
                    valid=False,
                    checked_entries=checked,
                    head_hash=expected_prev_hash,
                    first_invalid_seq=seq,
                    reason=f"Tampered audit record detected at seq {seq}: entry_hash mismatch",
                )

            expected_prev_hash = entry_hash
            expected_seq += 1
            checked += 1

        return AuditVerificationResult(
            valid=True,
            checked_entries=checked,
            head_hash=expected_prev_hash,
            first_invalid_seq=None,
            reason=None,
        )
