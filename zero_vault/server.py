"""Zero-knowledge HTTP Vault API server with RBAC and tamper-evident audit logging.

Built directly on Python's ``http.server.ThreadingHTTPServer`` so it runs cleanly
with zero web-framework dependencies across Python 3.12+.

Endpoints:
- ``GET  /health``                            - Liveness probe (unauthenticated)
- ``POST /v1/tokens``                         - Mint scoped RBAC bearer token (admin)
- ``PUT  /v1/secrets/{project}/{env}/{key}``  - Store encrypted envelope (write)
- ``GET  /v1/secrets/{project}/{env}``        - List encrypted envelopes (read)
- ``GET  /v1/secrets/{project}/{env}/{key}``  - Fetch encrypted envelope (read)
- ``DELETE /v1/secrets/{project}/{env}/{key}``- Delete secret envelope (write)
- ``GET  /v1/audit/verify``                   - Verify SHA-256 audit chain (admin)
- ``GET  /v1/audit/logs``                     - Inspect audit log entries (admin)
"""

from __future__ import annotations

import json
import logging
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .storage import StorageError, TokenRecord, VaultStorage

logger = logging.getLogger("zero_vault.server")

MAX_REQUEST_BODY_BYTES = 1024 * 1024  # 1 MiB
SERVICE_VERSION = "1.0.0"


class VaultHTTPServer(ThreadingHTTPServer):
    """Multi-threaded HTTP server carrying a shared thread-safe VaultStorage."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        storage: VaultStorage,
        *,
        quiet: bool = False,
    ) -> None:
        self.storage = storage
        self.quiet = quiet
        super().__init__(server_address, VaultRequestHandler)

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            self.storage.close()


class VaultRequestHandler(BaseHTTPRequestHandler):
    """HTTP request router enforcing Bearer authentication and scoped RBAC."""

    protocol_version = "HTTP/1.1"
    server: VaultHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:
        if not getattr(self.server, "quiet", False):
            logger.info("%s - %s", self.address_string(), format % args)

    # ------------------------------------------------------------------
    # Response & request helpers
    # ------------------------------------------------------------------
    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(self, status: int, error: str, detail: str | None = None) -> None:
        payload: dict[str, Any] = {"error": error}
        if detail:
            payload["detail"] = detail
        self._send_json(status, payload)

    def _read_json_body(self) -> dict[str, Any] | None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "missing_content_length")
            return None
        try:
            length = int(raw_len)
        except ValueError:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "invalid_content_length")
            return None
        if length < 0 or length > MAX_REQUEST_BODY_BYTES:
            self._send_error_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                "payload_too_large",
                f"Maximum request body is {MAX_REQUEST_BODY_BYTES} bytes",
            )
            return None
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "invalid_json", str(exc))
            return None
        if not isinstance(parsed, dict):
            self._send_error_json(
                HTTPStatus.BAD_REQUEST,
                "invalid_json",
                "JSON body must be an object",
            )
            return None
        return parsed

    def _authenticate(self, resource: str) -> TokenRecord | None:
        auth_header = self.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            self._send_error_json(
                HTTPStatus.UNAUTHORIZED,
                "unauthorized",
                "Missing or malformed Authorization: Bearer <token> header",
            )
            return None
        raw_token = auth_header[7:].strip()
        token = self.server.storage.authenticate_token(raw_token)
        if token is None:
            self.server.storage.record_auth_event(
                actor="anonymous",
                action="auth.invalid_token",
                resource=resource,
                meta={"client": self.client_address[0]},
            )
            self._send_error_json(
                HTTPStatus.UNAUTHORIZED,
                "unauthorized",
                "Invalid or revoked bearer token",
            )
            return None
        return token

    def _authorize(
        self,
        token: TokenRecord,
        required_role: str,
        *,
        resource: str,
        project: str | None = None,
        env: str | None = None,
    ) -> bool:
        if token.allows(required_role, project=project, env=env):
            return True
        self.server.storage.record_auth_event(
            actor=f"{token.token_id}:{token.name}",
            action="auth.denied",
            resource=resource,
            meta={
                "required_role": required_role,
                "token_role": token.role,
                "token_project": token.project,
                "token_env": token.env,
            },
        )
        self._send_error_json(
            HTTPStatus.FORBIDDEN,
            "forbidden",
            f"Token '{token.name}' lacks '{required_role}' permission for {resource}",
        )
        return False

    @staticmethod
    def _parse_path(raw_path: str) -> tuple[list[str], dict[str, list[str]]]:
        parsed = urlparse(raw_path)
        segments = [unquote(seg) for seg in parsed.path.split("/") if seg]
        query = parse_qs(parsed.query)
        return segments, query

    @staticmethod
    def _actor_label(token: TokenRecord) -> str:
        return f"{token.token_id}:{token.name}"

    # ------------------------------------------------------------------
    # HTTP method handlers
    # ------------------------------------------------------------------
    def do_GET(self) -> None:
        segments, query = self._parse_path(self.path)

        if segments == ["health"]:
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "service": "zero-vault",
                    "version": SERVICE_VERSION,
                },
            )
            return

        if segments == ["v1", "audit", "verify"]:
            token = self._authenticate("audit/verify")
            if token is None:
                return
            if not self._authorize(token, "admin", resource="audit/verify"):
                return
            result = self.server.storage.verify_audit()
            self._send_json(HTTPStatus.OK, result.to_dict())
            return

        if segments == ["v1", "audit", "logs"]:
            token = self._authenticate("audit/logs")
            if token is None:
                return
            if not self._authorize(token, "admin", resource="audit/logs"):
                return
            try:
                limit = max(1, min(1000, int(query.get("limit", ["100"])[0])))
                offset = max(0, int(query.get("offset", ["0"])[0]))
            except ValueError:
                self._send_error_json(HTTPStatus.BAD_REQUEST, "invalid_query_params")
                return
            entries = self.server.storage.audit.list_entries(limit=limit, offset=offset)
            self._send_json(
                HTTPStatus.OK,
                {
                    "count": len(entries),
                    "entries": [e.to_dict() for e in entries],
                },
            )
            return

        if len(segments) == 4 and segments[:2] == ["v1", "secrets"]:
            _, _, project, env = segments
            resource = f"{project}/{env}"
            token = self._authenticate(resource)
            if token is None:
                return
            if not self._authorize(token, "read", resource=resource, project=project, env=env):
                return
            try:
                records = self.server.storage.list_secrets(
                    project=project,
                    env=env,
                    actor=self._actor_label(token),
                )
            except StorageError as exc:
                self._send_error_json(HTTPStatus.BAD_REQUEST, "invalid_request", str(exc))
                return
            self._send_json(
                HTTPStatus.OK,
                {
                    "project": project,
                    "env": env,
                    "secrets": {
                        rec.key: {
                            "version": rec.version,
                            "envelope": rec.envelope,
                            "updated_at": rec.updated_at,
                            "updated_by": rec.updated_by,
                        }
                        for rec in records
                    },
                },
            )
            return

        if len(segments) == 5 and segments[:2] == ["v1", "secrets"]:
            _, _, project, env, key = segments
            resource = f"{project}/{env}/{key}"
            token = self._authenticate(resource)
            if token is None:
                return
            if not self._authorize(token, "read", resource=resource, project=project, env=env):
                return
            try:
                rec = self.server.storage.get_secret(
                    project=project,
                    env=env,
                    key=key,
                    actor=self._actor_label(token),
                )
            except StorageError as exc:
                self._send_error_json(HTTPStatus.BAD_REQUEST, "invalid_request", str(exc))
                return
            if rec is None:
                self._send_error_json(HTTPStatus.NOT_FOUND, "not_found", f"Secret {resource} not found")
                return
            self._send_json(HTTPStatus.OK, rec.to_api_dict())
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, "not_found", f"Unknown route: {self.path}")

    def do_POST(self) -> None:
        segments, _ = self._parse_path(self.path)

        if segments == ["v1", "tokens"]:
            token = self._authenticate("v1/tokens")
            if token is None:
                return
            if not self._authorize(token, "admin", resource="v1/tokens"):
                return
            body = self._read_json_body()
            if body is None:
                return

            name = body.get("name")
            role = body.get("role")
            project = body.get("project", "*")
            env = body.get("env", "*")
            try:
                record, raw_token = self.server.storage.create_token(
                    name=name,  # type: ignore[arg-type]
                    role=role,  # type: ignore[arg-type]
                    project=project,
                    env=env,
                    actor=self._actor_label(token),
                )
            except StorageError as exc:
                self._send_error_json(HTTPStatus.BAD_REQUEST, "invalid_request", str(exc))
                return

            payload = record.to_public_dict()
            payload["token"] = raw_token
            self._send_json(HTTPStatus.CREATED, payload)
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, "not_found", f"Unknown route: {self.path}")

    def do_PUT(self) -> None:
        segments, _ = self._parse_path(self.path)

        if len(segments) == 5 and segments[:2] == ["v1", "secrets"]:
            _, _, project, env, key = segments
            resource = f"{project}/{env}/{key}"
            token = self._authenticate(resource)
            if token is None:
                return
            if not self._authorize(token, "write", resource=resource, project=project, env=env):
                return
            body = self._read_json_body()
            if body is None:
                return

            envelope = body.get("envelope") if "envelope" in body else body
            if not isinstance(envelope, dict):
                self._send_error_json(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_envelope",
                    "Request body must contain a valid encrypted envelope object",
                )
                return

            try:
                rec = self.server.storage.put_secret(
                    project=project,
                    env=env,
                    key=key,
                    envelope=envelope,
                    actor=self._actor_label(token),
                )
            except StorageError as exc:
                self._send_error_json(HTTPStatus.BAD_REQUEST, "invalid_request", str(exc))
                return

            self._send_json(
                HTTPStatus.OK,
                {
                    "project": rec.project,
                    "env": rec.env,
                    "key": rec.key,
                    "version": rec.version,
                    "alg": rec.alg,
                    "updated_at": rec.updated_at,
                },
            )
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, "not_found", f"Unknown route: {self.path}")

    def do_DELETE(self) -> None:
        segments, _ = self._parse_path(self.path)

        if len(segments) == 5 and segments[:2] == ["v1", "secrets"]:
            _, _, project, env, key = segments
            resource = f"{project}/{env}/{key}"
            token = self._authenticate(resource)
            if token is None:
                return
            if not self._authorize(token, "write", resource=resource, project=project, env=env):
                return
            try:
                deleted = self.server.storage.delete_secret(
                    project=project,
                    env=env,
                    key=key,
                    actor=self._actor_label(token),
                )
            except StorageError as exc:
                self._send_error_json(HTTPStatus.BAD_REQUEST, "invalid_request", str(exc))
                return
            if not deleted:
                self._send_error_json(HTTPStatus.NOT_FOUND, "not_found", f"Secret {resource} not found")
                return
            self._send_json(
                HTTPStatus.OK,
                {
                    "deleted": True,
                    "project": project,
                    "env": env,
                    "key": key,
                },
            )
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, "not_found", f"Unknown route: {self.path}")


def create_server(
    host: str = "127.0.0.1",
    port: int = 8443,
    db_path: str | Path = "zero_vault.db",
    *,
    bootstrap_admin_token: str | None = None,
    quiet: bool = False,
) -> tuple[VaultHTTPServer, str | None]:
    """Create a VaultHTTPServer, bootstrapping an initial admin token if none exists."""
    storage = VaultStorage(db_path)
    minted_admin_token: str | None = None
    if not storage.has_admin_token():
        _, minted_admin_token = storage.create_token(
            name="bootstrap-admin",
            role="admin",
            project="*",
            env="*",
            actor="system:bootstrap",
            raw_token=bootstrap_admin_token,
        )
    server = VaultHTTPServer((host, port), storage, quiet=quiet)
    return server, minted_admin_token
