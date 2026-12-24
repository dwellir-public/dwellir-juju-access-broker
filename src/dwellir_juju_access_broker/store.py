"""Durable leases, local API keys, and an append-only audit trail."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import stat
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

TOKEN = re.compile(r"jab\.([A-Za-z0-9_-]{8,48})\.([A-Za-z0-9_-]{32,64})\Z")
KEY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
logger = logging.getLogger(__name__)


class Store:
    def __init__(
        self, path: Path, audit_log: Path | None = None, *, audit_public_read: bool = False
    ) -> None:
        self.path = path
        self.audit_log = audit_log or path.with_suffix(".audit.jsonl")
        self.audit_public_read = audit_public_read

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=5000")
        try:
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if stat.S_IMODE(self.path.parent.stat().st_mode) & 0o077:
            raise PermissionError("Database directory must be private")
        if not self.path.exists():
            descriptor = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(descriptor)
        if stat.S_IMODE(self.path.stat().st_mode) & 0o077:
            raise PermissionError("Database file must be private")
        self.audit_log.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        directory_mode = stat.S_IMODE(self.audit_log.parent.stat().st_mode)
        if self.audit_public_read:
            if directory_mode != 0o755:
                os.chmod(self.audit_log.parent, 0o755)  # noqa: S103 - Alloy needs traversal
        elif directory_mode & 0o077:
            raise PermissionError("Audit log directory must be private")
        self._open_audit_log().close()
        with self.connect() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS api_keys (
                    key_id TEXT PRIMARY KEY, subject TEXT NOT NULL, secret_hash BLOB NOT NULL,
                    name TEXT, created_at REAL NOT NULL, last_used_at REAL, revoked_at REAL
                );
                CREATE TABLE IF NOT EXISTS targets (
                    controller TEXT NOT NULL, model_uuid TEXT NOT NULL, model_name TEXT NOT NULL,
                    juju_user TEXT NOT NULL, expected_role TEXT NOT NULL, state TEXT NOT NULL,
                    PRIMARY KEY (controller, model_uuid, juju_user)
                );
                CREATE TABLE IF NOT EXISTS leases (
                    lease_id TEXT PRIMARY KEY, subject TEXT NOT NULL, key_id TEXT NOT NULL,
                    request_id TEXT NOT NULL, controller TEXT NOT NULL,
                    model_uuid TEXT NOT NULL, model_name TEXT NOT NULL,
                    juju_user TEXT NOT NULL, role TEXT NOT NULL, reason TEXT NOT NULL,
                    issued_at REAL NOT NULL, expires_at REAL, state TEXT NOT NULL,
                    UNIQUE (subject, request_id)
                );
                CREATE INDEX IF NOT EXISTS leases_target
                    ON leases (controller, model_uuid, juju_user, state);
                CREATE INDEX IF NOT EXISTS leases_subject_state
                    ON leases (subject, state, issued_at);
                CREATE TABLE IF NOT EXISTS audit (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL,
                    event TEXT NOT NULL, subject TEXT, key_id TEXT, lease_id TEXT,
                    detail TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
                    BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
                CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
                    BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
                CREATE INDEX IF NOT EXISTS audit_lease_event_at
                    ON audit (lease_id, event, at);
                CREATE TABLE IF NOT EXISTS feedback (
                    feedback_id TEXT PRIMARY KEY, created_at REAL NOT NULL,
                    subject TEXT NOT NULL, key_id TEXT NOT NULL,
                    category TEXT NOT NULL, severity TEXT NOT NULL,
                    tool_name TEXT, user_requested INTEGER NOT NULL,
                    message TEXT NOT NULL, server_version TEXT NOT NULL,
                    delivery_status TEXT NOT NULL, linear_issue_id TEXT,
                    linear_issue_identifier TEXT, linear_issue_url TEXT,
                    delivery_error TEXT
                );
                CREATE INDEX IF NOT EXISTS feedback_key_created
                    ON feedback (key_id, created_at);
                CREATE INDEX IF NOT EXISTS feedback_created
                    ON feedback (created_at);
            """)
            key_columns = {row["name"] for row in db.execute("PRAGMA table_info(api_keys)")}
            if "name" not in key_columns:
                db.execute("ALTER TABLE api_keys ADD COLUMN name TEXT")
            if "last_used_at" not in key_columns:
                db.execute("ALTER TABLE api_keys ADD COLUMN last_used_at REAL")
            db.execute("UPDATE api_keys SET name='legacy-' || key_id WHERE name IS NULL")
            db.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS api_keys_active_name "
                "ON api_keys(name) WHERE revoked_at IS NULL"
            )

    def audit(
        self,
        event: str,
        *,
        subject: str | None = None,
        key_id: str | None = None,
        lease_id: str | None = None,
        detail: dict[str, Any] | None = None,
    ) -> None:
        occurred_at = time.time()
        record = {
            "at": occurred_at,
            "timestamp": datetime.fromtimestamp(occurred_at, UTC).isoformat(),
            "event": event,
            "subject": subject,
            "key_id": key_id,
            "lease_id": lease_id,
            "detail": detail or {},
        }
        with self.connect() as db:
            cursor = db.execute(
                "INSERT INTO audit (at,event,subject,key_id,lease_id,detail) VALUES (?,?,?,?,?,?)",
                (
                    occurred_at,
                    event,
                    subject,
                    key_id,
                    lease_id,
                    json.dumps(detail or {}, sort_keys=True, separators=(",", ":")),
                ),
            )
            record["sequence"] = cursor.lastrowid
        self._mirror_audit(record)

    def _mirror_audit(self, record: dict[str, Any]) -> None:
        """Keep the JSONL mirror best effort after the SQLite commit."""
        try:
            with self._open_audit_log() as output:
                output.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
        except OSError:
            logger.exception("Audit logfile write failed; SQLite audit remains authoritative")

    def prune_removed_subject_keys(self, active_subjects: set[str]) -> int:
        """Delete keys for withdrawn subjects, retaining leases and append-only audit history."""
        records: list[dict[str, Any]] = []
        with self.connect() as db:
            rows = db.execute("SELECT key_id,name,subject FROM api_keys").fetchall()
            for row in rows:
                if row["subject"] in active_subjects:
                    continue
                occurred_at = time.time()
                detail = {"name": row["name"], "reason": "subject_removed"}
                db.execute("DELETE FROM api_keys WHERE key_id=?", (row["key_id"],))
                cursor = db.execute(
                    "INSERT INTO audit (at,event,subject,key_id,lease_id,detail) "
                    "VALUES (?,?,?,?,NULL,?)",
                    (
                        occurred_at,
                        "key_removed",
                        row["subject"],
                        row["key_id"],
                        json.dumps(detail, sort_keys=True, separators=(",", ":")),
                    ),
                )
                records.append(
                    {
                        "at": occurred_at,
                        "timestamp": datetime.fromtimestamp(occurred_at, UTC).isoformat(),
                        "event": "key_removed",
                        "subject": row["subject"],
                        "key_id": row["key_id"],
                        "lease_id": None,
                        "detail": detail,
                        "sequence": cursor.lastrowid,
                    }
                )
        for record in records:
            self._mirror_audit(record)
        return len(records)

    def _open_audit_log(self) -> TextIO:
        """Open the JSONL audit file without following symlinks or leaking writes."""
        descriptor = os.open(
            self.audit_log,
            os.O_CREAT | os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW,
            0o600,
        )
        expected_mode = 0o644 if self.audit_public_read else 0o600
        actual_mode = stat.S_IMODE(os.fstat(descriptor).st_mode)
        if actual_mode != expected_mode:
            os.fchmod(descriptor, expected_mode)
        if stat.S_IMODE(os.fstat(descriptor).st_mode) != expected_mode:
            os.close(descriptor)
            raise PermissionError("Audit logfile has unexpected permissions")
        return os.fdopen(descriptor, "a")

    def metric_snapshot(self) -> dict[str, object]:
        """Return bounded, non-identifying operational counts from durable state."""
        with self.connect() as db:
            leases = db.execute("SELECT state, COUNT(*) FROM leases GROUP BY state").fetchall()
            targets = db.execute("SELECT state, COUNT(*) FROM targets GROUP BY state").fetchall()
            events = db.execute("SELECT event, COUNT(*) FROM audit GROUP BY event").fetchall()
            row = db.execute("SELECT COALESCE(MAX(at), 0) FROM audit").fetchone()
        return {
            "leases": {str(state): count for state, count in leases},
            "targets": {str(state): count for state, count in targets},
            "events": {str(event): count for event, count in events},
            "last_audit_at": float(row[0]),
        }

    def lease_counts(self, subject: str) -> dict[str, int]:
        """Count one requester's leases by state without exposing lease details."""
        with self.connect() as db:
            rows = db.execute(
                "SELECT state, COUNT(*) AS count FROM leases WHERE subject=? GROUP BY state",
                (subject,),
            ).fetchall()
        return {row["state"]: row["count"] for row in rows}

    def latest_audit_sequence(self) -> int:
        with self.connect() as db:
            row = db.execute("SELECT COALESCE(MAX(sequence), 0) FROM audit").fetchone()
        return int(row[0])

    def audit_after(self, sequence: int, limit: int = 100) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                "SELECT sequence,at,event,subject,key_id,lease_id,detail "
                "FROM audit WHERE sequence>? ORDER BY sequence LIMIT ?",
                (sequence, limit),
            ).fetchall()
        return [{**dict(row), "detail": json.loads(row["detail"])} for row in rows]

    def create_key(self, subject: str, name: str) -> tuple[str, str]:
        if not KEY_NAME.fullmatch(name):
            raise ValueError("Key name must be 1-64 letters, numbers, dots, underscores or dashes")
        key_id = secrets.token_urlsafe(12)
        secret = secrets.token_urlsafe(32)
        try:
            with self.connect() as db:
                db.execute(
                    "INSERT INTO api_keys "
                    "(key_id,subject,secret_hash,name,created_at,last_used_at,revoked_at) "
                    "VALUES (?,?,?,?,?,NULL,NULL)",
                    (key_id, subject, hashlib.sha256(secret.encode()).digest(), name, time.time()),
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError("An active key already uses this name") from exc
        self.audit("key_created", subject=subject, key_id=key_id, detail={"name": name})
        return key_id, f"jab.{key_id}.{secret}"

    def authenticate(self, token: str) -> tuple[str, str] | None:
        match = TOKEN.fullmatch(token)
        if not match:
            return None
        key_id, secret = match.groups()
        with self.connect() as db:
            row = db.execute(
                "SELECT subject,secret_hash,revoked_at FROM api_keys WHERE key_id=?", (key_id,)
            ).fetchone()
            if row is None or row["revoked_at"] is not None:
                return None
            secret_digest = hashlib.sha256(secret.encode()).digest()
            if not hmac.compare_digest(secret_digest, row["secret_hash"]):
                return None
            updated = db.execute(
                "UPDATE api_keys SET last_used_at=? WHERE key_id=? AND revoked_at IS NULL",
                (time.time(), key_id),
            )
            if updated.rowcount != 1:
                return None
            return row["subject"], key_id

    def revoke_key(self, key_id: str) -> None:
        with self.connect() as db:
            row = db.execute("SELECT subject FROM api_keys WHERE key_id=?", (key_id,)).fetchone()
            if row is None:
                raise ValueError("Unknown key ID")
            db.execute("UPDATE api_keys SET revoked_at=? WHERE key_id=?", (time.time(), key_id))
            db.execute(
                "UPDATE leases SET state='release_pending' WHERE key_id=? "
                "AND state IN ('requested','active')",
                (key_id,),
            )
        self.audit("key_revoked", subject=row["subject"], key_id=key_id)

    def list_keys(self, limit: int = 100) -> list[dict[str, Any]]:
        """List key metadata without returning bearer secrets or their hashes."""
        if not 1 <= limit <= 1000:
            raise ValueError("Key list limit must be between 1 and 1000")
        with self.connect() as db:
            rows = db.execute(
                "SELECT key_id,name,subject,created_at,last_used_at,revoked_at FROM api_keys "
                "ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def key_name(self, key_id: str) -> str | None:
        with self.connect() as db:
            row = db.execute("SELECT name FROM api_keys WHERE key_id=?", (key_id,)).fetchone()
        return None if row is None else row["name"]

    def count_recent_feedback(self, key_id: str, since: float) -> int:
        with self.connect() as db:
            row = db.execute(
                "SELECT COUNT(*) FROM feedback WHERE key_id=? AND created_at>=?",
                (key_id, since),
            ).fetchone()
        return int(row[0])

    def put_feedback(
        self,
        *,
        feedback_id: str,
        created_at: float,
        subject: str,
        key_id: str,
        category: str,
        severity: str,
        tool_name: str | None,
        user_requested: bool,
        message: str,
        server_version: str,
        delivery_status: str,
    ) -> None:
        with self.connect() as db:
            db.execute(
                "INSERT INTO feedback "
                "(feedback_id,created_at,subject,key_id,category,severity,tool_name,"
                "user_requested,message,server_version,delivery_status) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    feedback_id,
                    created_at,
                    subject,
                    key_id,
                    category,
                    severity,
                    tool_name,
                    1 if user_requested else 0,
                    message,
                    server_version,
                    delivery_status,
                ),
            )

    def update_feedback_delivery(
        self,
        feedback_id: str,
        *,
        delivery_status: str,
        linear_issue_id: str | None = None,
        linear_issue_identifier: str | None = None,
        linear_issue_url: str | None = None,
        delivery_error: str | None = None,
    ) -> None:
        with self.connect() as db:
            db.execute(
                "UPDATE feedback SET delivery_status=?, linear_issue_id=?, "
                "linear_issue_identifier=?, linear_issue_url=?, delivery_error=? "
                "WHERE feedback_id=?",
                (
                    delivery_status,
                    linear_issue_id,
                    linear_issue_identifier,
                    linear_issue_url,
                    delivery_error,
                    feedback_id,
                ),
            )

    def list_feedback(self, limit: int = 20) -> list[dict[str, Any]]:
        """List recent feedback submissions in reverse chronological order."""
        if not 1 <= limit <= 500:
            raise ValueError("Feedback list limit must be between 1 and 500")
        with self.connect() as db:
            rows = db.execute(
                "SELECT feedback_id,created_at,subject,key_id,category,severity,tool_name,"
                "user_requested,message,server_version,delivery_status,linear_issue_id,"
                "linear_issue_identifier,linear_issue_url,delivery_error "
                "FROM feedback ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [{**dict(row), "user_requested": bool(row["user_requested"])} for row in rows]

    def get_target(self, controller: str, model_uuid: str, juju_user: str) -> sqlite3.Row | None:
        with self.connect() as db:
            return db.execute(
                "SELECT * FROM targets WHERE controller=? AND model_uuid=? AND juju_user=?",
                (controller, model_uuid, juju_user),
            ).fetchone()

    def put_target(
        self,
        controller: str,
        model_uuid: str,
        model_name: str,
        juju_user: str,
        expected_role: str,
        state: str = "managed",
    ) -> None:
        with self.connect() as db:
            db.execute(
                """INSERT INTO targets VALUES (?,?,?,?,?,?)
                   ON CONFLICT(controller,model_uuid,juju_user) DO UPDATE SET
                     model_name=excluded.model_name, expected_role=excluded.expected_role,
                     state=excluded.state""",
                (controller, model_uuid, model_name, juju_user, expected_role, state),
            )

    def all_targets(self) -> list[sqlite3.Row]:
        with self.connect() as db:
            return db.execute("SELECT * FROM targets").fetchall()

    def delete_target(self, controller: str, model_uuid: str, juju_user: str) -> None:
        with self.connect() as db:
            db.execute(
                "DELETE FROM targets WHERE controller=? AND model_uuid=? AND juju_user=?",
                (controller, model_uuid, juju_user),
            )

    def get_lease(self, lease_id: str) -> sqlite3.Row | None:
        with self.connect() as db:
            return db.execute("SELECT * FROM leases WHERE lease_id=?", (lease_id,)).fetchone()

    def get_request(self, subject: str, request_id: str) -> sqlite3.Row | None:
        with self.connect() as db:
            return db.execute(
                "SELECT * FROM leases WHERE subject=? AND request_id=?", (subject, request_id)
            ).fetchone()

    def put_lease(self, values: tuple[Any, ...]) -> None:
        with self.connect() as db:
            db.execute("INSERT INTO leases VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", values)

    def set_lease_state(self, lease_id: str, state: str) -> None:
        with self.connect() as db:
            db.execute("UPDATE leases SET state=? WHERE lease_id=?", (state, lease_id))

    def update_expiry(self, lease_id: str, expires_at: float | None) -> None:
        with self.connect() as db:
            db.execute("UPDATE leases SET expires_at=? WHERE lease_id=?", (expires_at, lease_id))

    def leases_for_target(
        self, controller: str, model_uuid: str, juju_user: str
    ) -> list[sqlite3.Row]:
        with self.connect() as db:
            return db.execute(
                """SELECT * FROM leases WHERE controller=? AND model_uuid=? AND juju_user=?
                   AND state IN ('requested','active','release_pending')""",
                (controller, model_uuid, juju_user),
            ).fetchall()

    def leases_for_subject(self, subject: str, recent_closed: int = 0) -> list[dict[str, Any]]:
        """List all open leases and an optional bounded set of recently closed leases."""
        with self.connect() as db:
            open_rows = db.execute(
                """SELECT lease_id,controller,model_name,model_uuid,juju_user,role,reason,
                          issued_at,expires_at,state FROM leases WHERE subject=?
                   AND state IN ('requested','active','release_pending')
                   ORDER BY issued_at DESC""",
                (subject,),
            ).fetchall()
            closed_rows = (
                db.execute(
                    """SELECT l.lease_id,l.controller,l.model_name,l.model_uuid,l.juju_user,
                          l.role,l.reason,l.issued_at,l.expires_at,l.state,
                          (SELECT MAX(a.at) FROM audit AS a
                           WHERE a.lease_id=l.lease_id
                             AND a.event IN ('release_verified','lease_closed_model_removed'))
                          AS closed_at
                   FROM leases AS l WHERE l.subject=? AND l.state='closed'
                   ORDER BY COALESCE(closed_at, l.issued_at) DESC LIMIT ?""",
                    (subject, recent_closed),
                ).fetchall()
                if recent_closed
                else []
            )
        return [dict(row) for row in (*open_rows, *closed_rows)]
