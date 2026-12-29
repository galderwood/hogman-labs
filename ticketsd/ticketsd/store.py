"""SQLite WAL ACID ticket, artifact, and append-only event store.

Enforces hard coordination and security invariants outside the LLM:
- Atomic CAS (`expected_version`) returning current row on 409 Conflict
- Server-authoritative lease timestamps captured inside the write lock
- Hard `owner != checker` separation (zero self-grading, checking actor_id and peer_id)
- Strict role boundaries for human approvals (`Agent -> Human` HITL) and acceptance_checks
- Append-only `ticket_events` (monotonic `seq` + race-free generation wakeup) and `rejected_attempts`
- Hard D-56 quotas on tickets, comments, per-ticket artifacts, and total artifact storage
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

VALID_KINDS = {"work", "human_approval"}
VALID_STATUSES = {"open", "claimed", "in_review", "blocked_human", "stalled", "done", "canceled"}
VALID_VERDICTS = {"pass", "reject"}
VALID_HUMAN_ACTIONS = {"approve", "reopen", "cancel"}
VALID_ROLES = {"human", "admin", "worker", "checker", "coordinator"}

SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
SAFE_CONTENT_TYPE_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}(?:; *charset=[A-Za-z0-9._-]+)?$"
)
MAX_INT64 = (1 << 63) - 1
_UMASK_LOCK = threading.Lock()


class TicketStoreError(Exception):
    status_code = 400


class ValidationError(TicketStoreError):
    status_code = 400


class ForbiddenError(TicketStoreError):
    status_code = 403


class NotFoundError(TicketStoreError):
    status_code = 404


class ConflictError(TicketStoreError):
    status_code = 409

    def __init__(self, message: str, current: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.current = current


def _now_unix() -> float:
    return time.time()


def _utc_iso(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts if ts is not None else time.time()))


def _require_str(val: Any, name: str, *, min_len: int = 1, max_len: int = 4000) -> str:
    if not isinstance(val, str):
        raise ValidationError(f"{name} must be a string")
    cleaned = val.strip()
    if len(cleaned) < min_len or len(cleaned) > max_len:
        raise ValidationError(f"{name} length must be {min_len}..={max_len}")
    return cleaned


def _require_int(val: Any, name: str, *, min_val: int, max_val: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValidationError(f"{name} must be an integer")
    if val < min_val or val > max_val:
        raise ValidationError(f"{name} must be in {min_val}..={max_val}")
    return val


def _require_str_list(
    val: Any, name: str, *, max_items: int = 32, max_item_len: int = 512
) -> list[str]:
    if val is None:
        return []
    if not isinstance(val, list):
        raise ValidationError(f"{name} must be an array of strings")
    if len(val) > max_items:
        raise ValidationError(f"{name} exceeds max {max_items} items")
    out: list[str] = []
    for item in val:
        if not isinstance(item, str):
            raise ValidationError(f"every entry in {name} must be a string")
        cleaned = item.strip()
        if not cleaned:
            continue
        if len(cleaned) > max_item_len:
            raise ValidationError(f"{name} entry exceeds {max_item_len} chars")
        out.append(cleaned)
    return out


class TicketStore:
    """Thread-safe SQLite WAL store with monotonic race-free event bus notifications."""

    def __init__(
        self,
        db_path: Path,
        *,
        max_artifact_bytes: int = 16 * 1024 * 1024,
        max_total_artifact_bytes: int = 256 * 1024 * 1024,
        max_artifacts_per_ticket: int = 32,
        max_comments_per_ticket: int = 200,
        max_tickets: int = 1000,
        default_lease_s: int = 300,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.db_path.parent, 0o700)
        except OSError:
            pass
        self.max_artifact_bytes = max_artifact_bytes
        self.max_total_artifact_bytes = max_total_artifact_bytes
        self.max_artifacts_per_ticket = max_artifacts_per_ticket
        self.max_comments_per_ticket = max_comments_per_ticket
        self.max_tickets = max_tickets
        self.default_lease_s = default_lease_s
        self._write_lock = threading.Lock()
        self._event_cond = threading.Condition()
        self._event_gen = 0
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout=30000")
            conn.execute("PRAGMA foreign_keys=ON")
            return conn
        except Exception:
            conn.close()
            raise

    def _init_schema(self) -> None:
        with self._write_lock:
            with _UMASK_LOCK:
                old_umask = os.umask(0o177)
                try:
                    conn = self._connect()
                finally:
                    os.umask(old_umask)
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS tickets (
                        ticket_id TEXT PRIMARY KEY,
                        kind TEXT NOT NULL,
                        parent_id TEXT,
                        title TEXT NOT NULL,
                        spec TEXT NOT NULL,
                        acceptance_checks_json TEXT NOT NULL,
                        priority INTEGER NOT NULL DEFAULT 2,
                        status TEXT NOT NULL,
                        version INTEGER NOT NULL DEFAULT 1,
                        created_by_actor TEXT NOT NULL,
                        created_by_peer TEXT,
                        owner_actor_id TEXT,
                        owner_peer_id TEXT,
                        owner_auth_mode TEXT,
                        lease_expires_at REAL,
                        attempt_count INTEGER NOT NULL DEFAULT 0,
                        max_attempts INTEGER NOT NULL DEFAULT 3,
                        last_submission_json TEXT,
                        resolution_json TEXT,
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL,
                        FOREIGN KEY (parent_id) REFERENCES tickets(ticket_id)
                    );

                    CREATE INDEX IF NOT EXISTS idx_tickets_status_priority
                        ON tickets(status, priority, created_at);

                    CREATE TABLE IF NOT EXISTS rejected_attempts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ticket_id TEXT NOT NULL,
                        attempt_num INTEGER NOT NULL,
                        worker_actor_id TEXT NOT NULL,
                        worker_peer_id TEXT,
                        checker_actor_id TEXT NOT NULL,
                        checker_peer_id TEXT,
                        reason TEXT NOT NULL,
                        artifact_ids_json TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        FOREIGN KEY (ticket_id) REFERENCES tickets(ticket_id)
                    );

                    CREATE INDEX IF NOT EXISTS idx_rejected_ticket
                        ON rejected_attempts(ticket_id, attempt_num);

                    CREATE TABLE IF NOT EXISTS comments (
                        comment_id TEXT PRIMARY KEY,
                        ticket_id TEXT NOT NULL,
                        actor_id TEXT NOT NULL,
                        actor_role TEXT NOT NULL,
                        peer_id TEXT,
                        body TEXT NOT NULL,
                        artifact_ids_json TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        FOREIGN KEY (ticket_id) REFERENCES tickets(ticket_id)
                    );

                    CREATE INDEX IF NOT EXISTS idx_comments_ticket
                        ON comments(ticket_id, created_at);

                    CREATE TABLE IF NOT EXISTS artifacts (
                        artifact_id TEXT PRIMARY KEY,
                        ticket_id TEXT NOT NULL,
                        filename TEXT NOT NULL,
                        content_type TEXT NOT NULL,
                        sha256 TEXT NOT NULL,
                        size_bytes INTEGER NOT NULL,
                        uploaded_by_actor TEXT NOT NULL,
                        uploaded_by_peer TEXT,
                        data BLOB NOT NULL,
                        created_at REAL NOT NULL,
                        FOREIGN KEY (ticket_id) REFERENCES tickets(ticket_id)
                    );

                    CREATE INDEX IF NOT EXISTS idx_artifacts_ticket
                        ON artifacts(ticket_id, created_at);

                    CREATE TABLE IF NOT EXISTS ticket_events (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts REAL NOT NULL,
                        ticket_id TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        actor_id TEXT NOT NULL,
                        actor_role TEXT NOT NULL,
                        peer_id TEXT,
                        payload_json TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_events_ticket
                        ON ticket_events(ticket_id, seq);
                    """
                )
                for p in (self.db_path, Path(f"{self.db_path}-wal"), Path(f"{self.db_path}-shm")):
                    if p.exists():
                        os.chmod(p, 0o600)
            finally:
                conn.close()

    def _safe_rollback(self, conn: sqlite3.Connection) -> None:
        if conn.in_transaction:
            conn.execute("ROLLBACK")

    def notify_event(self) -> None:
        with self._event_cond:
            self._event_gen += 1
            self._event_cond.notify_all()

    def _append_event(
        self,
        conn: sqlite3.Connection,
        *,
        ts: float,
        ticket_id: str,
        event_type: str,
        actor_id: str,
        actor_role: str,
        peer_id: str | None,
        payload: dict[str, Any],
    ) -> int:
        cur = conn.execute(
            """
            INSERT INTO ticket_events (ts, ticket_id, event_type, actor_id, actor_role, peer_id, payload_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, ticket_id, event_type, actor_id, actor_role, peer_id, json.dumps(payload, sort_keys=True)),
        )
        return int(cur.lastrowid)

    def _row_to_ticket(
        self,
        conn: sqlite3.Connection,
        row: sqlite3.Row,
        *,
        now: float,
        include_details: bool = False,
    ) -> dict[str, Any]:
        lease_exp = row["lease_expires_at"]
        lease_expired = bool(row["status"] == "claimed" and lease_exp is not None and lease_exp <= now)
        ticket: dict[str, Any] = {
            "ticket_id": row["ticket_id"],
            "kind": row["kind"],
            "parent_id": row["parent_id"],
            "title": row["title"],
            "spec": row["spec"],
            "acceptance_checks": json.loads(row["acceptance_checks_json"]),
            "priority": int(row["priority"]),
            "status": row["status"],
            "version": int(row["version"]),
            "created_by_actor": row["created_by_actor"],
            "created_by_peer": row["created_by_peer"],
            "owner_actor_id": row["owner_actor_id"],
            "owner_peer_id": row["owner_peer_id"],
            "lease_expires_at": lease_exp,
            "lease_expired": lease_expired,
            "attempt_count": int(row["attempt_count"]),
            "max_attempts": int(row["max_attempts"]),
            "last_submission": json.loads(row["last_submission_json"]) if row["last_submission_json"] else None,
            "resolution": json.loads(row["resolution_json"]) if row["resolution_json"] else None,
            "created_at": row["created_at"],
            "created_at_iso": _utc_iso(row["created_at"]),
            "updated_at": row["updated_at"],
            "updated_at_iso": _utc_iso(row["updated_at"]),
            "server_now": now,
        }
        if include_details:
            rej_rows = conn.execute(
                """
                SELECT attempt_num, worker_actor_id, worker_peer_id, checker_actor_id,
                       checker_peer_id, reason, artifact_ids_json, created_at
                FROM rejected_attempts WHERE ticket_id = ? ORDER BY attempt_num ASC, id ASC LIMIT 50
                """,
                (row["ticket_id"],),
            ).fetchall()
            ticket["rejected_attempts"] = [
                {
                    "attempt_num": int(r["attempt_num"]),
                    "worker_actor_id": r["worker_actor_id"],
                    "worker_peer_id": r["worker_peer_id"],
                    "checker_actor_id": r["checker_actor_id"],
                    "checker_peer_id": r["checker_peer_id"],
                    "reason": r["reason"],
                    "artifact_ids": json.loads(r["artifact_ids_json"]),
                    "created_at": r["created_at"],
                }
                for r in rej_rows
            ]

            cmt_rows = conn.execute(
                """
                SELECT comment_id, actor_id, actor_role, peer_id, body, artifact_ids_json, created_at
                FROM comments WHERE ticket_id = ? ORDER BY created_at ASC LIMIT ?
                """,
                (row["ticket_id"], self.max_comments_per_ticket),
            ).fetchall()
            ticket["comments"] = [
                {
                    "comment_id": r["comment_id"],
                    "actor_id": r["actor_id"],
                    "actor_role": r["actor_role"],
                    "peer_id": r["peer_id"],
                    "body": r["body"],
                    "artifact_ids": json.loads(r["artifact_ids_json"]),
                    "created_at": r["created_at"],
                }
                for r in cmt_rows
            ]

            art_rows = conn.execute(
                """
                SELECT artifact_id, filename, content_type, sha256, size_bytes,
                       uploaded_by_actor, uploaded_by_peer, created_at
                FROM artifacts WHERE ticket_id = ? ORDER BY created_at ASC LIMIT ?
                """,
                (row["ticket_id"], self.max_artifacts_per_ticket),
            ).fetchall()
            ticket["artifacts"] = [
                {
                    "artifact_id": r["artifact_id"],
                    "filename": r["filename"],
                    "content_type": r["content_type"],
                    "sha256": r["sha256"],
                    "size_bytes": int(r["size_bytes"]),
                    "uploaded_by_actor": r["uploaded_by_actor"],
                    "uploaded_by_peer": r["uploaded_by_peer"],
                    "created_at": r["created_at"],
                }
                for r in art_rows
            ]
        return ticket

    def _fetch_ticket_row(self, conn: sqlite3.Connection, ticket_id: str) -> sqlite3.Row:
        if not isinstance(ticket_id, str) or not ticket_id:
            raise ValidationError("ticket_id must be a non-empty string")
        row = conn.execute("SELECT * FROM tickets WHERE ticket_id = ?", (ticket_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"Ticket {ticket_id!r} not found")
        return row

    def _check_expected_version(
        self, conn: sqlite3.Connection, row: sqlite3.Row, expected_version: Any, *, now: float
    ) -> None:
        if expected_version is not None:
            exp = _require_int(expected_version, "expected_version", min_val=1, max_val=MAX_INT64)
            if int(row["version"]) != exp:
                raise ConflictError(
                    f"Version mismatch: expected {exp}, current is {row['version']}",
                    current=self._row_to_ticket(conn, row, now=now, include_details=True),
                )

    def _verify_artifacts_exist(self, conn: sqlite3.Connection, ticket_id: str, art_ids: list[str]) -> None:
        for aid in art_ids:
            found = conn.execute(
                "SELECT 1 FROM artifacts WHERE artifact_id = ? AND ticket_id = ?",
                (aid, ticket_id),
            ).fetchone()
            if found is None:
                raise ValidationError(f"Artifact {aid!r} does not exist on ticket {ticket_id}")

    def create_ticket(
        self,
        *,
        actor_id: str,
        actor_role: str,
        peer_id: str | None,
        title: Any,
        spec: Any,
        kind: Any = "work",
        parent_id: Any = None,
        acceptance_checks: Any = None,
        priority: Any = 2,
        max_attempts: Any = 3,
    ) -> dict[str, Any]:
        if actor_role not in VALID_ROLES:
            raise ForbiddenError(f"Unknown role {actor_role!r}")
        kind_str = _require_str(kind, "kind", min_len=1, max_len=32)
        if kind_str not in VALID_KINDS:
            raise ValidationError(f"Invalid ticket kind {kind_str!r}; expected one of {sorted(VALID_KINDS)}")
        title_str = _require_str(title, "title", min_len=1, max_len=200)
        spec_str = _require_str(spec, "spec", min_len=1, max_len=32768)
        if parent_id is not None and not isinstance(parent_id, str):
            raise ValidationError("parent_id must be a string or null")
        checks = _require_str_list(acceptance_checks, "acceptance_checks", max_items=32, max_item_len=512)
        prio = _require_int(priority, "priority", min_val=1, max_val=5)
        max_att = _require_int(max_attempts, "max_attempts", min_val=1, max_val=10)

        # Prevent prompt-injected worker/checker from injecting shell acceptance_checks or forging linked HITL tickets.
        if checks and actor_role not in {"human", "admin", "coordinator"}:
            raise ForbiddenError("Only human/admin/coordinator may set acceptance_checks on tickets")
        if kind_str == "human_approval" and parent_id is not None and actor_role not in {"human", "admin", "coordinator"}:
            raise ForbiddenError("Use /escalate to create linked human_approval tickets")

        prefix = "H" if kind_str == "human_approval" else "T"
        ticket_id = f"{prefix}-{uuid.uuid4().hex[:8]}"

        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                now = _now_unix()
                cnt = int(conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0])
                if cnt >= self.max_tickets:
                    err = ValidationError(f"Ticket quota reached ({cnt} >= {self.max_tickets})")
                    err.status_code = 429
                    raise err
                if parent_id is not None:
                    self._fetch_ticket_row(conn, parent_id)
                conn.execute(
                    """
                    INSERT INTO tickets (
                        ticket_id, kind, parent_id, title, spec, acceptance_checks_json,
                        priority, status, version, created_by_actor, created_by_peer,
                        owner_actor_id, owner_peer_id, owner_auth_mode, lease_expires_at,
                        attempt_count, max_attempts, last_submission_json, resolution_json,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', 1, ?, ?, NULL, NULL, NULL, NULL, 0, ?, NULL, NULL, ?, ?)
                    """,
                    (
                        ticket_id,
                        kind_str,
                        parent_id,
                        title_str,
                        spec_str,
                        json.dumps(checks),
                        prio,
                        actor_id,
                        peer_id,
                        max_att,
                        now,
                        now,
                    ),
                )
                seq = self._append_event(
                    conn,
                    ts=now,
                    ticket_id=ticket_id,
                    event_type="ticket_created",
                    actor_id=actor_id,
                    actor_role=actor_role,
                    peer_id=peer_id,
                    payload={"kind": kind_str, "parent_id": parent_id, "title": title_str, "priority": prio},
                )
                row = self._fetch_ticket_row(conn, ticket_id)
                result = self._row_to_ticket(conn, row, now=now, include_details=True)
                result["event_seq"] = seq
                conn.execute("COMMIT")
            except Exception:
                self._safe_rollback(conn)
                raise
            finally:
                conn.close()
        self.notify_event()
        return result

    def get_ticket(self, ticket_id: str) -> dict[str, Any]:
        conn = self._connect()
        try:
            conn.execute("BEGIN")
            now = _now_unix()
            row = self._fetch_ticket_row(conn, ticket_id)
            res = self._row_to_ticket(conn, row, now=now, include_details=True)
            conn.execute("COMMIT")
            return res
        except Exception:
            self._safe_rollback(conn)
            raise
        finally:
            conn.close()

    def list_tickets(
        self,
        *,
        status: str | None = None,
        kind: str | None = None,
        owner_actor_id: str | None = None,
        claimable_only: bool = False,
        limit: Any = 100,
    ) -> dict[str, Any]:
        lim = _require_int(limit, "limit", min_val=1, max_val=500)
        if status is not None and status not in VALID_STATUSES:
            raise ValidationError(f"Invalid status filter {status!r}")
        if kind is not None and kind not in VALID_KINDS:
            raise ValidationError(f"Invalid kind filter {kind!r}")

        conn = self._connect()
        try:
            conn.execute("BEGIN")
            now = _now_unix()
            clauses: list[str] = []
            params: list[Any] = []
            if claimable_only:
                clauses.append(
                    "(status = 'open' OR (status = 'claimed' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?))"
                )
                params.append(now)
            elif status is not None:
                clauses.append("status = ?")
                params.append(status)
            if kind is not None:
                clauses.append("kind = ?")
                params.append(kind)
            if owner_actor_id is not None:
                clauses.append("owner_actor_id = ?")
                params.append(owner_actor_id)

            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            head_row = conn.execute("SELECT COALESCE(MAX(seq), 0) AS head_seq FROM ticket_events").fetchone()
            rows = conn.execute(
                f"SELECT * FROM tickets {where} ORDER BY priority ASC, created_at ASC LIMIT ?",
                (*params, lim),
            ).fetchall()
            items = [self._row_to_ticket(conn, r, now=now, include_details=False) for r in rows]
            conn.execute("COMMIT")
            return {
                "head_seq": int(head_row["head_seq"]),
                "server_now": now,
                "tickets": items,
            }
        except Exception:
            self._safe_rollback(conn)
            raise
        finally:
            conn.close()

    def claim_ticket(
        self,
        *,
        ticket_id: str,
        actor_id: str,
        actor_role: str,
        peer_id: str | None,
        auth_mode: str = "hogman_identity",
        expected_version: Any = None,
        lease_seconds: Any = None,
    ) -> dict[str, Any]:
        if actor_role not in {"worker", "human", "admin", "coordinator"}:
            raise ForbiddenError(f"Role {actor_role!r} cannot claim tickets")
        lease_s = (
            self.default_lease_s
            if lease_seconds is None
            else _require_int(lease_seconds, "lease_seconds", min_val=1, max_val=3600)
        )

        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                now = _now_unix()
                row = self._fetch_ticket_row(conn, ticket_id)
                self._check_expected_version(conn, row, expected_version, now=now)
                if row["kind"] != "work":
                    raise ValidationError("Only 'work' tickets can be claimed by workers")
                status = row["status"]
                lease_exp = row["lease_expires_at"]
                reclaimable = status == "claimed" and lease_exp is not None and lease_exp <= now
                same_owner_renew = status == "claimed" and row["owner_actor_id"] == actor_id
                if status != "open" and not reclaimable and not same_owner_renew:
                    raise ConflictError(
                        f"Ticket {ticket_id} is {status!r} (owner={row['owner_actor_id']!r}) and cannot be claimed",
                        current=self._row_to_ticket(conn, row, now=now, include_details=True),
                    )
                new_version = int(row["version"]) + 1
                new_lease_exp = now + lease_s
                conn.execute(
                    """
                    UPDATE tickets
                    SET status = 'claimed', version = ?, owner_actor_id = ?, owner_peer_id = ?,
                        owner_auth_mode = ?, lease_expires_at = ?, updated_at = ?
                    WHERE ticket_id = ?
                    """,
                    (new_version, actor_id, peer_id, auth_mode, new_lease_exp, now, ticket_id),
                )
                ev_type = "ticket_lease_renewed" if same_owner_renew else "ticket_claimed"
                seq = self._append_event(
                    conn,
                    ts=now,
                    ticket_id=ticket_id,
                    event_type=ev_type,
                    actor_id=actor_id,
                    actor_role=actor_role,
                    peer_id=peer_id,
                    payload={"version": new_version, "lease_expires_at": new_lease_exp, "reclaimed": reclaimable},
                )
                updated = self._fetch_ticket_row(conn, ticket_id)
                result = self._row_to_ticket(conn, updated, now=now, include_details=True)
                result["event_seq"] = seq
                conn.execute("COMMIT")
            except Exception:
                self._safe_rollback(conn)
                raise
            finally:
                conn.close()
        self.notify_event()
        return result

    def release_ticket(
        self,
        *,
        ticket_id: str,
        actor_id: str,
        actor_role: str,
        peer_id: str | None,
        reason: Any = "released",
        expected_version: Any = None,
    ) -> dict[str, Any]:
        reason_str = _require_str(reason, "reason", min_len=1, max_len=500)
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                now = _now_unix()
                row = self._fetch_ticket_row(conn, ticket_id)
                self._check_expected_version(conn, row, expected_version, now=now)
                if row["status"] != "claimed":
                    raise ConflictError(
                        f"Ticket {ticket_id} is {row['status']!r}, not 'claimed'",
                        current=self._row_to_ticket(conn, row, now=now, include_details=True),
                    )
                if row["owner_actor_id"] != actor_id and actor_role not in {"human", "admin"}:
                    raise ForbiddenError("Only the current owner (or human/admin) can release a claimed ticket")
                new_version = int(row["version"]) + 1
                conn.execute(
                    """
                    UPDATE tickets
                    SET status = 'open', version = ?, owner_actor_id = NULL, owner_peer_id = NULL,
                        owner_auth_mode = NULL, lease_expires_at = NULL, updated_at = ?
                    WHERE ticket_id = ?
                    """,
                    (new_version, now, ticket_id),
                )
                seq = self._append_event(
                    conn,
                    ts=now,
                    ticket_id=ticket_id,
                    event_type="ticket_released",
                    actor_id=actor_id,
                    actor_role=actor_role,
                    peer_id=peer_id,
                    payload={"version": new_version, "reason": reason_str},
                )
                updated = self._fetch_ticket_row(conn, ticket_id)
                result = self._row_to_ticket(conn, updated, now=now, include_details=True)
                result["event_seq"] = seq
                conn.execute("COMMIT")
            except Exception:
                self._safe_rollback(conn)
                raise
            finally:
                conn.close()
        self.notify_event()
        return result

    def submit_ticket(
        self,
        *,
        ticket_id: str,
        actor_id: str,
        actor_role: str,
        peer_id: str | None,
        summary: Any,
        sensor_report: Any,
        artifact_ids: Any = None,
        workspace_artifact_id: Any = None,
        expected_version: Any = None,
    ) -> dict[str, Any]:
        if actor_role not in {"worker", "human", "admin", "coordinator"}:
            raise ForbiddenError(f"Role {actor_role!r} cannot submit work")
        summary_str = _require_str(summary, "summary", min_len=1, max_len=4000)
        if not isinstance(sensor_report, dict) or sensor_report.get("passed") is not True:
            raise ValidationError("Cannot submit work to in_review without sensor_report.passed == true")
        art_ids = _require_str_list(artifact_ids, "artifact_ids", max_items=32, max_item_len=128)
        ws_aid: str | None = None
        if workspace_artifact_id is not None:
            ws_aid = _require_str(workspace_artifact_id, "workspace_artifact_id", min_len=1, max_len=128)
            if ws_aid not in art_ids:
                art_ids.append(ws_aid)

        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                now = _now_unix()
                row = self._fetch_ticket_row(conn, ticket_id)
                self._check_expected_version(conn, row, expected_version, now=now)
                if row["status"] != "claimed":
                    raise ConflictError(
                        f"Ticket {ticket_id} must be 'claimed' to submit (currently {row['status']!r})",
                        current=self._row_to_ticket(conn, row, now=now, include_details=True),
                    )
                if row["owner_actor_id"] != actor_id:
                    raise ForbiddenError(
                        f"Only ticket owner {row['owner_actor_id']!r} may submit (caller={actor_id!r})"
                    )
                if row["lease_expires_at"] is not None and row["lease_expires_at"] <= now:
                    raise ConflictError(
                        "Lease expired before submit; re-claim ticket before submitting",
                        current=self._row_to_ticket(conn, row, now=now, include_details=True),
                    )
                self._verify_artifacts_exist(conn, ticket_id, art_ids)

                attempt_num = int(row["attempt_count"]) + 1
                submission = {
                    "attempt_num": attempt_num,
                    "worker_actor_id": actor_id,
                    "worker_peer_id": peer_id,
                    "summary": summary_str,
                    "sensor_report": sensor_report,
                    "artifact_ids": art_ids,
                    "workspace_artifact_id": ws_aid,
                    "submitted_at": now,
                }
                new_version = int(row["version"]) + 1
                conn.execute(
                    """
                    UPDATE tickets
                    SET status = 'in_review', version = ?, lease_expires_at = NULL,
                        last_submission_json = ?, updated_at = ?
                    WHERE ticket_id = ?
                    """,
                    (new_version, json.dumps(submission), now, ticket_id),
                )
                seq = self._append_event(
                    conn,
                    ts=now,
                    ticket_id=ticket_id,
                    event_type="ticket_submitted",
                    actor_id=actor_id,
                    actor_role=actor_role,
                    peer_id=peer_id,
                    payload={
                        "version": new_version,
                        "attempt_num": attempt_num,
                        "artifact_ids": art_ids,
                        "workspace_artifact_id": ws_aid,
                    },
                )
                updated = self._fetch_ticket_row(conn, ticket_id)
                result = self._row_to_ticket(conn, updated, now=now, include_details=True)
                result["event_seq"] = seq
                conn.execute("COMMIT")
            except Exception:
                self._safe_rollback(conn)
                raise
            finally:
                conn.close()
        self.notify_event()
        return result

    def verify_ticket(
        self,
        *,
        ticket_id: str,
        actor_id: str,
        actor_role: str,
        peer_id: str | None,
        auth_mode: str = "hogman_identity",
        verdict: Any,
        reason: Any,
        artifact_ids: Any = None,
        expected_version: Any = None,
    ) -> dict[str, Any]:
        """Independent checker verdict. Enforces HARD owner != checker outside the LLM."""
        if actor_role not in {"checker", "human", "admin"}:
            raise ForbiddenError(f"Role {actor_role!r} is not permitted to verify tickets (checker/human only)")
        verdict_str = _require_str(verdict, "verdict", min_len=1, max_len=16).lower()
        if verdict_str not in VALID_VERDICTS:
            raise ValidationError(f"Invalid verdict {verdict_str!r}; expected 'pass' or 'reject'")
        reason_str = _require_str(reason, "reason", min_len=1, max_len=4000)
        art_ids = _require_str_list(artifact_ids, "artifact_ids", max_items=32, max_item_len=128)

        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                now = _now_unix()
                row = self._fetch_ticket_row(conn, ticket_id)
                self._check_expected_version(conn, row, expected_version, now=now)
                if row["status"] != "in_review":
                    raise ConflictError(
                        f"Ticket {ticket_id} must be 'in_review' to verify (currently {row['status']!r})",
                        current=self._row_to_ticket(conn, row, now=now, include_details=True),
                    )
                # HARD INVARIANT: ZERO SELF-GRADING!
                if row["owner_actor_id"] == actor_id:
                    raise ForbiddenError(
                        f"Self-grading forbidden: checker {actor_id!r} cannot verify own ticket {ticket_id}"
                    )
                # If both came from the same peer_id WITHOUT distinct sub-role bearer tokens, refuse self-grade!
                if (
                    peer_id is not None
                    and row["owner_peer_id"] == peer_id
                    and not (auth_mode == "hogman_peer_plus_token" and row["owner_auth_mode"] == "hogman_peer_plus_token")
                ):
                    raise ForbiddenError(
                        f"Self-grading forbidden: same Hogman peer_id without distinct sub-role tokens on {ticket_id}"
                    )
                self._verify_artifacts_exist(conn, ticket_id, art_ids)

                new_version = int(row["version"]) + 1
                escalation_ticket_id: str | None = None

                if verdict_str == "pass":
                    resolution = {
                        "verdict": "pass",
                        "checker_actor_id": actor_id,
                        "checker_peer_id": peer_id,
                        "reason": reason_str,
                        "artifact_ids": art_ids,
                        "verified_at": now,
                    }
                    conn.execute(
                        """
                        UPDATE tickets
                        SET status = 'done', version = ?, resolution_json = ?, updated_at = ?
                        WHERE ticket_id = ?
                        """,
                        (new_version, json.dumps(resolution), now, ticket_id),
                    )
                    seq = self._append_event(
                        conn,
                        ts=now,
                        ticket_id=ticket_id,
                        event_type="ticket_verified_pass",
                        actor_id=actor_id,
                        actor_role=actor_role,
                        peer_id=peer_id,
                        payload={"version": new_version, "reason": reason_str[:500]},
                    )
                else:
                    new_attempts = int(row["attempt_count"]) + 1
                    conn.execute(
                        """
                        INSERT INTO rejected_attempts (
                            ticket_id, attempt_num, worker_actor_id, worker_peer_id,
                            checker_actor_id, checker_peer_id, reason, artifact_ids_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ticket_id,
                            new_attempts,
                            row["owner_actor_id"] or "unknown",
                            row["owner_peer_id"],
                            actor_id,
                            peer_id,
                            reason_str,
                            json.dumps(art_ids),
                            now,
                        ),
                    )
                    stalled = new_attempts >= int(row["max_attempts"])
                    next_status = "stalled" if stalled else "open"
                    conn.execute(
                        """
                        UPDATE tickets
                        SET status = ?, version = ?, owner_actor_id = NULL, owner_peer_id = NULL,
                            owner_auth_mode = NULL, lease_expires_at = NULL, attempt_count = ?, updated_at = ?
                        WHERE ticket_id = ?
                        """,
                        (next_status, new_version, new_attempts, now, ticket_id),
                    )
                    seq = self._append_event(
                        conn,
                        ts=now,
                        ticket_id=ticket_id,
                        event_type="ticket_stalled" if stalled else "ticket_verified_reject",
                        actor_id=actor_id,
                        actor_role=actor_role,
                        peer_id=peer_id,
                        payload={
                            "version": new_version,
                            "attempt_num": new_attempts,
                            "max_attempts": int(row["max_attempts"]),
                            "reason": reason_str[:500],
                        },
                    )
                    if stalled:
                        escalation_ticket_id = f"H-{uuid.uuid4().hex[:8]}"
                        esc_spec = (
                            f"Work ticket {ticket_id} reached max_attempts ({new_attempts}/{row['max_attempts']}).\n"
                            f"Latest checker rejection ({actor_id}): {reason_str}"
                        )
                        conn.execute(
                            """
                            INSERT INTO tickets (
                                ticket_id, kind, parent_id, title, spec, acceptance_checks_json,
                                priority, status, version, created_by_actor, created_by_peer,
                                owner_actor_id, owner_peer_id, owner_auth_mode, lease_expires_at,
                                attempt_count, max_attempts, last_submission_json, resolution_json,
                                created_at, updated_at
                            ) VALUES (?, 'human_approval', ?, ?, ?, '[]', 1, 'open', 1, ?, ?, NULL, NULL, NULL, NULL, 0, 1, NULL, NULL, ?, ?)
                            """,
                            (
                                escalation_ticket_id,
                                ticket_id,
                                f"[STALL] Human review needed for {ticket_id}",
                                esc_spec,
                                actor_id,
                                peer_id,
                                now,
                                now,
                            ),
                        )
                        self._append_event(
                            conn,
                            ts=now,
                            ticket_id=escalation_ticket_id,
                            event_type="ticket_created",
                            actor_id=actor_id,
                            actor_role=actor_role,
                            peer_id=peer_id,
                            payload={"kind": "human_approval", "parent_id": ticket_id},
                        )
                        seq = self._append_event(
                            conn,
                            ts=now,
                            ticket_id=ticket_id,
                            event_type="human_escalation",
                            actor_id=actor_id,
                            actor_role=actor_role,
                            peer_id=peer_id,
                            payload={"escalation_ticket_id": escalation_ticket_id, "cause": "max_attempts_stalled"},
                        )

                updated = self._fetch_ticket_row(conn, ticket_id)
                result = self._row_to_ticket(conn, updated, now=now, include_details=True)
                result["event_seq"] = seq
                if escalation_ticket_id:
                    result["escalation_ticket_id"] = escalation_ticket_id
                conn.execute("COMMIT")
            except Exception:
                self._safe_rollback(conn)
                raise
            finally:
                conn.close()
        self.notify_event()
        return result

    def escalate_to_human(
        self,
        *,
        ticket_id: str,
        actor_id: str,
        actor_role: str,
        peer_id: str | None,
        reason: Any,
        question: Any,
        target_status: Any = "blocked_human",
        expected_version: Any = None,
    ) -> dict[str, Any]:
        """Moves a work ticket to blocked_human or stalled and creates a linked Agent->Human approval ticket."""
        reason_str = _require_str(reason, "reason", min_len=1, max_len=2000)
        question_str = _require_str(question, "question", min_len=1, max_len=2000)
        dest_status = _require_str(target_status, "target_status", min_len=1, max_len=32)
        if dest_status not in {"blocked_human", "stalled"}:
            raise ValidationError("target_status must be 'blocked_human' or 'stalled'")

        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                now = _now_unix()
                row = self._fetch_ticket_row(conn, ticket_id)
                self._check_expected_version(conn, row, expected_version, now=now)
                if row["kind"] != "work":
                    raise ValidationError("Only 'work' tickets can be escalated to human")
                if row["status"] not in {"claimed", "open", "in_review"}:
                    raise ConflictError(
                        f"Ticket {ticket_id} in status {row['status']!r} cannot be escalated",
                        current=self._row_to_ticket(conn, row, now=now, include_details=True),
                    )
                if actor_role == "worker":
                    if row["status"] != "claimed" or row["owner_actor_id"] != actor_id:
                        raise ForbiddenError("Workers may only escalate claimed tickets they own")
                    if row["lease_expires_at"] is not None and row["lease_expires_at"] <= now:
                        raise ConflictError(
                            "Lease expired before escalate",
                            current=self._row_to_ticket(conn, row, now=now, include_details=True),
                        )
                elif actor_role == "checker":
                    if row["status"] != "in_review":
                        raise ForbiddenError("Checkers may only escalate in_review tickets")
                elif actor_role not in {"human", "admin", "coordinator"}:
                    raise ForbiddenError(f"Role {actor_role!r} cannot escalate tickets")

                new_version = int(row["version"]) + 1
                conn.execute(
                    """
                    UPDATE tickets
                    SET status = ?, version = ?, owner_actor_id = NULL, owner_peer_id = NULL,
                        owner_auth_mode = NULL, lease_expires_at = NULL, updated_at = ?
                    WHERE ticket_id = ?
                    """,
                    (dest_status, new_version, now, ticket_id),
                )
                esc_id = f"H-{uuid.uuid4().hex[:8]}"
                esc_spec = (
                    f"Escalated from {ticket_id} by {actor_id} ({actor_role}).\n"
                    f"Reason: {reason_str}\nQuestion: {question_str}"
                )
                tag = "[STALL]" if dest_status == "stalled" else "[HITL]"
                conn.execute(
                    """
                    INSERT INTO tickets (
                        ticket_id, kind, parent_id, title, spec, acceptance_checks_json,
                        priority, status, version, created_by_actor, created_by_peer,
                        owner_actor_id, owner_peer_id, owner_auth_mode, lease_expires_at,
                        attempt_count, max_attempts, last_submission_json, resolution_json,
                        created_at, updated_at
                    ) VALUES (?, 'human_approval', ?, ?, ?, '[]', 1, 'open', 1, ?, ?, NULL, NULL, NULL, NULL, 0, 1, NULL, NULL, ?, ?)
                    """,
                    (
                        esc_id,
                        ticket_id,
                        f"{tag} {row['title'][:120]}",
                        esc_spec,
                        actor_id,
                        peer_id,
                        now,
                        now,
                    ),
                )
                self._append_event(
                    conn,
                    ts=now,
                    ticket_id=esc_id,
                    event_type="ticket_created",
                    actor_id=actor_id,
                    actor_role=actor_role,
                    peer_id=peer_id,
                    payload={"kind": "human_approval", "parent_id": ticket_id},
                )
                seq = self._append_event(
                    conn,
                    ts=now,
                    ticket_id=ticket_id,
                    event_type="human_escalation",
                    actor_id=actor_id,
                    actor_role=actor_role,
                    peer_id=peer_id,
                    payload={
                        "version": new_version,
                        "escalation_ticket_id": esc_id,
                        "target_status": dest_status,
                        "reason": reason_str[:500],
                    },
                )
                updated = self._fetch_ticket_row(conn, ticket_id)
                result = self._row_to_ticket(conn, updated, now=now, include_details=True)
                result["escalation_ticket_id"] = esc_id
                result["event_seq"] = seq
                conn.execute("COMMIT")
            except Exception:
                self._safe_rollback(conn)
                raise
            finally:
                conn.close()
        self.notify_event()
        return result

    def human_decide(
        self,
        *,
        ticket_id: str,
        actor_id: str,
        actor_role: str,
        peer_id: str | None,
        action: Any,
        note: Any,
        extra_attempts: Any = 0,
        expected_version: Any = None,
    ) -> dict[str, Any]:
        """Strictly role human/admin: approve, reopen, or cancel; propagates human note to parent ticket."""
        if actor_role not in {"human", "admin"}:
            raise ForbiddenError(f"Only human/admin roles may issue human decisions (caller role={actor_role!r})")
        action_str = _require_str(action, "action", min_len=1, max_len=16).lower()
        if action_str not in VALID_HUMAN_ACTIONS:
            raise ValidationError(f"Invalid action {action_str!r}; expected one of {sorted(VALID_HUMAN_ACTIONS)}")
        note_str = _require_str(note, "note", min_len=1, max_len=4000)
        extra_att = _require_int(extra_attempts, "extra_attempts", min_val=0, max_val=5)

        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                now = _now_unix()
                row = self._fetch_ticket_row(conn, ticket_id)
                self._check_expected_version(conn, row, expected_version, now=now)
                resolution = {
                    "action": action_str,
                    "human_actor_id": actor_id,
                    "human_peer_id": peer_id,
                    "note": note_str,
                    "decided_at": now,
                }
                new_version = int(row["version"]) + 1

                # A resolved child `human_approval` ticket always transitions to terminal done/canceled
                # (never stays open where it could be re-triggered to bump parent max_attempts infinitely).
                if row["kind"] == "human_approval":
                    next_status = "canceled" if action_str == "cancel" else "done"
                    new_max_attempts = int(row["max_attempts"])
                else:
                    next_status = {"approve": "done", "reopen": "open", "cancel": "canceled"}[action_str]
                    base_max = int(row["max_attempts"]) + extra_att
                    new_max_attempts = max(base_max, int(row["attempt_count"]) + 1) if next_status == "open" else base_max

                conn.execute(
                    """
                    UPDATE tickets
                    SET status = ?, version = ?, owner_actor_id = NULL, owner_peer_id = NULL,
                        owner_auth_mode = NULL, lease_expires_at = NULL, max_attempts = ?,
                        resolution_json = ?, updated_at = ?
                    WHERE ticket_id = ?
                    """,
                    (next_status, new_version, new_max_attempts, json.dumps(resolution), now, ticket_id),
                )
                seq = self._append_event(
                    conn,
                    ts=now,
                    ticket_id=ticket_id,
                    event_type="human_decision",
                    actor_id=actor_id,
                    actor_role=actor_role,
                    peer_id=peer_id,
                    payload={"action": action_str, "next_status": next_status, "note": note_str[:500]},
                )

                # If resolving a child human_approval ticket, unblock parent AND record the human note in parent comments!
                if row["kind"] == "human_approval" and row["parent_id"] is not None:
                    parent = self._fetch_ticket_row(conn, row["parent_id"])
                    if parent["status"] in {"blocked_human", "stalled"}:
                        p_next = "canceled" if action_str == "cancel" else "open"
                        p_ver = int(parent["version"]) + 1
                        p_max = (
                            max(int(parent["max_attempts"]) + extra_att, int(parent["attempt_count"]) + 1)
                            if p_next == "open"
                            else int(parent["max_attempts"])
                        )
                        conn.execute(
                            """
                            UPDATE tickets
                            SET status = ?, version = ?, owner_actor_id = NULL, owner_peer_id = NULL,
                                owner_auth_mode = NULL, lease_expires_at = NULL, max_attempts = ?, updated_at = ?
                            WHERE ticket_id = ?
                            """,
                            (p_next, p_ver, p_max, now, parent["ticket_id"]),
                        )
                        cmt_id = f"C-{uuid.uuid4().hex[:8]}"
                        cmt_body = f"[HUMAN DECISION ({action_str}) via {ticket_id}]: {note_str}"
                        conn.execute(
                            """
                            INSERT INTO comments (comment_id, ticket_id, actor_id, actor_role, peer_id, body, artifact_ids_json, created_at)
                            VALUES (?, ?, ?, ?, ?, ?, '[]', ?)
                            """,
                            (cmt_id, parent["ticket_id"], actor_id, actor_role, peer_id, cmt_body[:8192], now),
                        )
                        seq = self._append_event(
                            conn,
                            ts=now,
                            ticket_id=parent["ticket_id"],
                            event_type="parent_unblocked_by_human",
                            actor_id=actor_id,
                            actor_role=actor_role,
                            peer_id=peer_id,
                            payload={
                                "source_approval_ticket": ticket_id,
                                "action": action_str,
                                "next_status": p_next,
                                "comment_id": cmt_id,
                            },
                        )

                updated = self._fetch_ticket_row(conn, ticket_id)
                result = self._row_to_ticket(conn, updated, now=now, include_details=True)
                result["event_seq"] = seq
                conn.execute("COMMIT")
            except Exception:
                self._safe_rollback(conn)
                raise
            finally:
                conn.close()
        self.notify_event()
        return result

    def add_comment(
        self,
        *,
        ticket_id: str,
        actor_id: str,
        actor_role: str,
        peer_id: str | None,
        body: Any,
        artifact_ids: Any = None,
    ) -> dict[str, Any]:
        body_str = _require_str(body, "body", min_len=1, max_len=8192)
        art_ids = _require_str_list(artifact_ids, "artifact_ids", max_items=32, max_item_len=128)
        comment_id = f"C-{uuid.uuid4().hex[:8]}"

        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                now = _now_unix()
                self._fetch_ticket_row(conn, ticket_id)
                cnt = int(conn.execute("SELECT COUNT(*) FROM comments WHERE ticket_id = ?", (ticket_id,)).fetchone()[0])
                if cnt >= self.max_comments_per_ticket:
                    err = ValidationError(f"Comment quota reached for ticket ({cnt} >= {self.max_comments_per_ticket})")
                    err.status_code = 429
                    raise err
                self._verify_artifacts_exist(conn, ticket_id, art_ids)
                conn.execute(
                    """
                    INSERT INTO comments (comment_id, ticket_id, actor_id, actor_role, peer_id, body, artifact_ids_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (comment_id, ticket_id, actor_id, actor_role, peer_id, body_str, json.dumps(art_ids), now),
                )
                seq = self._append_event(
                    conn,
                    ts=now,
                    ticket_id=ticket_id,
                    event_type="comment_added",
                    actor_id=actor_id,
                    actor_role=actor_role,
                    peer_id=peer_id,
                    payload={"comment_id": comment_id},
                )
                conn.execute("COMMIT")
            except Exception:
                self._safe_rollback(conn)
                raise
            finally:
                conn.close()
        self.notify_event()
        return {"comment_id": comment_id, "ticket_id": ticket_id, "event_seq": seq, "created_at": now}

    def put_artifact(
        self,
        *,
        ticket_id: str,
        actor_id: str,
        actor_role: str,
        peer_id: str | None,
        filename: Any,
        content_type: Any,
        data: bytes,
    ) -> dict[str, Any]:
        if not isinstance(filename, str):
            raise ValidationError("filename must be a string")
        clean_name = Path(filename.strip()).name
        if clean_name in ("", ".", "..") or not SAFE_FILENAME_RE.fullmatch(clean_name):
            raise ValidationError("filename must match ^[A-Za-z0-9._-]{1,128}$ (no CR/LF, paths, or non-ASCII)")
        ctype = (content_type if isinstance(content_type, str) else "").strip() or "application/octet-stream"
        if not SAFE_CONTENT_TYPE_RE.fullmatch(ctype):
            raise ValidationError("invalid Content-Type header value")
        if len(data) > self.max_artifact_bytes:
            err = ValidationError(f"artifact exceeds max_artifact_bytes ({len(data)} > {self.max_artifact_bytes})")
            err.status_code = 413
            raise err
        digest = hashlib.sha256(data).hexdigest()
        artifact_id = f"A-{digest[:12]}-{uuid.uuid4().hex[:4]}"

        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                now = _now_unix()
                row = self._fetch_ticket_row(conn, ticket_id)
                if row["status"] in {"done", "canceled"}:
                    raise ConflictError(f"Cannot upload artifacts to terminal ticket ({row['status']!r})")
                if actor_role == "worker" and row["owner_actor_id"] != actor_id:
                    raise ForbiddenError("Workers may only upload artifacts to tickets they currently own")

                t_cnt = int(conn.execute("SELECT COUNT(*) FROM artifacts WHERE ticket_id = ?", (ticket_id,)).fetchone()[0])
                if t_cnt >= self.max_artifacts_per_ticket:
                    err = ValidationError(f"Per-ticket artifact quota reached ({t_cnt} >= {self.max_artifacts_per_ticket})")
                    err.status_code = 429
                    raise err
                total_bytes = int(conn.execute("SELECT COALESCE(SUM(size_bytes), 0) FROM artifacts").fetchone()[0])
                if total_bytes + len(data) > self.max_total_artifact_bytes:
                    err = ValidationError("Total artifact storage quota exceeded")
                    err.status_code = 413
                    raise err

                conn.execute(
                    """
                    INSERT INTO artifacts (
                        artifact_id, ticket_id, filename, content_type, sha256,
                        size_bytes, uploaded_by_actor, uploaded_by_peer, data, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        artifact_id,
                        ticket_id,
                        clean_name,
                        ctype,
                        digest,
                        len(data),
                        actor_id,
                        peer_id,
                        data,
                        now,
                    ),
                )
                seq = self._append_event(
                    conn,
                    ts=now,
                    ticket_id=ticket_id,
                    event_type="artifact_uploaded",
                    actor_id=actor_id,
                    actor_role=actor_role,
                    peer_id=peer_id,
                    payload={"artifact_id": artifact_id, "filename": clean_name, "sha256": digest, "size_bytes": len(data)},
                )
                conn.execute("COMMIT")
            except Exception:
                self._safe_rollback(conn)
                raise
            finally:
                conn.close()
        self.notify_event()
        return {
            "artifact_id": artifact_id,
            "ticket_id": ticket_id,
            "filename": clean_name,
            "content_type": ctype,
            "sha256": digest,
            "size_bytes": len(data),
            "event_seq": seq,
        }

    def get_artifact(self, artifact_id: str) -> tuple[dict[str, Any], bytes]:
        if not isinstance(artifact_id, str) or not artifact_id:
            raise ValidationError("artifact_id must be non-empty")
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM artifacts WHERE artifact_id = ?", (artifact_id,)).fetchone()
            if row is None:
                raise NotFoundError(f"Artifact {artifact_id!r} not found")
            meta = {
                "artifact_id": row["artifact_id"],
                "ticket_id": row["ticket_id"],
                "filename": row["filename"],
                "content_type": row["content_type"],
                "sha256": row["sha256"],
                "size_bytes": int(row["size_bytes"]),
                "uploaded_by_actor": row["uploaded_by_actor"],
                "uploaded_by_peer": row["uploaded_by_peer"],
                "created_at": row["created_at"],
            }
            return meta, bytes(row["data"])
        finally:
            conn.close()

    def list_events(self, *, since_seq: int = 0, ticket_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        seq_min = _require_int(since_seq, "since_seq", min_val=0, max_val=MAX_INT64)
        lim = _require_int(limit, "limit", min_val=1, max_val=500)
        conn = self._connect()
        try:
            if ticket_id:
                rows = conn.execute(
                    "SELECT * FROM ticket_events WHERE seq > ? AND ticket_id = ? ORDER BY seq ASC LIMIT ?",
                    (seq_min, ticket_id, lim),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM ticket_events WHERE seq > ? ORDER BY seq ASC LIMIT ?",
                    (seq_min, lim),
                ).fetchall()
            return [
                {
                    "seq": int(r["seq"]),
                    "ts": r["ts"],
                    "ts_iso": _utc_iso(r["ts"]),
                    "ticket_id": r["ticket_id"],
                    "event_type": r["event_type"],
                    "actor_id": r["actor_id"],
                    "actor_role": r["actor_role"],
                    "peer_id": r["peer_id"],
                    "payload": json.loads(r["payload_json"]),
                }
                for r in rows
            ]
        finally:
            conn.close()

    def wait_for_events(
        self,
        since_seq: int,
        timeout_s: float = 20.0,
        ticket_id: str | None = None,
        stop_event: threading.Event | None = None,
    ) -> list[dict[str, Any]]:
        """Race-free event wait using monotonic generation counter (zero lost wakeups)."""
        with self._event_cond:
            gen_before = self._event_gen
        events = self.list_events(since_seq=since_seq, ticket_id=ticket_id)
        if events:
            return events
        with self._event_cond:
            if self._event_gen == gen_before and not (stop_event is not None and stop_event.is_set()):
                self._event_cond.wait(timeout=timeout_s)
        return self.list_events(since_seq=since_seq, ticket_id=ticket_id)
