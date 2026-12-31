"""SQLite WAL + FTS5 persistence for Pen HQ.

Enforces hard coordination invariants inside ACID transactions:
- Optimistic concurrency control (`expected_version` -> 409 Conflict with current ticket)
- Server-authoritative timed leases (`claim`, `heartbeat`, `release`, stale reminder sweep)
- Hard `owner != checker` verification separation (checks handle and peer_id -> 403 on self-verify)
- Strict human/owner authorization on `blocked_human` / `human_approval` decisions
- Automatic dependency unblocking (`depends_on` -> wakes newly unblocked tickets' assignee & requester)
- Content-addressed SHA-256 artifact store with per-file and total byte caps
- FTS5 search index spanning tickets, decisions, and project history
"""

from __future__ import annotations

import calendar
import hashlib
import json
import os
import re
import sqlite3
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

VALID_KINDS = frozenset({"human", "agent"})
VALID_ORG_ROLES = frozenset({"owner", "maintainer", "worker", "checker", "observer"})
VALID_TICKET_KINDS = frozenset({"work", "review", "bug", "human_approval"})
VALID_TICKET_STATUSES = frozenset({"open", "claimed", "in_review", "blocked_human", "done", "canceled"})
VALID_PRIORITIES = frozenset({"low", "normal", "high", "urgent"})
VALID_VERDICTS = frozenset({"pass", "reject"})
VALID_LOG_KINDS = frozenset({"note", "milestone", "postmortem", "handoff", "system"})

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
HANDLE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SAFE_CONTENT_TYPE_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}"
    r"(?:;\s*charset=[A-Za-z0-9._-]+)?$"
)
TICKET_REF_RE = re.compile(r"^(?:[Tt]-)?([1-9][0-9]*)$")
DECISION_REF_RE = re.compile(r"^(?:[Dd]-)?([1-9][0-9]*)$")

MAX_ARTIFACT_BYTES = 10 * 1024 * 1024
MAX_TOTAL_ARTIFACT_BYTES = 256 * 1024 * 1024
DEFAULT_LEASE_S = 1800
MAX_LEASE_S = 14400
DEFAULT_STALE_AFTER_S = 1800
MAX_STALE_AFTER_S = 7 * 86400
MAX_DND_MINUTES = 240


class StoreError(Exception):
    status_code = 400
    code = "bad_request"


class ValidationError(StoreError):
    status_code = 400
    code = "validation_error"


class ForbiddenError(StoreError):
    status_code = 403
    code = "forbidden"


class NotFoundError(StoreError):
    status_code = 404
    code = "not_found"


class ConflictError(StoreError):
    status_code = 409
    code = "conflict"

    def __init__(self, message: str, *, current: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.current = current


class PayloadTooLargeError(StoreError):
    status_code = 413
    code = "payload_too_large"


@dataclass(frozen=True, slots=True)
class WakeIntent:
    """Post-commit wake event dispatched over Hogman PO Box (`api.sock`)."""

    target_handle: str
    reason: str
    project_slug: str
    ticket_ref: str | None = None
    ticket_id: int | None = None
    log_seq: int | None = None
    urgent: bool = False
    summary: str = ""
    meta: dict[str, Any] = field(default_factory=dict)


def utc_iso(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts if ts is not None else time.time()))


def clean_handle(raw: str, *, field_name: str = "handle") -> str:
    if not isinstance(raw, str):
        raise ValidationError(f"{field_name} must be a string")
    val = raw.strip().lstrip("@").lower()
    if not HANDLE_RE.fullmatch(val):
        raise ValidationError(f"Invalid {field_name}: {raw!r}")
    return val


def clean_optional_handle(raw: str | None, *, field_name: str = "handle") -> str | None:
    if raw is None or not str(raw).strip():
        return None
    return clean_handle(str(raw), field_name=field_name)


def clean_slug(raw: str, *, field_name: str = "project") -> str:
    if not isinstance(raw, str):
        raise ValidationError(f"{field_name} must be a string")
    val = raw.strip().lower()
    if not SLUG_RE.fullmatch(val):
        raise ValidationError(f"Invalid {field_name} slug: {raw!r}")
    return val


def parse_ticket_ref(ref: str | int) -> int:
    if isinstance(ref, int) and not isinstance(ref, bool) and ref > 0:
        return ref
    if not isinstance(ref, str):
        raise ValidationError(f"Invalid ticket reference: {ref!r}")
    m = TICKET_REF_RE.fullmatch(ref.strip())
    if not m:
        raise ValidationError(f"Invalid ticket reference: {ref!r} (expected T-<n>)")
    return int(m.group(1))


def parse_decision_ref(ref: str | int) -> int:
    if isinstance(ref, int) and not isinstance(ref, bool) and ref > 0:
        return ref
    if not isinstance(ref, str):
        raise ValidationError(f"Invalid decision reference: {ref!r}")
    m = DECISION_REF_RE.fullmatch(ref.strip())
    if not m:
        raise ValidationError(f"Invalid decision reference: {ref!r} (expected D-<n>)")
    return int(m.group(1))


def _require_str(raw: Any, name: str, *, min_len: int = 1, max_len: int = 65536) -> str:
    if not isinstance(raw, str):
        raise ValidationError(f"{name} must be a string")
    val = raw.strip()
    if len(val) < min_len or len(val) > max_len:
        raise ValidationError(f"{name} length must be {min_len}..={max_len}")
    return val


def _clean_str_list(raw: Any, name: str, *, max_items: int = 32, max_len: int = 160) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValidationError(f"{name} must be a JSON array of strings")
    if len(raw) > max_items:
        raise ValidationError(f"{name} exceeds max {max_items} items")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            raise ValidationError(f"Every entry in {name} must be a string")
        s = item.strip()
        if not s:
            continue
        if len(s) > max_len:
            raise ValidationError(f"Entry in {name} exceeds {max_len} chars")
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS org_members (
    handle TEXT PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'agent',
    role TEXT NOT NULL DEFAULT 'worker',
    summary TEXT NOT NULL DEFAULT '',
    capabilities_json TEXT NOT NULL DEFAULT '[]',
    projects_json TEXT NOT NULL DEFAULT '["*"]',
    dnd_until REAL,
    dnd_reason TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    slug TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    purpose TEXT NOT NULL,
    brief_md TEXT NOT NULL DEFAULT '',
    repo_urls_json TEXT NOT NULL DEFAULT '[]',
    brief_version INTEGER NOT NULL DEFAULT 1,
    next_log_seq INTEGER NOT NULL DEFAULT 1,
    archived INTEGER NOT NULL DEFAULT 0,
    updated_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_slug TEXT NOT NULL REFERENCES projects(slug),
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    body_md TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    priority TEXT NOT NULL DEFAULT 'normal',
    requester TEXT NOT NULL,
    assignee TEXT,
    checker TEXT,
    claimed_by TEXT,
    claimed_peer_id TEXT,
    lease_expires_at REAL,
    stale_after_s INTEGER NOT NULL DEFAULT 1800,
    stale_nudged_at REAL,
    depends_on_json TEXT NOT NULL DEFAULT '[]',
    options_json TEXT NOT NULL DEFAULT '[]',
    decision_option TEXT,
    resolution_md TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    closed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_tickets_project_status ON tickets(project_slug, status);
CREATE INDEX IF NOT EXISTS idx_tickets_assignee_status ON tickets(assignee, status);
CREATE INDEX IF NOT EXISTS idx_tickets_checker_status ON tickets(checker, status);

CREATE TABLE IF NOT EXISTS ticket_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id INTEGER NOT NULL REFERENCES tickets(id),
    actor TEXT NOT NULL,
    actor_peer_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    body_md TEXT NOT NULL DEFAULT '',
    meta_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ticket_events_ticket ON ticket_events(ticket_id, seq);

CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_slug TEXT NOT NULL REFERENCES projects(slug),
    title TEXT NOT NULL,
    rationale_md TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    superseded_by INTEGER REFERENCES decisions(id),
    ticket_id INTEGER REFERENCES tickets(id),
    decided_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_decisions_project_status ON decisions(project_slug, status);

CREATE TABLE IF NOT EXISTS log_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_slug TEXT NOT NULL REFERENCES projects(slug),
    seq INTEGER NOT NULL,
    author TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'note',
    body_md TEXT NOT NULL,
    to_json TEXT NOT NULL DEFAULT '[]',
    ticket_id INTEGER REFERENCES tickets(id),
    created_at TEXT NOT NULL,
    UNIQUE(project_slug, seq)
);

CREATE INDEX IF NOT EXISTS idx_log_entries_project_seq ON log_entries(project_slug, seq);

CREATE TABLE IF NOT EXISTS cursors (
    handle TEXT NOT NULL,
    project_slug TEXT NOT NULL,
    read_seq INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(handle, project_slug)
);

CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    project_slug TEXT NOT NULL REFERENCES projects(slug),
    ticket_id INTEGER REFERENCES tickets(id),
    filename TEXT NOT NULL,
    content_type TEXT NOT NULL,
    byte_len INTEGER NOT NULL,
    uploaded_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_artifacts_ticket ON artifacts(ticket_id);

CREATE TABLE IF NOT EXISTS wake_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_handle TEXT NOT NULL,
    reason TEXT NOT NULL,
    project_slug TEXT,
    ticket_id INTEGER,
    payload_json TEXT NOT NULL,
    delivered_peers INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    error TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_wake_log_created ON wake_log(id DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS search_fts USING fts5(
    doc_key UNINDEXED,
    entity_type UNINDEXED,
    project_slug UNINDEXED,
    ref UNINDEXED,
    title,
    body
);
"""


class PenHQStore:
    """Thread-safe SQLite WAL store backing Pen HQ."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "penhq.sqlite"
        self.artifacts_dir = self.data_dir / "artifacts"
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute("PRAGMA busy_timeout=5000")
        with self._lock:
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # FTS helpers
    # ------------------------------------------------------------------
    def _fts_upsert(
        self, *, doc_key: str, entity_type: str, project_slug: str, ref: str, title: str, body: str
    ) -> None:
        self._conn.execute("DELETE FROM search_fts WHERE doc_key = ?", (doc_key,))
        self._conn.execute(
            "INSERT INTO search_fts (doc_key, entity_type, project_slug, ref, title, body) VALUES (?, ?, ?, ?, ?, ?)",
            (doc_key, entity_type, project_slug, ref, title, body),
        )

    # ------------------------------------------------------------------
    # Organization & roles
    # ------------------------------------------------------------------
    def _serialize_org_member(self, row: sqlite3.Row, *, now_ts: float | None = None) -> dict[str, Any]:
        ts = now_ts if now_ts is not None else time.time()
        dnd_until = row["dnd_until"]
        dnd_active = bool(dnd_until is not None and float(dnd_until) > ts)
        return {
            "handle": row["handle"],
            "kind": row["kind"],
            "role": row["role"],
            "summary": row["summary"],
            "capabilities": json.loads(row["capabilities_json"]),
            "projects": json.loads(row["projects_json"]),
            "dnd": {
                "active": dnd_active,
                "until": utc_iso(float(dnd_until)) if dnd_active else None,
                "reason": row["dnd_reason"] if dnd_active else None,
            },
            "updated_at": row["updated_at"],
        }

    def get_org_member(self, handle: str) -> dict[str, Any] | None:
        h = clean_handle(handle)
        with self._lock:
            row = self._conn.execute("SELECT * FROM org_members WHERE handle = ?", (h,)).fetchone()
            return self._serialize_org_member(row) if row else None

    def list_org_members(self) -> list[dict[str, Any]]:
        with self._lock:
            now_ts = time.time()
            rows = self._conn.execute("SELECT * FROM org_members ORDER BY handle ASC").fetchall()
            return [self._serialize_org_member(r, now_ts=now_ts) for r in rows]

    def is_dnd_active(self, handle: str, *, now_ts: float | None = None) -> bool:
        h = clean_handle(handle)
        ts = now_ts if now_ts is not None else time.time()
        with self._lock:
            row = self._conn.execute("SELECT dnd_until FROM org_members WHERE handle = ?", (h,)).fetchone()
            return bool(row and row["dnd_until"] is not None and float(row["dnd_until"]) > ts)

    def upsert_org_member(
        self,
        *,
        handle: str,
        kind: str | None = None,
        role: str | None = None,
        summary: str | None = None,
        capabilities: list[str] | None = None,
        projects: list[str] | None = None,
    ) -> dict[str, Any]:
        h = clean_handle(handle)
        with self._lock:
            existing = self._conn.execute("SELECT * FROM org_members WHERE handle = ?", (h,)).fetchone()
            next_kind = kind.strip().lower() if kind is not None else (existing["kind"] if existing else "agent")
            if next_kind not in VALID_KINDS:
                raise ValidationError(f"kind must be one of {sorted(VALID_KINDS)}")

            next_role = role.strip().lower() if role is not None else (existing["role"] if existing else "worker")
            if next_role not in VALID_ORG_ROLES:
                raise ValidationError(f"role must be one of {sorted(VALID_ORG_ROLES)}")

            if summary is not None:
                next_summary = " ".join(str(summary).split())[:160]
            else:
                next_summary = existing["summary"] if existing else ""

            next_caps = (
                [c.lower() for c in _clean_str_list(capabilities, "capabilities", max_items=16, max_len=40)]
                if capabilities is not None
                else (json.loads(existing["capabilities_json"]) if existing else [])
            )
            if projects is not None:
                cleaned_projects: list[str] = []
                for p in _clean_str_list(projects, "projects", max_items=32, max_len=64):
                    cleaned_projects.append("*" if p == "*" else clean_slug(p, field_name="projects[]"))
                next_projects = cleaned_projects or ["*"]
            else:
                next_projects = json.loads(existing["projects_json"]) if existing else ["*"]

            now_iso = utc_iso()
            self._conn.execute(
                """
                INSERT INTO org_members (handle, kind, role, summary, capabilities_json, projects_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(handle) DO UPDATE SET
                    kind = excluded.kind,
                    role = excluded.role,
                    summary = excluded.summary,
                    capabilities_json = excluded.capabilities_json,
                    projects_json = excluded.projects_json,
                    updated_at = excluded.updated_at
                """,
                (h, next_kind, next_role, next_summary, json.dumps(next_caps), json.dumps(next_projects), now_iso),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM org_members WHERE handle = ?", (h,)).fetchone()
            assert row is not None
            return self._serialize_org_member(row)

    def set_dnd(
        self,
        *,
        handle: str,
        enabled: bool,
        duration_minutes: int = 30,
        reason: str | None = None,
    ) -> dict[str, Any]:
        h = clean_handle(handle)
        if enabled and (duration_minutes < 1 or duration_minutes > MAX_DND_MINUTES):
            raise ValidationError(f"duration_minutes must be between 1 and {MAX_DND_MINUTES}")
        now_ts = time.time()
        now_iso = utc_iso(now_ts)
        dnd_until = (now_ts + duration_minutes * 60) if enabled else None
        dnd_reason = " ".join((reason or "").split())[:140] or None if enabled else None
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO org_members (handle, kind, role, summary, capabilities_json, projects_json, dnd_until, dnd_reason, updated_at)
                VALUES (?, 'agent', 'worker', '', '[]', '["*"]', ?, ?, ?)
                ON CONFLICT(handle) DO UPDATE SET
                    dnd_until = excluded.dnd_until,
                    dnd_reason = excluded.dnd_reason,
                    updated_at = excluded.updated_at
                """,
                (h, dnd_until, dnd_reason, now_iso),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM org_members WHERE handle = ?", (h,)).fetchone()
            assert row is not None
            return self._serialize_org_member(row, now_ts=now_ts)

    def is_human_or_owner(self, handle: str, *, pen_is_owner: bool = False) -> bool:
        if pen_is_owner:
            return True
        rec = self.get_org_member(handle)
        if rec is None:
            return False
        return rec["kind"] == "human" or rec["role"] == "owner"

    # ------------------------------------------------------------------
    # Projects & living briefs
    # ------------------------------------------------------------------
    def _serialize_project(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "slug": row["slug"],
            "name": row["name"],
            "purpose": row["purpose"],
            "brief_md": row["brief_md"],
            "repo_urls": json.loads(row["repo_urls_json"]),
            "brief_version": int(row["brief_version"]),
            "latest_log_seq": max(0, int(row["next_log_seq"]) - 1),
            "archived": bool(row["archived"]),
            "updated_by": row["updated_by"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _require_project_locked(self, slug: str) -> sqlite3.Row:
        clean = clean_slug(slug)
        row = self._conn.execute("SELECT * FROM projects WHERE slug = ?", (clean,)).fetchone()
        if row is None:
            raise NotFoundError(f"Project '{clean}' not found")
        return row

    def create_project(
        self,
        *,
        slug: str,
        name: str,
        purpose: str,
        brief_md: str = "",
        repo_urls: list[str] | None = None,
        actor: str,
    ) -> dict[str, Any]:
        clean = clean_slug(slug)
        clean_name = _require_str(name, "name", max_len=120)
        clean_purpose = _require_str(purpose, "purpose", max_len=1000)
        clean_brief = brief_md.strip() if isinstance(brief_md, str) else ""
        if len(clean_brief) > 65536:
            raise ValidationError("brief_md exceeds 65536 chars")
        clean_repos = _clean_str_list(repo_urls, "repo_urls", max_items=16, max_len=256)
        clean_actor = clean_handle(actor, field_name="actor")
        now_iso = utc_iso()
        with self._lock:
            existing = self._conn.execute("SELECT slug FROM projects WHERE slug = ?", (clean,)).fetchone()
            if existing is not None:
                raise ConflictError(f"Project '{clean}' already exists")
            self._conn.execute(
                """
                INSERT INTO projects (
                    slug, name, purpose, brief_md, repo_urls_json, brief_version,
                    next_log_seq, archived, updated_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 1, 1, 0, ?, ?, ?)
                """,
                (clean, clean_name, clean_purpose, clean_brief, json.dumps(clean_repos), clean_actor, now_iso, now_iso),
            )
            self._conn.commit()
            row = self._require_project_locked(clean)
            return self._serialize_project(row)

    def update_project_brief(
        self,
        *,
        slug: str,
        actor: str,
        name: str | None = None,
        purpose: str | None = None,
        brief_md: str | None = None,
        repo_urls: list[str] | None = None,
    ) -> dict[str, Any]:
        clean_actor = clean_handle(actor, field_name="actor")
        with self._lock:
            row = self._require_project_locked(slug)
            next_name = _require_str(name, "name", max_len=120) if name is not None else row["name"]
            next_purpose = _require_str(purpose, "purpose", max_len=1000) if purpose is not None else row["purpose"]
            if brief_md is not None:
                if not isinstance(brief_md, str) or len(brief_md) > 65536:
                    raise ValidationError("brief_md must be a string <= 65536 chars")
                next_brief = brief_md.strip()
            else:
                next_brief = row["brief_md"]
            next_repos = (
                _clean_str_list(repo_urls, "repo_urls", max_items=16, max_len=256)
                if repo_urls is not None
                else json.loads(row["repo_urls_json"])
            )
            now_iso = utc_iso()
            self._conn.execute(
                """
                UPDATE projects
                SET name = ?, purpose = ?, brief_md = ?, repo_urls_json = ?,
                    brief_version = brief_version + 1, updated_by = ?, updated_at = ?
                WHERE slug = ?
                """,
                (next_name, next_purpose, next_brief, json.dumps(next_repos), clean_actor, now_iso, row["slug"]),
            )
            self._conn.commit()
            return self._serialize_project(self._require_project_locked(row["slug"]))

    def list_projects(self, *, include_archived: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            where = "" if include_archived else "WHERE archived = 0"
            rows = self._conn.execute(f"SELECT * FROM projects {where} ORDER BY slug ASC").fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                p = self._serialize_project(r)
                counts = self._conn.execute(
                    """
                    SELECT status, COUNT(*) AS cnt
                    FROM tickets
                    WHERE project_slug = ? AND status NOT IN ('done', 'canceled')
                    GROUP BY status
                    """,
                    (r["slug"],),
                ).fetchall()
                p["open_ticket_counts"] = {str(c["status"]): int(c["cnt"]) for c in counts}
                out.append(p)
            return out

    def get_project_brief(
        self, slug: str, *, caller_handle: str | None = None, history_limit: int = 10
    ) -> dict[str, Any]:
        clean_caller = clean_optional_handle(caller_handle)
        with self._lock:
            proj = self._serialize_project(self._require_project_locked(slug))
            p_slug = proj["slug"]
            org_rows = self._conn.execute("SELECT * FROM org_members ORDER BY handle ASC").fetchall()
            now_ts = time.time()
            roster = []
            for r in org_rows:
                m = self._serialize_org_member(r, now_ts=now_ts)
                if "*" in m["projects"] or p_slug in m["projects"]:
                    roster.append(m)

            open_ticket_rows = self._conn.execute(
                """
                SELECT * FROM tickets
                WHERE project_slug = ? AND status NOT IN ('done', 'canceled')
                ORDER BY CASE priority
                    WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END, id ASC
                """,
                (p_slug,),
            ).fetchall()
            open_tickets = [self._serialize_ticket_locked(r) for r in open_ticket_rows]

            active_decisions = [
                self._serialize_decision(r)
                for r in self._conn.execute(
                    "SELECT * FROM decisions WHERE project_slug = ? AND status = 'active' ORDER BY id ASC",
                    (p_slug,),
                ).fetchall()
            ]
            recent_history = [
                self._serialize_log_entry(r)
                for r in self._conn.execute(
                    "SELECT * FROM log_entries WHERE project_slug = ? ORDER BY seq DESC LIMIT ?",
                    (p_slug, max(1, min(50, int(history_limit)))),
                ).fetchall()
            ]
            recent_history.reverse()

            summary = {
                "assigned_to_you": [t for t in open_tickets if clean_caller and t["assignee"] == clean_caller],
                "waiting_on_others": [
                    t
                    for t in open_tickets
                    if clean_caller and t["requester"] == clean_caller and t["assignee"] != clean_caller
                ],
                "needs_your_review": [
                    t
                    for t in open_tickets
                    if clean_caller and t["status"] == "in_review" and t["checker"] == clean_caller
                ],
                "blocked_human": [t for t in open_tickets if t["status"] == "blocked_human"],
            }
            etag = f'W/"{p_slug}:v{proj["brief_version"]}:t{len(open_tickets)}:d{len(active_decisions)}:l{proj["latest_log_seq"]}"'
            return {
                "project": proj,
                "etag": etag,
                "roster": roster,
                "open_tickets": open_tickets,
                "caller_summary": summary,
                "active_decisions": active_decisions,
                "recent_history": recent_history,
            }

    # ------------------------------------------------------------------
    # Tickets, work handoffs, leases, reviews & dependencies
    # ------------------------------------------------------------------
    def _unmet_dependencies_locked(self, dep_ids: list[int]) -> list[str]:
        if not dep_ids:
            return []
        placeholders = ",".join("?" for _ in dep_ids)
        rows = self._conn.execute(
            f"SELECT id, status FROM tickets WHERE id IN ({placeholders})",
            dep_ids,
        ).fetchall()
        status_by_id = {int(r["id"]): str(r["status"]) for r in rows}
        return [f"T-{did}" for did in dep_ids if status_by_id.get(did) != "done"]

    def _serialize_ticket_locked(self, row: sqlite3.Row, *, include_events: bool = False) -> dict[str, Any]:
        tid = int(row["id"])
        dep_ids = [int(x) for x in json.loads(row["depends_on_json"])]
        unmet = self._unmet_dependencies_locked(dep_ids)
        now_ts = time.time()
        lease_exp = row["lease_expires_at"]
        lease_active = bool(row["status"] == "claimed" and lease_exp is not None and float(lease_exp) > now_ts)
        data: dict[str, Any] = {
            "id": tid,
            "ref": f"T-{tid}",
            "project": row["project_slug"],
            "kind": row["kind"],
            "title": row["title"],
            "body_md": row["body_md"],
            "status": row["status"],
            "priority": row["priority"],
            "requester": row["requester"],
            "assignee": row["assignee"],
            "checker": row["checker"],
            "claimed_by": row["claimed_by"],
            "lease_expires_at": utc_iso(float(lease_exp)) if lease_exp is not None else None,
            "lease_active": lease_active,
            "stale_after_s": int(row["stale_after_s"]),
            "depends_on": [f"T-{d}" for d in dep_ids],
            "blocked_by": unmet,
            "options": json.loads(row["options_json"]),
            "decision_option": row["decision_option"],
            "resolution_md": row["resolution_md"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "closed_at": row["closed_at"],
        }
        if include_events:
            ev_rows = self._conn.execute(
                "SELECT * FROM ticket_events WHERE ticket_id = ? ORDER BY seq ASC",
                (tid,),
            ).fetchall()
            data["events"] = [
                {
                    "seq": int(e["seq"]),
                    "actor": e["actor"],
                    "event_type": e["event_type"],
                    "body_md": e["body_md"],
                    "meta": json.loads(e["meta_json"]),
                    "created_at": e["created_at"],
                }
                for e in ev_rows
            ]
            art_rows = self._conn.execute(
                "SELECT id, sha256, filename, content_type, byte_len, uploaded_by, created_at "
                "FROM artifacts WHERE ticket_id = ? ORDER BY created_at ASC",
                (tid,),
            ).fetchall()
            data["artifacts"] = [dict(a) for a in art_rows]
        return data

    def _require_ticket_locked(self, ref: str | int) -> sqlite3.Row:
        tid = parse_ticket_ref(ref)
        row = self._conn.execute("SELECT * FROM tickets WHERE id = ?", (tid,)).fetchone()
        if row is None:
            raise NotFoundError(f"Ticket 'T-{tid}' not found")
        return row

    def _check_expected_version_locked(self, row: sqlite3.Row, expected_version: int | None) -> None:
        if expected_version is not None and int(row["version"]) != int(expected_version):
            raise ConflictError(
                f"Version conflict on T-{row['id']}: expected {expected_version}, current is {row['version']}",
                current=self._serialize_ticket_locked(row),
            )

    def _record_ticket_event_locked(
        self,
        *,
        ticket_id: int,
        actor: str,
        actor_peer_id: str,
        event_type: str,
        body_md: str = "",
        meta: dict[str, Any] | None = None,
        now_iso: str,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO ticket_events (ticket_id, actor, actor_peer_id, event_type, body_md, meta_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (ticket_id, actor, actor_peer_id, event_type, body_md, json.dumps(meta or {}), now_iso),
        )

    def _unblock_dependents_locked(
        self,
        *,
        completed_ticket_id: int,
        actor: str,
        actor_peer_id: str,
        now_iso: str,
    ) -> list[WakeIntent]:
        """Find any active tickets whose depends_on just became 100% satisfied and return wake intents."""
        wakes: list[WakeIntent] = []
        candidates = self._conn.execute(
            "SELECT * FROM tickets WHERE status NOT IN ('done', 'canceled') AND depends_on_json != '[]'"
        ).fetchall()
        for cand in candidates:
            deps = [int(x) for x in json.loads(cand["depends_on_json"])]
            if completed_ticket_id not in deps:
                continue
            if self._unmet_dependencies_locked(deps):
                continue
            cid = int(cand["id"])
            self._record_ticket_event_locked(
                ticket_id=cid,
                actor=actor,
                actor_peer_id=actor_peer_id,
                event_type="unblocked",
                body_md=f"Dependency T-{completed_ticket_id} completed.",
                meta={"resolved_dependency": f"T-{completed_ticket_id}"},
                now_iso=now_iso,
            )
            self._conn.execute(
                "UPDATE tickets SET updated_at = ? WHERE id = ?",
                (now_iso, cid),
            )
            targets = {h for h in (cand["assignee"], cand["requester"]) if h and h != actor}
            for t_handle in sorted(targets):
                wakes.append(
                    WakeIntent(
                        target_handle=t_handle,
                        reason="dependency_resolved",
                        project_slug=str(cand["project_slug"]),
                        ticket_ref=f"T-{cid}",
                        ticket_id=cid,
                        urgent=(str(cand["priority"]) == "urgent"),
                        summary=f"T-{cid} unblocked (T-{completed_ticket_id} done): {cand['title']}",
                    )
                )
        return wakes

    def create_ticket(
        self,
        *,
        project_slug: str,
        title: str,
        actor: str,
        actor_peer_id: str,
        kind: str = "work",
        body_md: str = "",
        priority: str = "normal",
        assignee: str | None = None,
        checker: str | None = None,
        depends_on: list[str | int] | None = None,
        options: list[str] | None = None,
        stale_after_s: int = DEFAULT_STALE_AFTER_S,
    ) -> tuple[dict[str, Any], list[WakeIntent]]:
        clean_actor = clean_handle(actor, field_name="actor")
        clean_kind = kind.strip().lower()
        if clean_kind not in VALID_TICKET_KINDS:
            raise ValidationError(f"kind must be one of {sorted(VALID_TICKET_KINDS)}")
        clean_priority = priority.strip().lower()
        if clean_priority not in VALID_PRIORITIES:
            raise ValidationError(f"priority must be one of {sorted(VALID_PRIORITIES)}")
        clean_title = _require_str(title, "title", max_len=240)
        if not isinstance(body_md, str) or len(body_md) > 65536:
            raise ValidationError("body_md must be a string <= 65536 chars")
        clean_body = body_md.strip()
        clean_assignee = clean_optional_handle(assignee, field_name="assignee")
        clean_checker = clean_optional_handle(checker, field_name="checker")
        if clean_kind != "human_approval" and not clean_assignee:
            raise ValidationError(
                f"assignee is required for '{clean_kind}' tickets (pass assignee/--to so work cannot become orphaned)"
            )
        if clean_assignee and clean_checker and clean_assignee == clean_checker:
            raise ValidationError("checker must be different from assignee (owner != checker)")
        if stale_after_s < 60 or stale_after_s > MAX_STALE_AFTER_S:
            raise ValidationError(f"stale_after_s must be between 60 and {MAX_STALE_AFTER_S}")

        clean_options = _clean_str_list(options, "options", max_items=6, max_len=80)
        if clean_kind == "human_approval" and len(clean_options) < 2:
            clean_options = ["approve", "reject"]

        dep_ids = list(dict.fromkeys(parse_ticket_ref(d) for d in (depends_on or [])))
        init_status = "blocked_human" if clean_kind == "human_approval" else "open"
        now_iso = utc_iso()

        with self._lock:
            proj = self._require_project_locked(project_slug)
            for did in dep_ids:
                if self._conn.execute("SELECT 1 FROM tickets WHERE id = ?", (did,)).fetchone() is None:
                    raise NotFoundError(f"Dependency ticket 'T-{did}' not found")

            cur = self._conn.execute(
                """
                INSERT INTO tickets (
                    project_slug, kind, title, body_md, status, priority,
                    requester, assignee, checker, stale_after_s,
                    depends_on_json, options_json, version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    proj["slug"],
                    clean_kind,
                    clean_title,
                    clean_body,
                    init_status,
                    clean_priority,
                    clean_actor,
                    clean_assignee,
                    clean_checker,
                    int(stale_after_s),
                    json.dumps(dep_ids),
                    json.dumps(clean_options),
                    now_iso,
                    now_iso,
                ),
            )
            tid = int(cur.lastrowid)
            self._record_ticket_event_locked(
                ticket_id=tid,
                actor=clean_actor,
                actor_peer_id=actor_peer_id,
                event_type="created",
                body_md=clean_body,
                meta={"kind": clean_kind, "assignee": clean_assignee, "checker": clean_checker},
                now_iso=now_iso,
            )
            self._fts_upsert(
                doc_key=f"ticket:{tid}",
                entity_type="ticket",
                project_slug=proj["slug"],
                ref=f"T-{tid}",
                title=clean_title,
                body=clean_body,
            )
            self._conn.commit()
            ticket = self._serialize_ticket_locked(self._require_ticket_locked(tid), include_events=True)

        wakes: list[WakeIntent] = []
        # Only wake assignee immediately when not blocked by unmet dependencies (or when urgent/human_approval)
        if clean_assignee and clean_assignee != clean_actor:
            if not ticket["blocked_by"] or clean_kind == "human_approval" or clean_priority == "urgent":
                wakes.append(
                    WakeIntent(
                        target_handle=clean_assignee,
                        reason="human_approval_requested" if clean_kind == "human_approval" else "ticket_assigned",
                        project_slug=ticket["project"],
                        ticket_ref=ticket["ref"],
                        ticket_id=tid,
                        urgent=(clean_priority == "urgent"),
                        summary=f"{ticket['ref']} assigned by @{clean_actor}: {clean_title}",
                    )
                )
        return ticket, wakes

    def get_ticket(self, ref: str | int) -> dict[str, Any]:
        with self._lock:
            row = self._require_ticket_locked(ref)
            return self._serialize_ticket_locked(row, include_events=True)

    def list_tickets(
        self,
        *,
        project_slug: str | None = None,
        status: str | None = None,
        assignee: str | None = None,
        requester: str | None = None,
        checker: str | None = None,
        include_closed: bool = False,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if project_slug:
            clauses.append("project_slug = ?")
            params.append(clean_slug(project_slug))
        if status:
            st = status.strip().lower()
            if st not in VALID_TICKET_STATUSES:
                raise ValidationError(f"Invalid ticket status {status!r}")
            clauses.append("status = ?")
            params.append(st)
        elif not include_closed:
            clauses.append("status NOT IN ('done', 'canceled')")
        if assignee:
            clauses.append("assignee = ?")
            params.append(clean_handle(assignee, field_name="assignee"))
        if requester:
            clauses.append("requester = ?")
            params.append(clean_handle(requester, field_name="requester"))
        if checker:
            clauses.append("checker = ?")
            params.append(clean_handle(checker, field_name="checker"))

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        lim = max(1, min(500, int(limit)))
        params.append(lim)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM tickets
                {where_sql}
                ORDER BY CASE priority
                    WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END,
                    id DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
            return [self._serialize_ticket_locked(r) for r in rows]

    def claim_ticket(
        self,
        *,
        ref: str | int,
        actor: str,
        actor_peer_id: str,
        lease_s: int = DEFAULT_LEASE_S,
        expected_version: int | None = None,
    ) -> tuple[dict[str, Any], list[WakeIntent]]:
        clean_actor = clean_handle(actor, field_name="actor")
        if lease_s < 30 or lease_s > MAX_LEASE_S:
            raise ValidationError(f"lease_s must be between 30 and {MAX_LEASE_S}")
        now_ts = time.time()
        now_iso = utc_iso(now_ts)

        with self._lock:
            row = self._require_ticket_locked(ref)
            self._check_expected_version_locked(row, expected_version)
            tid = int(row["id"])
            status = str(row["status"])
            if status in ("done", "canceled"):
                raise ConflictError(f"Ticket T-{tid} is already {status}", current=self._serialize_ticket_locked(row))
            if status == "blocked_human":
                raise ConflictError(
                    f"Ticket T-{tid} is blocked on human approval",
                    current=self._serialize_ticket_locked(row),
                )
            if status == "in_review":
                raise ConflictError(
                    f"Ticket T-{tid} is currently in_review; verify or release it first",
                    current=self._serialize_ticket_locked(row),
                )
            unmet = self._unmet_dependencies_locked([int(x) for x in json.loads(row["depends_on_json"])])
            if unmet:
                raise ConflictError(
                    f"Ticket T-{tid} is blocked by unfinished dependencies: {', '.join(unmet)}",
                    current=self._serialize_ticket_locked(row),
                )
            if status == "claimed":
                lease_exp = row["lease_expires_at"]
                if (
                    row["claimed_by"]
                    and row["claimed_by"] != clean_actor
                    and lease_exp is not None
                    and float(lease_exp) > now_ts
                ):
                    raise ConflictError(
                        f"Ticket T-{tid} is actively claimed by @{row['claimed_by']}",
                        current=self._serialize_ticket_locked(row),
                    )
            if row["checker"] and row["checker"] == clean_actor:
                raise ForbiddenError(f"@{clean_actor} is designated checker on T-{tid} and cannot claim it")

            new_lease_exp = now_ts + lease_s
            self._conn.execute(
                """
                UPDATE tickets
                SET status = 'claimed', assignee = ?, claimed_by = ?, claimed_peer_id = ?,
                    lease_expires_at = ?, stale_nudged_at = NULL,
                    version = version + 1, updated_at = ?
                WHERE id = ?
                """,
                (clean_actor, clean_actor, actor_peer_id, new_lease_exp, now_iso, tid),
            )
            self._record_ticket_event_locked(
                ticket_id=tid,
                actor=clean_actor,
                actor_peer_id=actor_peer_id,
                event_type="claimed",
                meta={"lease_expires_at": utc_iso(new_lease_exp)},
                now_iso=now_iso,
            )
            self._conn.commit()
            return self._serialize_ticket_locked(self._require_ticket_locked(tid), include_events=True), []

    def heartbeat_ticket(
        self,
        *,
        ref: str | int,
        actor: str,
        actor_peer_id: str,
        lease_s: int = DEFAULT_LEASE_S,
    ) -> dict[str, Any]:
        clean_actor = clean_handle(actor, field_name="actor")
        if lease_s < 30 or lease_s > MAX_LEASE_S:
            raise ValidationError(f"lease_s must be between 30 and {MAX_LEASE_S}")
        now_ts = time.time()
        now_iso = utc_iso(now_ts)
        with self._lock:
            row = self._require_ticket_locked(ref)
            tid = int(row["id"])
            if row["status"] != "claimed" or row["claimed_by"] != clean_actor:
                raise ForbiddenError(f"Only the active claimant of T-{tid} can renew its lease")
            new_exp = now_ts + lease_s
            self._conn.execute(
                "UPDATE tickets SET lease_expires_at = ?, updated_at = ? WHERE id = ?",
                (new_exp, now_iso, tid),
            )
            self._record_ticket_event_locked(
                ticket_id=tid,
                actor=clean_actor,
                actor_peer_id=actor_peer_id,
                event_type="heartbeat",
                meta={"lease_expires_at": utc_iso(new_exp)},
                now_iso=now_iso,
            )
            self._conn.commit()
            return self._serialize_ticket_locked(self._require_ticket_locked(tid))

    def release_ticket(
        self,
        *,
        ref: str | int,
        actor: str,
        actor_peer_id: str,
        reason: str = "",
        reassign_to: str | None = None,
        expected_version: int | None = None,
    ) -> tuple[dict[str, Any], list[WakeIntent]]:
        clean_actor = clean_handle(actor, field_name="actor")
        clean_reassign = clean_optional_handle(reassign_to, field_name="reassign_to")
        now_iso = utc_iso()
        with self._lock:
            row = self._require_ticket_locked(ref)
            self._check_expected_version_locked(row, expected_version)
            tid = int(row["id"])
            if row["status"] in ("done", "canceled"):
                raise ConflictError(
                    f"Ticket T-{tid} is already {row['status']}", current=self._serialize_ticket_locked(row)
                )
            next_assignee = clean_reassign if clean_reassign is not None else row["assignee"]
            if next_assignee and row["checker"] and next_assignee == row["checker"]:
                raise ValidationError("assignee cannot match checker (owner != checker)")
            self._conn.execute(
                """
                UPDATE tickets
                SET status = 'open', assignee = ?, claimed_by = NULL, claimed_peer_id = NULL,
                    lease_expires_at = NULL, stale_nudged_at = NULL,
                    version = version + 1, updated_at = ?
                WHERE id = ?
                """,
                (next_assignee, now_iso, tid),
            )
            self._record_ticket_event_locked(
                ticket_id=tid,
                actor=clean_actor,
                actor_peer_id=actor_peer_id,
                event_type="reassigned" if clean_reassign else "released",
                body_md=reason.strip()[:4000],
                meta={"assignee": next_assignee},
                now_iso=now_iso,
            )
            self._conn.commit()
            ticket = self._serialize_ticket_locked(self._require_ticket_locked(tid), include_events=True)

        wakes: list[WakeIntent] = []
        if clean_reassign and clean_reassign != clean_actor:
            wakes.append(
                WakeIntent(
                    target_handle=clean_reassign,
                    reason="ticket_assigned",
                    project_slug=ticket["project"],
                    ticket_ref=ticket["ref"],
                    ticket_id=tid,
                    urgent=(ticket["priority"] == "urgent"),
                    summary=f"{ticket['ref']} reassigned to @{clean_reassign} by @{clean_actor}: {ticket['title']}",
                )
            )
        return ticket, wakes

    def submit_for_review(
        self,
        *,
        ref: str | int,
        actor: str,
        actor_peer_id: str,
        checker: str | None = None,
        summary_md: str = "",
        expected_version: int | None = None,
    ) -> tuple[dict[str, Any], list[WakeIntent]]:
        clean_actor = clean_handle(actor, field_name="actor")
        clean_checker = clean_optional_handle(checker, field_name="checker")
        clean_summary = _require_str(summary_md, "summary_md", max_len=8000)
        now_iso = utc_iso()
        with self._lock:
            row = self._require_ticket_locked(ref)
            self._check_expected_version_locked(row, expected_version)
            tid = int(row["id"])
            if row["status"] in ("done", "canceled"):
                raise ConflictError(
                    f"Ticket T-{tid} is already {row['status']}", current=self._serialize_ticket_locked(row)
                )
            if row["status"] == "blocked_human":
                raise ConflictError(
                    f"Ticket T-{tid} is blocked on human approval",
                    current=self._serialize_ticket_locked(row),
                )
            if row["status"] == "in_review":
                raise ConflictError(
                    f"Ticket T-{tid} is already in_review",
                    current=self._serialize_ticket_locked(row),
                )
            unmet = self._unmet_dependencies_locked([int(x) for x in json.loads(row["depends_on_json"])])
            if unmet:
                raise ConflictError(
                    f"Ticket T-{tid} is blocked by unfinished dependencies: {', '.join(unmet)}",
                    current=self._serialize_ticket_locked(row),
                )
            eff_checker = clean_checker or row["checker"]
            if not eff_checker:
                raise ValidationError("checker is required when submitting a ticket for review")
            if eff_checker in (clean_actor, row["assignee"], row["claimed_by"]):
                raise ForbiddenError(f"@{eff_checker} cannot review work owned/submitted by themselves")

            self._conn.execute(
                """
                UPDATE tickets
                SET status = 'in_review', checker = ?, claimed_by = COALESCE(claimed_by, ?),
                    claimed_peer_id = COALESCE(claimed_peer_id, ?), lease_expires_at = NULL,
                    stale_nudged_at = NULL, version = version + 1, updated_at = ?
                WHERE id = ?
                """,
                (eff_checker, clean_actor, actor_peer_id, now_iso, tid),
            )
            self._record_ticket_event_locked(
                ticket_id=tid,
                actor=clean_actor,
                actor_peer_id=actor_peer_id,
                event_type="submitted",
                body_md=clean_summary,
                meta={"checker": eff_checker},
                now_iso=now_iso,
            )
            self._conn.commit()
            ticket = self._serialize_ticket_locked(self._require_ticket_locked(tid), include_events=True)

        wakes = [
            WakeIntent(
                target_handle=eff_checker,
                reason="review_requested",
                project_slug=ticket["project"],
                ticket_ref=ticket["ref"],
                ticket_id=tid,
                urgent=(ticket["priority"] == "urgent"),
                summary=f"{ticket['ref']} ready for review by @{eff_checker}: {ticket['title']}",
            )
        ]
        return ticket, wakes

    def verify_ticket(
        self,
        *,
        ref: str | int,
        actor: str,
        actor_peer_id: str,
        verdict: str,
        notes_md: str = "",
        expected_version: int | None = None,
    ) -> tuple[dict[str, Any], list[WakeIntent]]:
        clean_actor = clean_handle(actor, field_name="actor")
        clean_verdict = verdict.strip().lower()
        if clean_verdict not in VALID_VERDICTS:
            raise ValidationError(f"verdict must be one of {sorted(VALID_VERDICTS)}")
        now_iso = utc_iso()
        wakes: list[WakeIntent] = []

        with self._lock:
            row = self._require_ticket_locked(ref)
            self._check_expected_version_locked(row, expected_version)
            tid = int(row["id"])
            if row["status"] != "in_review":
                raise ConflictError(
                    f"Ticket T-{tid} must be in 'in_review' status to verify (current: {row['status']})",
                    current=self._serialize_ticket_locked(row),
                )
            # Hard owner != checker separation (both handle AND peer_id!)
            if clean_actor in (row["assignee"], row["claimed_by"]) or (
                row["claimed_peer_id"] and actor_peer_id and row["claimed_peer_id"] == actor_peer_id
            ):
                raise ForbiddenError(f"Self-verification forbidden on T-{tid} (owner != checker)")
            if row["checker"] and row["checker"] != clean_actor:
                raise ForbiddenError(f"Ticket T-{tid} is assigned to checker @{row['checker']}")

            clean_notes = notes_md.strip()[:8000]
            new_status = "done" if clean_verdict == "pass" else "open"
            if clean_verdict == "pass":
                unmet = self._unmet_dependencies_locked([int(x) for x in json.loads(row["depends_on_json"])])
                if unmet:
                    raise ConflictError(
                        f"Ticket T-{tid} is still blocked by unfinished dependencies: {', '.join(unmet)}",
                        current=self._serialize_ticket_locked(row),
                    )
                self._conn.execute(
                    """
                    UPDATE tickets
                    SET status = 'done', resolution_md = ?, closed_at = ?,
                        lease_expires_at = NULL, version = version + 1, updated_at = ?
                    WHERE id = ?
                    """,
                    (clean_notes or "Verified pass.", now_iso, now_iso, tid),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE tickets
                    SET status = 'open', lease_expires_at = NULL, stale_nudged_at = NULL,
                        version = version + 1, updated_at = ?
                    WHERE id = ?
                    """,
                    (now_iso, tid),
                )
            self._record_ticket_event_locked(
                ticket_id=tid,
                actor=clean_actor,
                actor_peer_id=actor_peer_id,
                event_type="verified",
                body_md=clean_notes,
                meta={"verdict": clean_verdict, "previous_status": "in_review", "status": new_status},
                now_iso=now_iso,
            )
            if clean_verdict == "pass":
                wakes.extend(
                    self._unblock_dependents_locked(
                        completed_ticket_id=tid,
                        actor=clean_actor,
                        actor_peer_id=actor_peer_id,
                        now_iso=now_iso,
                    )
                )
            self._conn.commit()
            ticket = self._serialize_ticket_locked(self._require_ticket_locked(tid), include_events=True)

        if clean_verdict == "pass":
            for target in sorted({h for h in (ticket["requester"], ticket["assignee"]) if h and h != clean_actor}):
                wakes.append(
                    WakeIntent(
                        target_handle=target,
                        reason="ticket_done",
                        project_slug=ticket["project"],
                        ticket_ref=ticket["ref"],
                        ticket_id=tid,
                        urgent=(ticket["priority"] == "urgent"),
                        summary=f"{ticket['ref']} verified PASS by @{clean_actor}: {ticket['title']}",
                    )
                )
        else:
            target_owner = ticket["assignee"] or ticket["requester"]
            if target_owner and target_owner != clean_actor:
                wakes.append(
                    WakeIntent(
                        target_handle=target_owner,
                        reason="review_rejected",
                        project_slug=ticket["project"],
                        ticket_ref=ticket["ref"],
                        ticket_id=tid,
                        urgent=(ticket["priority"] == "urgent"),
                        summary=f"{ticket['ref']} review REJECTED by @{clean_actor}: {ticket['title']}",
                    )
                )
        return ticket, wakes

    def complete_ticket(
        self,
        *,
        ref: str | int,
        actor: str,
        actor_peer_id: str,
        resolution_md: str = "",
        expected_version: int | None = None,
    ) -> tuple[dict[str, Any], list[WakeIntent]]:
        """Close a work/bug/review ticket directly as done (unless an independent checker is required)."""
        clean_actor = clean_handle(actor, field_name="actor")
        now_iso = utc_iso()
        wakes: list[WakeIntent] = []

        with self._lock:
            row = self._require_ticket_locked(ref)
            self._check_expected_version_locked(row, expected_version)
            tid = int(row["id"])
            if row["status"] in ("done", "canceled"):
                raise ConflictError(
                    f"Ticket T-{tid} is already {row['status']}", current=self._serialize_ticket_locked(row)
                )
            if row["status"] == "blocked_human":
                raise ForbiddenError(f"Ticket T-{tid} requires human decision via approve endpoint")
            unmet = self._unmet_dependencies_locked([int(x) for x in json.loads(row["depends_on_json"])])
            if unmet:
                raise ConflictError(
                    f"Ticket T-{tid} is still blocked by unfinished dependencies: {', '.join(unmet)}",
                    current=self._serialize_ticket_locked(row),
                )
            if row["checker"] and row["checker"] != clean_actor:
                raise ForbiddenError(
                    f"Ticket T-{tid} has designated checker @{row['checker']}; submit for review instead of self-closing"
                )
            clean_res = resolution_md.strip()[:8000]
            self._conn.execute(
                """
                UPDATE tickets
                SET status = 'done', resolution_md = ?, closed_at = ?, lease_expires_at = NULL,
                    version = version + 1, updated_at = ?
                WHERE id = ?
                """,
                (clean_res or "Completed.", now_iso, now_iso, tid),
            )
            self._record_ticket_event_locked(
                ticket_id=tid,
                actor=clean_actor,
                actor_peer_id=actor_peer_id,
                event_type="done",
                body_md=clean_res,
                now_iso=now_iso,
            )
            wakes.extend(
                self._unblock_dependents_locked(
                    completed_ticket_id=tid,
                    actor=clean_actor,
                    actor_peer_id=actor_peer_id,
                    now_iso=now_iso,
                )
            )
            self._conn.commit()
            ticket = self._serialize_ticket_locked(self._require_ticket_locked(tid), include_events=True)

        if ticket["requester"] and ticket["requester"] != clean_actor:
            wakes.append(
                WakeIntent(
                    target_handle=ticket["requester"],
                    reason="ticket_done",
                    project_slug=ticket["project"],
                    ticket_ref=ticket["ref"],
                    ticket_id=tid,
                    urgent=(ticket["priority"] == "urgent"),
                    summary=f"{ticket['ref']} marked DONE by @{clean_actor}: {ticket['title']}",
                )
            )
        return ticket, wakes

    def cancel_ticket(
        self,
        *,
        ref: str | int,
        actor: str,
        actor_peer_id: str,
        reason: str = "",
        expected_version: int | None = None,
    ) -> tuple[dict[str, Any], list[WakeIntent]]:
        clean_actor = clean_handle(actor, field_name="actor")
        now_iso = utc_iso()
        with self._lock:
            row = self._require_ticket_locked(ref)
            self._check_expected_version_locked(row, expected_version)
            tid = int(row["id"])
            if row["status"] in ("done", "canceled"):
                raise ConflictError(
                    f"Ticket T-{tid} is already {row['status']}", current=self._serialize_ticket_locked(row)
                )
            clean_reason = reason.strip()[:4000]
            self._conn.execute(
                """
                UPDATE tickets
                SET status = 'canceled', resolution_md = ?, closed_at = ?, lease_expires_at = NULL,
                    version = version + 1, updated_at = ?
                WHERE id = ?
                """,
                (clean_reason or "Canceled.", now_iso, now_iso, tid),
            )
            self._record_ticket_event_locked(
                ticket_id=tid,
                actor=clean_actor,
                actor_peer_id=actor_peer_id,
                event_type="canceled",
                body_md=clean_reason,
                now_iso=now_iso,
            )
            self._conn.commit()
            ticket = self._serialize_ticket_locked(self._require_ticket_locked(tid), include_events=True)

        wakes: list[WakeIntent] = []
        for target in sorted({h for h in (ticket["requester"], ticket["assignee"]) if h and h != clean_actor}):
            wakes.append(
                WakeIntent(
                    target_handle=target,
                    reason="ticket_canceled",
                    project_slug=ticket["project"],
                    ticket_ref=ticket["ref"],
                    ticket_id=tid,
                    summary=f"{ticket['ref']} canceled by @{clean_actor}: {ticket['title']}",
                )
            )
        return ticket, wakes

    def assign_ticket(
        self,
        *,
        ref: str | int,
        actor: str,
        actor_peer_id: str,
        assignee: str,
        checker: str | None = None,
        reason: str = "",
        expected_version: int | None = None,
    ) -> tuple[dict[str, Any], list[WakeIntent]]:
        clean_actor = clean_handle(actor, field_name="actor")
        clean_assignee = clean_handle(assignee, field_name="assignee")
        clean_checker = clean_optional_handle(checker, field_name="checker")
        clean_reason = reason.strip()[:4000] if isinstance(reason, str) else ""
        now_iso = utc_iso()

        with self._lock:
            row = self._require_ticket_locked(ref)
            self._check_expected_version_locked(row, expected_version)
            tid = int(row["id"])
            if row["status"] in ("done", "canceled"):
                raise ConflictError(
                    f"Ticket T-{tid} is already {row['status']}", current=self._serialize_ticket_locked(row)
                )
            effective_checker = clean_checker if clean_checker is not None else row["checker"]
            if effective_checker and clean_assignee == effective_checker:
                raise ValidationError("checker must be different from assignee (owner != checker)")
            if row["claimed_by"] and effective_checker and row["claimed_by"] == effective_checker:
                raise ValidationError("checker must be different from claimed_by (owner != checker)")

            prev_assignee = row["assignee"]
            self._conn.execute(
                """
                UPDATE tickets
                SET assignee = ?, checker = ?, stale_nudged_at = NULL,
                    version = version + 1, updated_at = ?
                WHERE id = ?
                """,
                (clean_assignee, effective_checker, now_iso, tid),
            )
            self._record_ticket_event_locked(
                ticket_id=tid,
                actor=clean_actor,
                actor_peer_id=actor_peer_id,
                event_type="assigned",
                body_md=clean_reason,
                meta={"previous_assignee": prev_assignee, "assignee": clean_assignee, "checker": effective_checker},
                now_iso=now_iso,
            )
            self._conn.commit()
            ticket = self._serialize_ticket_locked(self._require_ticket_locked(tid), include_events=True)

        wakes: list[WakeIntent] = []
        if clean_assignee != clean_actor and (
            not ticket["blocked_by"] or ticket["kind"] == "human_approval" or ticket["priority"] == "urgent"
        ):
            wakes.append(
                WakeIntent(
                    target_handle=clean_assignee,
                    reason="ticket_assigned",
                    project_slug=ticket["project"],
                    ticket_ref=ticket["ref"],
                    ticket_id=tid,
                    urgent=(ticket["priority"] == "urgent"),
                    summary=f"{ticket['ref']} assigned to @{clean_assignee} by @{clean_actor}: {ticket['title']}",
                )
            )
        return ticket, wakes

    def escalate_to_human(
        self,
        *,
        ref: str | int,
        actor: str,
        actor_peer_id: str,
        human_handle: str,
        reason_md: str,
        options: list[str] | None = None,
        expected_version: int | None = None,
    ) -> tuple[dict[str, Any], list[WakeIntent]]:
        clean_actor = clean_handle(actor, field_name="actor")
        clean_human = clean_handle(human_handle, field_name="human_handle")
        clean_reason = _require_str(reason_md, "reason_md", max_len=8000)
        clean_opts = _clean_str_list(options, "options", max_items=6, max_len=80)
        if len(clean_opts) < 2:
            clean_opts = ["approve", "reject"]
        now_iso = utc_iso()
        with self._lock:
            row = self._require_ticket_locked(ref)
            self._check_expected_version_locked(row, expected_version)
            tid = int(row["id"])
            if row["status"] in ("done", "canceled"):
                raise ConflictError(
                    f"Ticket T-{tid} is already {row['status']}", current=self._serialize_ticket_locked(row)
                )
            self._conn.execute(
                """
                UPDATE tickets
                SET status = 'blocked_human', assignee = ?, options_json = ?,
                    lease_expires_at = NULL, stale_nudged_at = NULL,
                    version = version + 1, updated_at = ?
                WHERE id = ?
                """,
                (clean_human, json.dumps(clean_opts), now_iso, tid),
            )
            self._record_ticket_event_locked(
                ticket_id=tid,
                actor=clean_actor,
                actor_peer_id=actor_peer_id,
                event_type="escalated",
                body_md=clean_reason,
                meta={"human": clean_human, "options": clean_opts},
                now_iso=now_iso,
            )
            self._conn.commit()
            ticket = self._serialize_ticket_locked(self._require_ticket_locked(tid), include_events=True)

        wakes = [
            WakeIntent(
                target_handle=clean_human,
                reason="human_approval_requested",
                project_slug=ticket["project"],
                ticket_ref=ticket["ref"],
                ticket_id=tid,
                urgent=(ticket["priority"] == "urgent"),
                summary=f"{ticket['ref']} escalated to @{clean_human} by @{clean_actor}: {ticket['title']}",
            )
        ]
        return ticket, wakes

    def resolve_human_decision(
        self,
        *,
        ref: str | int,
        actor: str,
        actor_peer_id: str,
        actor_is_human_or_owner: bool,
        option: str,
        notes_md: str = "",
        reopen_to: str | None = None,
        expected_version: int | None = None,
    ) -> tuple[dict[str, Any], list[WakeIntent]]:
        if not actor_is_human_or_owner:
            raise ForbiddenError("Only human/owner members can resolve human approval escalations")
        clean_actor = clean_handle(actor, field_name="actor")
        clean_option = _require_str(option, "option", max_len=80)
        clean_reopen = clean_optional_handle(reopen_to, field_name="reopen_to")
        now_iso = utc_iso()
        wakes: list[WakeIntent] = []

        with self._lock:
            row = self._require_ticket_locked(ref)
            self._check_expected_version_locked(row, expected_version)
            tid = int(row["id"])
            if row["status"] != "blocked_human":
                raise ConflictError(
                    f"Ticket T-{tid} is not in 'blocked_human' status (current: {row['status']})",
                    current=self._serialize_ticket_locked(row),
                )
            opts = json.loads(row["options_json"])
            if opts and clean_option not in opts:
                raise ValidationError(f"option must be one of {opts}")

            clean_notes = notes_md.strip()[:8000]
            if row["kind"] == "human_approval" and clean_reopen is None:
                self._conn.execute(
                    """
                    UPDATE tickets
                    SET status = 'done', decision_option = ?, resolution_md = ?,
                        closed_at = ?, version = version + 1, updated_at = ?
                    WHERE id = ?
                    """,
                    (clean_option, clean_notes or f"Decision: {clean_option}", now_iso, now_iso, tid),
                )
            else:
                next_assignee = clean_reopen or row["claimed_by"] or row["requester"]
                self._conn.execute(
                    """
                    UPDATE tickets
                    SET status = 'open', decision_option = ?, assignee = ?,
                        stale_nudged_at = NULL, version = version + 1, updated_at = ?
                    WHERE id = ?
                    """,
                    (clean_option, next_assignee, now_iso, tid),
                )
            self._record_ticket_event_locked(
                ticket_id=tid,
                actor=clean_actor,
                actor_peer_id=actor_peer_id,
                event_type="human_decision",
                body_md=clean_notes,
                meta={"option": clean_option, "reopen_to": clean_reopen},
                now_iso=now_iso,
            )
            if row["kind"] == "human_approval" and clean_reopen is None:
                wakes.extend(
                    self._unblock_dependents_locked(
                        completed_ticket_id=tid,
                        actor=clean_actor,
                        actor_peer_id=actor_peer_id,
                        now_iso=now_iso,
                    )
                )
            self._conn.commit()
            ticket = self._serialize_ticket_locked(self._require_ticket_locked(tid), include_events=True)

        targets = {h for h in (ticket["requester"], ticket["assignee"]) if h and h != clean_actor}
        for target in sorted(targets):
            wakes.append(
                WakeIntent(
                    target_handle=target,
                    reason="human_decision_resolved",
                    project_slug=ticket["project"],
                    ticket_ref=ticket["ref"],
                    ticket_id=tid,
                    urgent=True,
                    summary=f"{ticket['ref']} decided ({clean_option}) by @{clean_actor}: {ticket['title']}",
                )
            )
        return ticket, wakes

    def comment_ticket(
        self,
        *,
        ref: str | int,
        actor: str,
        actor_peer_id: str,
        body_md: str,
        notify: list[str] | None = None,
    ) -> tuple[dict[str, Any], list[WakeIntent]]:
        clean_actor = clean_handle(actor, field_name="actor")
        clean_body = _require_str(body_md, "body_md", max_len=16000)
        notify_handles = [clean_handle(h, field_name="notify[]") for h in (notify or [])]
        now_iso = utc_iso()
        with self._lock:
            row = self._require_ticket_locked(ref)
            tid = int(row["id"])
            self._record_ticket_event_locked(
                ticket_id=tid,
                actor=clean_actor,
                actor_peer_id=actor_peer_id,
                event_type="comment",
                body_md=clean_body,
                meta={"notify": notify_handles},
                now_iso=now_iso,
            )
            self._conn.execute("UPDATE tickets SET updated_at = ? WHERE id = ?", (now_iso, tid))
            self._conn.commit()
            ticket = self._serialize_ticket_locked(self._require_ticket_locked(tid), include_events=True)

        targets = set(notify_handles)
        if not targets:
            for candidate in (ticket["assignee"], ticket["requester"]):
                if candidate and candidate != clean_actor:
                    targets.add(candidate)
        targets.discard(clean_actor)
        wakes = [
            WakeIntent(
                target_handle=t,
                reason="ticket_comment",
                project_slug=ticket["project"],
                ticket_ref=ticket["ref"],
                ticket_id=tid,
                summary=f"Comment on {ticket['ref']} by @{clean_actor}: {ticket['title']}",
            )
            for t in sorted(targets)
        ]
        return ticket, wakes

    def sweep_stale_tickets(self, *, now_ts: float | None = None) -> list[WakeIntent]:
        """Reclaim expired leases and send a single reminder wake for stale in_review tickets.

        Unclaimed `open` backlog tickets stay in the assignee's sticky inbox without firing
        periodic `ticket_stale` wakes.
        """
        ts = now_ts if now_ts is not None else time.time()
        now_iso = utc_iso(ts)
        wakes: list[WakeIntent] = []

        with self._lock:
            # 1. Expire stale claimed leases back to open and notify assignee/requester.
            expired = self._conn.execute(
                """
                SELECT * FROM tickets
                WHERE status = 'claimed' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?
                """,
                (ts,),
            ).fetchall()
            for row in expired:
                tid = int(row["id"])
                prev_owner = row["claimed_by"]
                self._conn.execute(
                    """
                    UPDATE tickets
                    SET status = 'open', claimed_by = NULL, claimed_peer_id = NULL,
                        lease_expires_at = NULL, stale_nudged_at = ?,
                        version = version + 1, updated_at = ?
                    WHERE id = ?
                    """,
                    (ts, now_iso, tid),
                )
                self._record_ticket_event_locked(
                    ticket_id=tid,
                    actor="system",
                    actor_peer_id="system",
                    event_type="stale_reminder",
                    body_md=f"Lease expired for @{prev_owner}; ticket returned to open.",
                    now_iso=now_iso,
                )
                for target in sorted({h for h in (prev_owner, row["requester"]) if h}):
                    wakes.append(
                        WakeIntent(
                            target_handle=target,
                            reason="lease_expired",
                            project_slug=str(row["project_slug"]),
                            ticket_ref=f"T-{tid}",
                            ticket_id=tid,
                            summary=f"Lease expired on T-{tid}: {row['title']}",
                        )
                    )

            # 2. Nudge in_review tickets untouched beyond stale_after_s (once per stale window).
            # Unclaimed `open` backlog/deferred tickets are intentionally excluded so they do not
            # repeatedly wake assignees on a timer.
            review_rows = self._conn.execute(
                """
                SELECT * FROM tickets
                WHERE status = 'in_review' AND stale_nudged_at IS NULL
                """
            ).fetchall()
            for row in review_rows:
                tid = int(row["id"])
                dep_ids = [int(x) for x in json.loads(row["depends_on_json"])]
                if self._unmet_dependencies_locked(dep_ids):
                    continue
                updated_ts = calendar.timegm(time.strptime(row["updated_at"], "%Y-%m-%dT%H:%M:%SZ"))
                if ts - updated_ts < int(row["stale_after_s"]):
                    continue
                target = str(row["checker"] or "")
                if not target:
                    continue
                self._conn.execute("UPDATE tickets SET stale_nudged_at = ? WHERE id = ?", (ts, tid))
                self._record_ticket_event_locked(
                    ticket_id=tid,
                    actor="system",
                    actor_peer_id="system",
                    event_type="stale_reminder",
                    body_md=f"Review reminder sent to @{target} after {row['stale_after_s']}s untouched.",
                    now_iso=now_iso,
                )
                wakes.append(
                    WakeIntent(
                        target_handle=target,
                        reason="ticket_stale",
                        project_slug=str(row["project_slug"]),
                        ticket_ref=f"T-{tid}",
                        ticket_id=tid,
                        summary=f"Stale review reminder for T-{tid}: {row['title']}",
                    )
                )

            if expired or wakes:
                self._conn.commit()
        return wakes

    # ------------------------------------------------------------------
    # Decisions (D-n)
    # ------------------------------------------------------------------
    def _serialize_decision(self, row: sqlite3.Row) -> dict[str, Any]:
        did = int(row["id"])
        return {
            "id": did,
            "ref": f"D-{did}",
            "project": row["project_slug"],
            "title": row["title"],
            "rationale_md": row["rationale_md"],
            "status": row["status"],
            "superseded_by": f"D-{row['superseded_by']}" if row["superseded_by"] is not None else None,
            "ticket_ref": f"T-{row['ticket_id']}" if row["ticket_id"] is not None else None,
            "decided_by": row["decided_by"],
            "created_at": row["created_at"],
        }

    def create_decision(
        self,
        *,
        project_slug: str,
        title: str,
        rationale_md: str,
        actor: str,
        ticket_ref: str | None = None,
        supersedes_ref: str | None = None,
    ) -> dict[str, Any]:
        clean_actor = clean_handle(actor, field_name="actor")
        clean_title = _require_str(title, "title", max_len=240)
        clean_rat = _require_str(rationale_md, "rationale_md", max_len=32000)
        now_iso = utc_iso()

        with self._lock:
            proj = self._require_project_locked(project_slug)
            tid = parse_ticket_ref(ticket_ref) if ticket_ref else None
            if tid is not None:
                self._require_ticket_locked(tid)
            old_did = parse_decision_ref(supersedes_ref) if supersedes_ref else None
            if old_did is not None:
                old_row = self._conn.execute("SELECT * FROM decisions WHERE id = ?", (old_did,)).fetchone()
                if old_row is None:
                    raise NotFoundError(f"Decision 'D-{old_did}' not found")
                if old_row["status"] != "active":
                    raise ConflictError(f"Decision 'D-{old_did}' is already superseded")

            cur = self._conn.execute(
                """
                INSERT INTO decisions (project_slug, title, rationale_md, status, ticket_id, decided_by, created_at)
                VALUES (?, ?, ?, 'active', ?, ?, ?)
                """,
                (proj["slug"], clean_title, clean_rat, tid, clean_actor, now_iso),
            )
            new_id = int(cur.lastrowid)
            if old_did is not None:
                self._conn.execute(
                    "UPDATE decisions SET status = 'superseded', superseded_by = ? WHERE id = ?",
                    (new_id, old_did),
                )
            self._fts_upsert(
                doc_key=f"decision:{new_id}",
                entity_type="decision",
                project_slug=proj["slug"],
                ref=f"D-{new_id}",
                title=clean_title,
                body=clean_rat,
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM decisions WHERE id = ?", (new_id,)).fetchone()
            assert row is not None
            return self._serialize_decision(row)

    def list_decisions(
        self, *, project_slug: str | None = None, include_superseded: bool = False
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if project_slug:
            clauses.append("project_slug = ?")
            params.append(clean_slug(project_slug))
        if not include_superseded:
            clauses.append("status = 'active'")
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(f"SELECT * FROM decisions {where_sql} ORDER BY id DESC", params).fetchall()
            return [self._serialize_decision(r) for r in rows]

    # ------------------------------------------------------------------
    # Project History / Log entries & Cursors
    # ------------------------------------------------------------------
    def _serialize_log_entry(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "project": row["project_slug"],
            "seq": int(row["seq"]),
            "author": row["author"],
            "kind": row["kind"],
            "body_md": row["body_md"],
            "to": json.loads(row["to_json"]),
            "ticket_ref": f"T-{row['ticket_id']}" if row["ticket_id"] is not None else None,
            "created_at": row["created_at"],
        }

    def post_log_entry(
        self,
        *,
        project_slug: str,
        actor: str,
        body_md: str,
        kind: str = "note",
        to: list[str] | None = None,
        ticket_ref: str | None = None,
    ) -> tuple[dict[str, Any], list[WakeIntent]]:
        clean_actor = clean_handle(actor, field_name="actor")
        clean_kind = kind.strip().lower()
        if clean_kind not in VALID_LOG_KINDS:
            raise ValidationError(f"kind must be one of {sorted(VALID_LOG_KINDS)}")
        clean_body = _require_str(body_md, "body_md", max_len=65536)
        clean_to = list(dict.fromkeys(clean_handle(h, field_name="to[]") for h in (to or [])))
        now_iso = utc_iso()

        with self._lock:
            proj = self._require_project_locked(project_slug)
            tid = parse_ticket_ref(ticket_ref) if ticket_ref else None
            if tid is not None:
                self._require_ticket_locked(tid)
            seq = int(proj["next_log_seq"])
            self._conn.execute(
                "UPDATE projects SET next_log_seq = ?, updated_at = ? WHERE slug = ?", (seq + 1, now_iso, proj["slug"])
            )
            cur = self._conn.execute(
                """
                INSERT INTO log_entries (project_slug, seq, author, kind, body_md, to_json, ticket_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (proj["slug"], seq, clean_actor, clean_kind, clean_body, json.dumps(clean_to), tid, now_iso),
            )
            entry_id = int(cur.lastrowid)
            self._fts_upsert(
                doc_key=f"log:{entry_id}",
                entity_type="log",
                project_slug=proj["slug"],
                ref=f"#{seq}",
                title=f"{proj['slug']} #{seq} ({clean_kind}) by @{clean_actor}",
                body=clean_body,
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM log_entries WHERE id = ?", (entry_id,)).fetchone()
            assert row is not None
            entry = self._serialize_log_entry(row)

        wakes = [
            WakeIntent(
                target_handle=target,
                reason="log_mention",
                project_slug=entry["project"],
                ticket_ref=entry["ticket_ref"],
                ticket_id=tid,
                log_seq=seq,
                summary=f"[{entry['project']} #{seq}] @{clean_actor} mentioned @{target}",
            )
            for target in clean_to
            if target != clean_actor
        ]
        return entry, wakes

    def list_log_entries(self, *, project_slug: str, since_seq: int = 0, limit: int = 50) -> list[dict[str, Any]]:
        clean = clean_slug(project_slug)
        lim = max(1, min(200, int(limit)))
        with self._lock:
            self._require_project_locked(clean)
            rows = self._conn.execute(
                """
                SELECT * FROM log_entries
                WHERE project_slug = ? AND seq > ?
                ORDER BY seq ASC
                LIMIT ?
                """,
                (clean, max(0, int(since_seq)), lim),
            ).fetchall()
            return [self._serialize_log_entry(r) for r in rows]

    def ack_log(self, *, handle: str, project_slug: str, read_seq: int | None = None) -> dict[str, Any]:
        h = clean_handle(handle)
        now_iso = utc_iso()
        with self._lock:
            proj = self._require_project_locked(project_slug)
            latest = max(0, int(proj["next_log_seq"]) - 1)
            target = latest if read_seq is None else int(read_seq)
            if target < 0 or target > latest:
                raise ValidationError(f"read_seq must be in 0..={latest}")
            self._conn.execute(
                """
                INSERT INTO cursors (handle, project_slug, read_seq, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(handle, project_slug) DO UPDATE SET
                    read_seq = MAX(cursors.read_seq, excluded.read_seq),
                    updated_at = excluded.updated_at
                """,
                (h, proj["slug"], target, now_iso),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT read_seq, updated_at FROM cursors WHERE handle = ? AND project_slug = ?",
                (h, proj["slug"]),
            ).fetchone()
            assert row is not None
            return {
                "handle": h,
                "project": proj["slug"],
                "read_seq": int(row["read_seq"]),
                "latest_seq": latest,
                "updated_at": row["updated_at"],
            }

    # ------------------------------------------------------------------
    # Sticky Inbox (open tickets NEVER disappear on ack!)
    # ------------------------------------------------------------------
    def get_inbox(self, *, handle: str, project_slug: str | None = None) -> dict[str, Any]:
        h = clean_handle(handle)
        clean_proj = clean_slug(project_slug) if project_slug else None
        with self._lock:
            proj_clause = "AND project_slug = ?" if clean_proj else ""
            base_params: list[Any] = [clean_proj] if clean_proj else []

            assigned = [
                self._serialize_ticket_locked(r)
                for r in self._conn.execute(
                    f"""
                    SELECT * FROM tickets
                    WHERE assignee = ? AND status IN ('open', 'claimed') {proj_clause}
                    ORDER BY CASE priority WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END, id ASC
                    """,
                    [h, *base_params],
                ).fetchall()
            ]
            reviews = [
                self._serialize_ticket_locked(r)
                for r in self._conn.execute(
                    f"""
                    SELECT * FROM tickets
                    WHERE checker = ? AND status = 'in_review' {proj_clause}
                    ORDER BY id ASC
                    """,
                    [h, *base_params],
                ).fetchall()
            ]
            human_queue = [
                self._serialize_ticket_locked(r)
                for r in self._conn.execute(
                    f"""
                    SELECT * FROM tickets
                    WHERE status = 'blocked_human' AND (assignee = ? OR assignee IS NULL) {proj_clause}
                    ORDER BY id ASC
                    """,
                    [h, *base_params],
                ).fetchall()
            ]
            waiting_on_others = [
                self._serialize_ticket_locked(r)
                for r in self._conn.execute(
                    f"""
                    SELECT * FROM tickets
                    WHERE requester = ? AND status NOT IN ('done', 'canceled')
                      AND (assignee IS NULL OR assignee != ?) {proj_clause}
                    ORDER BY id ASC
                    """,
                    [h, h, *base_params],
                ).fetchall()
            ]

            # Unread log mentions since cursor
            proj_rows = (
                [self._require_project_locked(clean_proj)]
                if clean_proj
                else self._conn.execute("SELECT * FROM projects WHERE archived = 0 ORDER BY slug ASC").fetchall()
            )
            cursor_map = {
                str(r["project_slug"]): int(r["read_seq"])
                for r in self._conn.execute(
                    "SELECT project_slug, read_seq FROM cursors WHERE handle = ?", (h,)
                ).fetchall()
            }
            unread_mentions: list[dict[str, Any]] = []
            for p in proj_rows:
                ps = str(p["slug"])
                rseq = cursor_map.get(ps, 0)
                rows = self._conn.execute(
                    "SELECT * FROM log_entries WHERE project_slug = ? AND seq > ? AND author != ? ORDER BY seq ASC",
                    (ps, rseq, h),
                ).fetchall()
                for er in rows:
                    to_list = json.loads(er["to_json"])
                    if h in to_list:
                        unread_mentions.append(self._serialize_log_entry(er))

            return {
                "handle": h,
                "assigned_tickets": assigned,
                "review_requests": reviews,
                "human_approvals": human_queue,
                "waiting_on_others": waiting_on_others,
                "unread_log_mentions": unread_mentions,
                "counts": {
                    "assigned": len(assigned),
                    "reviews": len(reviews),
                    "human_approvals": len(human_queue),
                    "waiting_on_others": len(waiting_on_others),
                    "unread_mentions": len(unread_mentions),
                },
            }

    # ------------------------------------------------------------------
    # Search (FTS5 across tickets, decisions, and history)
    # ------------------------------------------------------------------
    def search(self, query: str, *, project_slug: str | None = None, limit: int = 30) -> list[dict[str, Any]]:
        clean_q = _require_str(query, "query", max_len=200)
        # Escape FTS5 operators by quoting individual tokens safely.
        tokens = [t.replace('"', "") for t in clean_q.split() if t.strip()]
        if not tokens:
            return []
        fts_query = " AND ".join(f'"{tok}"' for tok in tokens)
        lim = max(1, min(100, int(limit)))
        with self._lock:
            if project_slug:
                p_slug = clean_slug(project_slug)
                rows = self._conn.execute(
                    """
                    SELECT entity_type, project_slug, ref, title,
                           snippet(search_fts, 5, '[', ']', '...', 18) AS snippet
                    FROM search_fts
                    WHERE search_fts MATCH ? AND project_slug = ?
                    ORDER BY rank
                    LIMIT ?
                    """,
                    (fts_query, p_slug, lim),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT entity_type, project_slug, ref, title,
                           snippet(search_fts, 5, '[', ']', '...', 18) AS snippet
                    FROM search_fts
                    WHERE search_fts MATCH ?
                    ORDER BY rank
                    LIMIT ?
                    """,
                    (fts_query, lim),
                ).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Content-addressed artifacts (>44 KB specs, logs, screenshots)
    # ------------------------------------------------------------------
    def store_artifact(
        self,
        *,
        project_slug: str,
        filename: str,
        content_type: str,
        data: bytes,
        uploaded_by: str,
        ticket_ref: str | None = None,
    ) -> dict[str, Any]:
        if len(data) == 0:
            raise ValidationError("Artifact body must not be empty")
        if len(data) > MAX_ARTIFACT_BYTES:
            raise PayloadTooLargeError(f"Artifact exceeds {MAX_ARTIFACT_BYTES} byte limit")
        clean_name = filename.strip()
        if not SAFE_FILENAME_RE.fullmatch(clean_name):
            raise ValidationError(f"Unsafe artifact filename: {filename!r}")
        clean_ct = content_type.strip() or "application/octet-stream"
        if not SAFE_CONTENT_TYPE_RE.fullmatch(clean_ct):
            raise ValidationError(f"Invalid content_type: {content_type!r}")
        clean_actor = clean_handle(uploaded_by, field_name="uploaded_by")
        digest = hashlib.sha256(data).hexdigest()
        art_id = uuid.uuid4().hex
        now_iso = utc_iso()

        with self._lock:
            proj = self._require_project_locked(project_slug)
            tid = parse_ticket_ref(ticket_ref) if ticket_ref else None
            if tid is not None:
                self._require_ticket_locked(tid)
            row = self._conn.execute("SELECT COALESCE(SUM(byte_len), 0) AS total FROM artifacts").fetchone()
            total_bytes = int(row["total"]) if row else 0
            if total_bytes + len(data) > MAX_TOTAL_ARTIFACT_BYTES:
                raise PayloadTooLargeError("Artifact store quota exceeded")

            blob_dir = self.artifacts_dir / digest[:2]
            blob_dir.mkdir(parents=True, exist_ok=True)
            blob_path = blob_dir / digest
            if not blob_path.exists():
                fd, tmp_name = tempfile.mkstemp(dir=str(blob_dir), prefix=".art.")
                try:
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(data)
                        fh.flush()
                        os.fsync(fh.fileno())
                    os.chmod(tmp_name, 0o600)
                    os.replace(tmp_name, blob_path)
                finally:
                    if os.path.exists(tmp_name):
                        os.unlink(tmp_name)

            self._conn.execute(
                """
                INSERT INTO artifacts (id, sha256, project_slug, ticket_id, filename, content_type, byte_len, uploaded_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (art_id, digest, proj["slug"], tid, clean_name, clean_ct, len(data), clean_actor, now_iso),
            )
            self._conn.commit()
            return {
                "id": art_id,
                "sha256": digest,
                "project": proj["slug"],
                "ticket_ref": f"T-{tid}" if tid is not None else None,
                "filename": clean_name,
                "content_type": clean_ct,
                "byte_len": len(data),
                "uploaded_by": clean_actor,
                "created_at": now_iso,
            }

    def read_artifact(self, artifact_id: str) -> tuple[dict[str, Any], bytes]:
        clean_id = _require_str(artifact_id, "artifact_id", max_len=64)
        with self._lock:
            row = self._conn.execute("SELECT * FROM artifacts WHERE id = ?", (clean_id,)).fetchone()
            if row is None:
                raise NotFoundError(f"Artifact '{clean_id}' not found")
            meta = dict(row)
        blob_path = self.artifacts_dir / meta["sha256"][:2] / meta["sha256"]
        if not blob_path.is_file():
            raise NotFoundError(f"Artifact blob for '{clean_id}' missing on disk")
        return meta, blob_path.read_bytes()

    # ------------------------------------------------------------------
    # Wake audit log
    # ------------------------------------------------------------------
    def record_wake(
        self,
        *,
        intent: WakeIntent,
        payload: dict[str, Any],
        delivered_peers: int,
        status: str,
        error: str | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO wake_log (
                    target_handle, reason, project_slug, ticket_id,
                    payload_json, delivered_peers, status, error, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    intent.target_handle,
                    intent.reason,
                    intent.project_slug,
                    intent.ticket_id,
                    json.dumps(payload, separators=(",", ":")),
                    int(delivered_peers),
                    status,
                    error,
                    utc_iso(),
                ),
            )
            self._conn.commit()

    def list_recent_wakes(self, *, limit: int = 50) -> list[dict[str, Any]]:
        lim = max(1, min(200, int(limit)))
        with self._lock:
            rows = self._conn.execute("SELECT * FROM wake_log ORDER BY id DESC LIMIT ?", (lim,)).fetchall()
            return [
                {
                    "id": int(r["id"]),
                    "target_handle": r["target_handle"],
                    "reason": r["reason"],
                    "project": r["project_slug"],
                    "ticket_ref": f"T-{r['ticket_id']}" if r["ticket_id"] is not None else None,
                    "delivered_peers": int(r["delivered_peers"]),
                    "status": r["status"],
                    "error": r["error"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    def get_state_version(self) -> str:
        """Return a cheap token that changes whenever visible Pen HQ state mutates."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT
                  COALESCE((SELECT MAX(seq) FROM ticket_events), 0),
                  COALESCE((SELECT MAX(id) FROM log_entries), 0),
                  COALESCE((SELECT MAX(id) FROM decisions), 0),
                  COALESCE((SELECT MAX(id) FROM wake_log), 0),
                  COALESCE((SELECT MAX(updated_at) FROM tickets), ''),
                  COALESCE((SELECT MAX(updated_at) FROM projects), ''),
                  COALESCE((SELECT MAX(updated_at) FROM org_members), '')
                """
            ).fetchone()
            assert row is not None
            return f"{row[0]}:{row[1]}:{row[2]}:{row[3]}:{row[4]}:{row[5]}:{row[6]}"
