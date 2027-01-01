#!/usr/bin/env python3
"""Migrate a legacy Pen HQ SQLite database to the trimmed schema.

What this script changes (inside a single SQLite transaction after taking a
verified online backup copy):
  - org_members: drop dnd_until, dnd_reason
  - projects: drop brief_version
  - tickets: drop kind, lease_expires_at, stale_after_s, stale_nudged_at,
    depends_on_json, options_json, decision_option; enforce assignee NOT NULL
    (coalescing legacy NULL/empty assignee to requester); map status:
      * claimed -> in_progress
      * blocked_human -> open (appending a migration note to body_md)
      * open human_approval -> open (appending a migration note to body_md)
      * done human_approval -> done (preserving decision_option in resolution_md)
      * canceled human_approval -> canceled (preserved, not reopened)
  - log_entries: drop kind
  - drop artifacts table (on-disk artifacts/ directory is left untouched for reversibility)

Preserves all rows and counts across org_members, projects, tickets,
ticket_events, decisions, log_entries, cursors, wake_log, and search_fts,
as well as sqlite_sequence counters.

Reversibility:
  Always takes a verified SQLite online backup before mutating the target DB
  and refuses to overwrite an existing backup file. To roll back, stop penhq,
  replace penhq.sqlite with the backup file (removing stale -wal/-shm files),
  and start the previous penhq revision.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any

VALID_TARGET_STATUSES = frozenset({"open", "in_progress", "in_review", "done", "canceled"})

_COUNT_TABLES = (
    "org_members",
    "projects",
    "tickets",
    "ticket_events",
    "decisions",
    "log_entries",
    "cursors",
    "wake_log",
    "search_fts",
)


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {str(r[1]) for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def _has_table(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
    return row is not None


def _snapshot_counts(conn: sqlite3.Connection) -> dict[str, int]:
    return {t: int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]) for t in _COUNT_TABLES}


def _snapshot_decisions(conn: sqlite3.Connection) -> list[tuple[Any, ...]]:
    return [
        tuple(r)
        for r in conn.execute(
            """
            SELECT id, project_slug, title, rationale_md, status, superseded_by, ticket_id, decided_by, created_at
            FROM decisions
            ORDER BY id ASC
            """
        ).fetchall()
    ]


def _snapshot_sequences(conn: sqlite3.Connection) -> dict[str, int]:
    if not _has_table(conn, "sqlite_sequence"):
        return {}
    return {str(r[0]): int(r[1]) for r in conn.execute("SELECT name, seq FROM sqlite_sequence").fetchall()}


def _parse_options_json(raw: Any) -> list[str]:
    if not raw:
        return []
    try:
        parsed = json.loads(str(raw))
    except json.JSONDecodeError:
        return []
    if not isinstance(parsed, list):
        return []
    return [str(x).strip() for x in parsed if str(x).strip()]


def _append_note(existing: str, note: str) -> str:
    base = (existing or "").rstrip()
    if note in base:
        return base
    return f"{base}\n\n{note}" if base else note


def inspect_db(conn: sqlite3.Connection) -> dict[str, Any]:
    """Inspect a Pen HQ SQLite DB and report whether legacy schema/data needs migration."""
    org_cols = _table_columns(conn, "org_members")
    proj_cols = _table_columns(conn, "projects")
    ticket_cols = _table_columns(conn, "tickets")
    log_cols = _table_columns(conn, "log_entries")

    has_artifacts = _has_table(conn, "artifacts")
    legacy_columns = {
        "org_members": sorted(org_cols & {"dnd_until", "dnd_reason"}),
        "projects": sorted(proj_cols & {"brief_version"}),
        "tickets": sorted(
            ticket_cols
            & {
                "kind",
                "lease_expires_at",
                "stale_after_s",
                "stale_nudged_at",
                "depends_on_json",
                "options_json",
                "decision_option",
            }
        ),
        "log_entries": sorted(log_cols & {"kind"}),
    }

    claimed_ids = [int(r[0]) for r in conn.execute("SELECT id FROM tickets WHERE status = 'claimed' ORDER BY id")]
    blocked_human_ids = [
        int(r[0]) for r in conn.execute("SELECT id FROM tickets WHERE status = 'blocked_human' ORDER BY id")
    ]
    null_assignee_ids = [
        int(r[0])
        for r in conn.execute("SELECT id FROM tickets WHERE assignee IS NULL OR TRIM(assignee) = '' ORDER BY id")
    ]
    human_approval_ids: list[int] = []
    if "kind" in ticket_cols:
        human_approval_ids = [
            int(r[0]) for r in conn.execute("SELECT id FROM tickets WHERE kind = 'human_approval' ORDER BY id")
        ]

    unknown_statuses = [
        (int(r[0]), str(r[1]))
        for r in conn.execute(
            "SELECT id, status FROM tickets "
            "WHERE status NOT IN ('open', 'in_progress', 'in_review', 'done', 'canceled', 'claimed', 'blocked_human') "
            "ORDER BY id"
        )
    ]

    needs_migration = bool(
        has_artifacts
        or any(legacy_columns.values())
        or claimed_ids
        or blocked_human_ids
        or null_assignee_ids
        or unknown_statuses
    )

    return {
        "needs_migration": needs_migration,
        "has_artifacts_table": has_artifacts,
        "legacy_columns": legacy_columns,
        "claimed_ticket_ids": claimed_ids,
        "blocked_human_ticket_ids": blocked_human_ids,
        "human_approval_ticket_ids": human_approval_ids,
        "null_assignee_ticket_ids": null_assignee_ids,
        "unknown_statuses": unknown_statuses,
        "counts": _snapshot_counts(conn),
        "sequences": _snapshot_sequences(conn),
    }


def backup_sqlite_db(src_path: Path, backup_path: Path) -> None:
    """Create a standalone verified online backup of src_path at backup_path without overwriting."""
    if backup_path.exists():
        raise FileExistsError(
            f"Backup path already exists: {backup_path}. Choose a fresh --backup path so prior backups are never overwritten."
        )
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    # Create with 0600 before SQLite writes to avoid exposing DB contents to other local users.
    fd = os.open(str(backup_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    try:
        src = sqlite3.connect(str(src_path))
        dst = sqlite3.connect(str(backup_path))
        try:
            src.backup(dst)
            dst.commit()
            check = [r[0] for r in dst.execute("PRAGMA integrity_check").fetchall()]
            if check != ["ok"]:
                raise RuntimeError(f"Backup integrity check failed: {check!r}")
        finally:
            dst.close()
            src.close()
    except Exception:
        backup_path.unlink(missing_ok=True)
        raise


def migrate_db(
    db_path: Path,
    *,
    backup_path: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Migrate a Pen HQ SQLite database in place after creating a verified backup."""
    target = Path(db_path).expanduser().resolve()
    if not target.is_file():
        raise FileNotFoundError(f"Database file not found: {target}")

    resolved_backup = (
        Path(backup_path).expanduser().resolve()
        if backup_path is not None
        else target.with_name(f"{target.name}.bak-pre-trim")
    )
    if resolved_backup == target:
        raise ValueError("backup_path must be different from db_path")

    conn = sqlite3.connect(str(target), isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout=5000")
        plan = inspect_db(conn)
        if plan["unknown_statuses"]:
            raise ValueError(f"Unsupported legacy ticket status(es): {plan['unknown_statuses']!r}")

        if not plan["needs_migration"]:
            return {
                "status": "already_migrated",
                "db_path": str(target),
                "backup_path": None,
                "plan": plan,
            }

        if dry_run:
            return {
                "status": "dry_run",
                "db_path": str(target),
                "backup_path": str(resolved_backup),
                "plan": plan,
            }

        before_counts = _snapshot_counts(conn)
        before_decisions = _snapshot_decisions(conn)
        before_sequences = _snapshot_sequences(conn)

        # Verify source integrity before making any copy or change.
        src_check = [r[0] for r in conn.execute("PRAGMA integrity_check").fetchall()]
        if src_check != ["ok"]:
            raise RuntimeError(f"Source database integrity check failed before migration: {src_check!r}")
    finally:
        conn.close()

    # Step 1: Take and verify online backup copy (kept permanently on disk for rollback).
    backup_sqlite_db(target, resolved_backup)

    # Step 2: Run the schema + data migration inside a single ACID transaction.
    conn = sqlite3.connect(str(target), isolation_level=None)
    conn.row_factory = sqlite3.Row
    migrated_tickets: list[dict[str, Any]] = []
    try:
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute("BEGIN IMMEDIATE")
        try:
            # 2a. org_members
            org_cols = _table_columns(conn, "org_members")
            if org_cols & {"dnd_until", "dnd_reason"}:
                conn.execute(
                    """
                    CREATE TABLE org_members_new (
                        handle TEXT PRIMARY KEY,
                        kind TEXT NOT NULL DEFAULT 'agent',
                        role TEXT NOT NULL DEFAULT 'worker',
                        summary TEXT NOT NULL DEFAULT '',
                        capabilities_json TEXT NOT NULL DEFAULT '[]',
                        projects_json TEXT NOT NULL DEFAULT '["*"]',
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    INSERT INTO org_members_new (
                        handle, kind, role, summary, capabilities_json, projects_json, updated_at
                    )
                    SELECT handle, kind, role, summary, capabilities_json, projects_json, updated_at
                    FROM org_members
                    """
                )
                conn.execute("DROP TABLE org_members")
                conn.execute("ALTER TABLE org_members_new RENAME TO org_members")

            # 2b. projects
            proj_cols = _table_columns(conn, "projects")
            if "brief_version" in proj_cols:
                conn.execute(
                    """
                    CREATE TABLE projects_new (
                        slug TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        purpose TEXT NOT NULL,
                        brief_md TEXT NOT NULL DEFAULT '',
                        repo_urls_json TEXT NOT NULL DEFAULT '[]',
                        next_log_seq INTEGER NOT NULL DEFAULT 1,
                        archived INTEGER NOT NULL DEFAULT 0,
                        updated_by TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    INSERT INTO projects_new (
                        slug, name, purpose, brief_md, repo_urls_json,
                        next_log_seq, archived, updated_by, created_at, updated_at
                    )
                    SELECT slug, name, purpose, brief_md, repo_urls_json,
                           next_log_seq, archived, updated_by, created_at, updated_at
                    FROM projects
                    """
                )
                conn.execute("DROP TABLE projects")
                conn.execute("ALTER TABLE projects_new RENAME TO projects")

            # 2c. tickets (rebuild with NOT NULL assignee, dropped legacy columns, mapped statuses)
            ticket_cols = _table_columns(conn, "tickets")
            has_kind = "kind" in ticket_cols
            has_options = "options_json" in ticket_cols
            has_decision_option = "decision_option" in ticket_cols

            old_ticket_rows = conn.execute("SELECT * FROM tickets ORDER BY id ASC").fetchall()
            conn.execute(
                """
                CREATE TABLE tickets_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project_slug TEXT NOT NULL REFERENCES projects(slug),
                    title TEXT NOT NULL,
                    body_md TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    priority TEXT NOT NULL DEFAULT 'normal',
                    requester TEXT NOT NULL,
                    assignee TEXT NOT NULL,
                    checker TEXT,
                    claimed_by TEXT,
                    claimed_peer_id TEXT,
                    resolution_md TEXT,
                    version INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    closed_at TEXT
                )
                """
            )
            fts_updates: list[tuple[int, str, str, str]] = []
            for row in old_ticket_rows:
                tid = int(row["id"])
                orig_status = str(row["status"])
                orig_kind = str(row["kind"]) if has_kind and row["kind"] is not None else "work"
                orig_assignee = (row["assignee"] or "").strip() if row["assignee"] is not None else ""
                requester = str(row["requester"])
                new_assignee = orig_assignee or requester
                new_body = str(row["body_md"] or "")
                new_resolution = row["resolution_md"]
                options = _parse_options_json(row["options_json"]) if has_options else []
                decision_opt = (
                    str(row["decision_option"]).strip()
                    if has_decision_option and row["decision_option"]
                    else ""
                )

                changes: list[str] = []
                if orig_status == "claimed":
                    new_status = "in_progress"
                    changes.append("status:claimed->in_progress")
                elif orig_status == "blocked_human":
                    new_status = "open"
                    opt_suffix = f"; former options: {', '.join(options)}" if options else ""
                    note = f"[Migrated from {orig_status} ({orig_kind}) -> open{opt_suffix}]"
                    new_body = _append_note(new_body, note)
                    changes.append("status:blocked_human->open")
                elif orig_status in VALID_TARGET_STATUSES:
                    new_status = orig_status
                    if orig_kind == "human_approval" and new_status == "open":
                        opt_suffix = f"; former options: {', '.join(options)}" if options else ""
                        note = f"[Migrated from human_approval -> open{opt_suffix}]"
                        new_body = _append_note(new_body, note)
                        changes.append("kind:human_approval->open_note")
                    elif orig_kind == "human_approval" and new_status == "done" and decision_opt:
                        new_resolution = _append_note(str(new_resolution or ""), f"[Selected option: {decision_opt}]")
                        changes.append("decision_option->resolution_md")
                else:
                    raise ValueError(f"Unsupported legacy ticket status {orig_status!r} on T-{tid}")

                if not orig_assignee:
                    changes.append(f"assignee:NULL->{new_assignee}")

                if new_body != str(row["body_md"] or ""):
                    fts_updates.append((tid, str(row["project_slug"]), str(row["title"]), new_body))
                if changes:
                    migrated_tickets.append({"ref": f"T-{tid}", "changes": changes})

                conn.execute(
                    """
                    INSERT INTO tickets_new (
                        id, project_slug, title, body_md, status, priority,
                        requester, assignee, checker, claimed_by, claimed_peer_id,
                        resolution_md, version, created_at, updated_at, closed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tid,
                        row["project_slug"],
                        row["title"],
                        new_body,
                        new_status,
                        row["priority"],
                        requester,
                        new_assignee,
                        row["checker"],
                        row["claimed_by"],
                        row["claimed_peer_id"],
                        new_resolution,
                        int(row["version"]),
                        row["created_at"],
                        row["updated_at"],
                        row["closed_at"],
                    ),
                )

            conn.execute("DROP TABLE tickets")
            conn.execute("ALTER TABLE tickets_new RENAME TO tickets")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_tickets_project_status ON tickets(project_slug, status)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_tickets_assignee_status ON tickets(assignee, status)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_tickets_checker_status ON tickets(checker, status)")

            # Keep FTS5 in sync for any already-indexed ticket whose body_md gained a migration note.
            for tid, proj_slug, title, body in fts_updates:
                doc_key = f"ticket:{tid}"
                if conn.execute("SELECT 1 FROM search_fts WHERE doc_key = ?", (doc_key,)).fetchone() is not None:
                    conn.execute("DELETE FROM search_fts WHERE doc_key = ?", (doc_key,))
                    conn.execute(
                        "INSERT INTO search_fts (doc_key, entity_type, project_slug, ref, title, body) "
                        "VALUES (?, 'ticket', ?, ?, ?, ?)",
                        (doc_key, proj_slug, f"T-{tid}", title, body),
                    )

            # 2d. log_entries
            log_cols = _table_columns(conn, "log_entries")
            if "kind" in log_cols:
                conn.execute(
                    """
                    CREATE TABLE log_entries_new (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        project_slug TEXT NOT NULL REFERENCES projects(slug),
                        seq INTEGER NOT NULL,
                        author TEXT NOT NULL,
                        body_md TEXT NOT NULL,
                        to_json TEXT NOT NULL DEFAULT '[]',
                        ticket_id INTEGER REFERENCES tickets(id),
                        created_at TEXT NOT NULL,
                        UNIQUE(project_slug, seq)
                    )
                    """
                )
                conn.execute(
                    """
                    INSERT INTO log_entries_new (
                        id, project_slug, seq, author, body_md, to_json, ticket_id, created_at
                    )
                    SELECT id, project_slug, seq, author, body_md, to_json, ticket_id, created_at
                    FROM log_entries
                    """
                )
                conn.execute("DROP TABLE log_entries")
                conn.execute("ALTER TABLE log_entries_new RENAME TO log_entries")
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_log_entries_project_seq ON log_entries(project_slug, seq)"
                )

            # 2e. Drop artifacts table (keep any on-disk artifacts/ directory untouched for reversibility)
            conn.execute("DROP INDEX IF EXISTS idx_artifacts_ticket")
            conn.execute("DROP TABLE IF EXISTS artifacts")

            # 2f. Ensure sqlite_sequence counters never regress below pre-migration values.
            for seq_name, prev_seq in before_sequences.items():
                if not _has_table(conn, seq_name):
                    continue
                cur_row = conn.execute(
                    "SELECT seq FROM sqlite_sequence WHERE name = ?", (seq_name,)
                ).fetchone()
                if cur_row is None:
                    conn.execute("INSERT INTO sqlite_sequence (name, seq) VALUES (?, ?)", (seq_name, prev_seq))
                elif int(cur_row["seq"]) < prev_seq:
                    conn.execute("UPDATE sqlite_sequence SET seq = ? WHERE name = ?", (prev_seq, seq_name))

            # 2g. Verify foreign keys, row counts, and decision rows verbatim before committing.
            fk_errors = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk_errors:
                raise RuntimeError(f"Foreign key check failed: {[tuple(r) for r in fk_errors]!r}")

            after_counts = _snapshot_counts(conn)
            if after_counts != before_counts:
                raise RuntimeError(f"Row count mismatch after migration: before={before_counts}, after={after_counts}")

            after_decisions = _snapshot_decisions(conn)
            if after_decisions != before_decisions:
                raise RuntimeError("Decision rows changed unexpectedly during migration")

            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

        conn.execute("PRAGMA foreign_keys=ON")
        post_check = [r[0] for r in conn.execute("PRAGMA integrity_check").fetchall()]
        if post_check != ["ok"]:
            raise RuntimeError(f"Post-migration integrity check failed: {post_check!r}")
        after_sequences = _snapshot_sequences(conn)
        post_plan = inspect_db(conn)
        if post_plan["needs_migration"]:
            raise RuntimeError(f"Database still reports needs_migration after migration: {post_plan!r}")
    finally:
        conn.close()

    return {
        "status": "migrated",
        "db_path": str(target),
        "backup_path": str(resolved_backup),
        "counts_before": before_counts,
        "counts_after": after_counts,
        "decisions_verified_identical": len(before_decisions),
        "sequences_before": before_sequences,
        "sequences_after": after_sequences,
        "migrated_tickets": migrated_tickets,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Migrate a legacy Pen HQ SQLite database to the trimmed schema (takes a verified backup first)."
    )
    parser.add_argument("--db", required=True, help="Path to penhq.sqlite")
    parser.add_argument(
        "--backup",
        help="Path for pre-migration SQLite backup copy (default: <db>.bak-pre-trim; refuses to overwrite)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Inspect the database and print what would change without writing anything",
    )
    args = parser.parse_args(argv)
    result = migrate_db(
        Path(args.db),
        backup_path=Path(args.backup) if args.backup else None,
        dry_run=bool(args.dry_run),
    )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
