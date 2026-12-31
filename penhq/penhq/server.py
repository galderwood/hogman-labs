"""Dual-socket / loopback HTTP server for Pen HQ (pure Python stdlib).

Security & Transport Model:
- `--hogman-socket` (0600 UDS in 0700 dir — RECOMMENDED):
  Strictly requires verified `X-Hogman-Peer-Id` injected by Hogman `ALPN_STREAM` (`http_identity = true`).
  Rejects missing/duplicate/invalid headers (401) and unknown/revoked pen peers (403).
- `--listen 127.0.0.1:PORT` / `[::1]:PORT` (ONLY with explicit `--trust-loopback-identity-headers`):
  Fails closed unless `--trust-loopback-identity-headers` is explicitly passed, because any local
  process on the same host (including same-UID tools or co-located agents) can connect to loopback
  TCP and forge `X-Hogman-*` headers. Use strictly on dedicated isolated hosts/containers when
  fronting the browser Web UI via Hogman `ALPN_WEB`. Rejects resolver-dependent `localhost`.
- `--local-socket` (0600 UDS in 0700 dir):
  Verifies `getpeereid` / `SO_PEERCRED` UID == server UID, unconditionally IGNORES all
  `X-Hogman-*` headers, and authenticates as host local admin (zero bearer tokens).
- Browser UI mutations enforce strict same-origin (`Sec-Fetch-Site: same-origin` or matching Host).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import shlex
import signal
import socket
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from penhq import __version__
from penhq.hogman import (
    DEFAULT_WAKE_APP,
    CallerIdentity,
    HogmanApiClient,
    HogmanWakeDispatcher,
    PenDirectory,
    discover_hogman_api_sock,
    get_unix_peer_uid,
    is_valid_pen_slug,
    resolve_hogman_caller,
)
from penhq.store import (
    MAX_ARTIFACT_BYTES,
    VALID_KINDS,
    VALID_LOG_KINDS,
    VALID_ORG_ROLES,
    VALID_PRIORITIES,
    VALID_TICKET_KINDS,
    VALID_TICKET_STATUSES,
    VALID_VERDICTS,
    ConflictError,
    ForbiddenError,
    PayloadTooLargeError,
    PenHQStore,
    StoreError,
    ValidationError,
    clean_handle,
)
from penhq.web import (
    LIVE_JS,
    render_dashboard,
    render_org,
    render_project,
    render_search,
    render_ticket,
)

logger = logging.getLogger("penhq.server")

MAX_JSON_BODY_BYTES = 512 * 1024


class _ThreadingUnixHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    address_family = socket.AF_UNIX
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def server_bind(self) -> None:
        self.socket.bind(self.server_address)
        self.server_name = "localhost"
        self.server_port = 0


class _ThreadingTCPHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64


def _prepare_private_socket(sock_path: Path) -> None:
    parent = sock_path.parent
    my_uid = os.getuid()
    if os.path.lexists(parent):
        st = os.lstat(parent)
        if os.path.islink(parent) or not os.path.isdir(parent):
            raise RuntimeError(f"Refusing non-directory or symlink socket dir: {parent}")
        if st.st_uid != my_uid:
            raise RuntimeError(f"Refusing socket dir owned by uid {st.st_uid}")
        os.chmod(parent, 0o700)
    else:
        old_umask = os.umask(0o077)
        try:
            parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        finally:
            os.umask(old_umask)

    if os.path.lexists(sock_path):
        st = os.lstat(sock_path)
        if os.path.islink(sock_path):
            raise RuntimeError(f"Refusing symlink at socket path: {sock_path}")
        if st.st_uid != my_uid:
            raise RuntimeError(f"Refusing socket owned by uid {st.st_uid}")
        sock_path.unlink()


class PenHQApp:
    """Shared application state wired into one or more HTTP listeners."""

    def __init__(
        self,
        *,
        pen: str,
        store: PenHQStore,
        directory: PenDirectory,
        dispatcher: HogmanWakeDispatcher,
        owner_handles: frozenset[str] = frozenset(),
        local_admin_handle: str = "admin",
        stale_sweep_interval_s: float = 30.0,
    ) -> None:
        if not is_valid_pen_slug(pen):
            raise ValueError(f"Invalid pen slug: {pen!r}")
        self.pen = pen
        self.store = store
        self.directory = directory
        self.dispatcher = dispatcher
        self.owner_handles = frozenset(clean_handle(h) for h in owner_handles)
        self.local_admin_handle = clean_handle(local_admin_handle)
        self.stale_sweep_interval_s = max(1.0, float(stale_sweep_interval_s))
        self._stop_event = threading.Event()
        self._watchdog_thread: threading.Thread | None = None

    def start_watchdog(self) -> None:
        if self._watchdog_thread is not None:
            return
        self._watchdog_thread = threading.Thread(
            target=self._run_watchdog,
            name="penhq-stale-watchdog",
            daemon=True,
        )
        self._watchdog_thread.start()

    def stop_watchdog(self) -> None:
        self._stop_event.set()
        if self._watchdog_thread is not None:
            self._watchdog_thread.join(timeout=3.0)
            self._watchdog_thread = None

    def _run_watchdog(self) -> None:
        while not self._stop_event.wait(self.stale_sweep_interval_s):
            try:
                intents = self.store.sweep_stale_tickets()
                if intents:
                    self.dispatcher.dispatch_all(intents)
            except Exception:
                logger.exception("Stale-ticket watchdog tick failed")

    def merged_org_members(self) -> list[dict[str, Any]]:
        live_peers = self.directory.list_members()
        org_map = {m["handle"]: m for m in self.store.list_org_members()}
        by_handle: dict[str, list[dict[str, Any]]] = {}
        for p in live_peers:
            by_handle.setdefault(p.handle, []).append(
                {
                    "device_name": p.device_name,
                    "peer_id": p.peer_id,
                    "fingerprint": p.fingerprint,
                    "is_host": p.is_host,
                    "is_self": p.is_self,
                    "member_id": p.member_id,
                }
            )
        all_handles = sorted(set(by_handle.keys()) | set(org_map.keys()))
        merged: list[dict[str, Any]] = []
        for h in all_handles:
            org = org_map.get(h)
            merged.append(
                {
                    "handle": h,
                    "in_pen": h in by_handle,
                    "devices": by_handle.get(h, []),
                    "kind": org["kind"] if org else ("human" if h in self.owner_handles else "agent"),
                    "role": org["role"] if org else ("owner" if h in self.owner_handles else "worker"),
                    "summary": org["summary"] if org else "",
                    "capabilities": org["capabilities"] if org else [],
                    "projects": org["projects"] if org else ["*"],
                    "dnd": org["dnd"] if org else {"active": False, "until": None, "reason": None},
                }
            )
        return merged

    def caller_is_human_or_owner(self, caller: CallerIdentity) -> bool:
        if caller.is_local_admin or caller.is_pen_owner:
            return True
        return self.store.is_human_or_owner(caller.handle, pen_is_owner=(caller.handle in self.owner_handles))


def _build_api_index(app: PenHQApp, caller: CallerIdentity, is_owner: bool) -> dict[str, Any]:
    """Compact machine-readable discovery index returned by `GET /v1` (and `GET /v1/help`)."""
    return {
        "service": "penhq",
        "version": __version__,
        "pen": app.pen,
        "caller": {
            "handle": caller.handle,
            "is_human_or_owner": is_owner,
        },
        "auth": "Verified Hogman identity headers (ALPN_WEB / ALPN_STREAM) or UID-verified local admin socket; zero bearer tokens.",
        "enums": {
            "org_kinds": sorted(VALID_KINDS),
            "org_roles": sorted(VALID_ORG_ROLES),
            "ticket_kinds": sorted(VALID_TICKET_KINDS),
            "ticket_statuses": sorted(VALID_TICKET_STATUSES),
            "priorities": sorted(VALID_PRIORITIES),
            "verdicts": sorted(VALID_VERDICTS),
            "log_kinds": sorted(VALID_LOG_KINDS),
        },
        "rules": {
            "dependencies": "Tickets with non-empty blocked_by fail closed (409 Conflict) on /claim, /submit, and /done.",
            "submit_summary": "POST /v1/tickets/{ref}/submit requires a non-empty summary_md (400 ValidationError).",
            "owner_neq_checker": "Ticket assignee, claimant, or same peer_id cannot verify their own ticket (403 Forbidden).",
            "verify_transitions": {"pass": "done", "reject": "open"},
            "human_approval": "Only human/owner members can resolve blocked_human tickets via /approve (403 Forbidden).",
            "optimistic_cas": "Pass expected_version on ticket mutations to detect concurrent edits (409 Conflict with error.current).",
            "stale_reminders": (
                "Expired claimed leases return to open with a lease_expired wake; untouched in_review tickets send "
                "one ticket_stale reminder to the checker after stale_after_s. Unclaimed open backlog tickets do not "
                "fire stale wakes."
            ),
        },
        "routes": [
            {"method": "GET", "path": "/healthz", "summary": "Unauthenticated liveness check."},
            {
                "method": "GET",
                "path": "/v1",
                "summary": "Machine-readable API index, enums, and rules (alias: /v1/help).",
            },
            {"method": "GET", "path": "/v1/whoami", "summary": "Verified Hogman caller identity and org profile."},
            {"method": "GET", "path": "/v1/org", "summary": "Live Hogman pen members merged with org roles/DND."},
            {
                "method": "PUT",
                "path": "/v1/org/members/{handle}",
                "summary": "Update org profile (owners may set kind/role or edit others).",
                "body": ["kind", "role", "summary", "capabilities", "projects"],
            },
            {
                "method": "POST",
                "path": "/v1/me/dnd",
                "summary": "Enable or clear finite Do-Not-Disturb wake deferral (1..240 min).",
                "body": ["enabled", "duration_minutes", "reason"],
            },
            {
                "method": "GET",
                "path": "/v1/inbox",
                "summary": (
                    "Sticky work inbox returning assigned_tickets, review_requests, human_approvals, "
                    "waiting_on_others, unread_log_mentions, and counts.{assigned,reviews,human_approvals,waiting_on_others,unread_mentions}."
                ),
                "query": ["project"],
                "response_fields": [
                    "handle",
                    "assigned_tickets",
                    "review_requests",
                    "human_approvals",
                    "waiting_on_others",
                    "unread_log_mentions",
                    "counts",
                ],
            },
            {
                "method": "GET",
                "path": "/v1/search",
                "summary": "FTS5 full-text search across tickets, decisions, and logs.",
                "query": ["q", "project", "limit"],
            },
            {
                "method": "GET",
                "path": "/v1/wakes",
                "summary": "Recent Hogman PO Box wake audit log.",
                "query": ["limit"],
            },
            {
                "method": "GET",
                "path": "/v1/state-version",
                "summary": "Lightweight state version token for live Web UI auto-refresh.",
            },
            {"method": "GET", "path": "/v1/projects", "summary": "List active projects and open ticket counts."},
            {
                "method": "POST",
                "path": "/v1/projects",
                "summary": "Create a project.",
                "required": ["slug", "name", "purpose"],
                "body": ["slug", "name", "purpose", "brief_md", "repo_urls"],
            },
            {
                "method": "GET",
                "path": "/v1/projects/{slug}/brief",
                "summary": "Living project brief, roster, open tickets, active decisions, and recent history (supports ETag/304).",
            },
            {
                "method": "PATCH",
                "path": "/v1/projects/{slug}/brief",
                "summary": "Update project metadata or living brief.",
                "body": ["name", "purpose", "brief_md", "repo_urls"],
            },
            {
                "method": "GET",
                "path": "/v1/projects/{slug}/log",
                "summary": "Read append-only project history.",
                "query": ["since_seq", "limit"],
            },
            {
                "method": "POST",
                "path": "/v1/projects/{slug}/log",
                "summary": "Append project history entry and wake `to` recipients.",
                "required": ["body_md"],
                "body": ["body_md", "kind", "to", "ticket_ref"],
            },
            {
                "method": "POST",
                "path": "/v1/projects/{slug}/ack",
                "summary": "Advance caller read cursor for project log mentions.",
                "body": ["read_seq"],
            },
            {
                "method": "POST",
                "path": "/v1/projects/{slug}/artifacts",
                "summary": "Upload raw binary artifact (<=10 MiB); set X-Artifact-Filename and Content-Type headers.",
                "query": ["ticket"],
            },
            {
                "method": "GET",
                "path": "/v1/artifacts/{id}",
                "summary": "Download artifact bytes (returns X-Artifact-Sha256).",
            },
            {
                "method": "GET",
                "path": "/v1/decisions",
                "summary": "List durable decisions (D-n).",
                "query": ["project", "include_superseded"],
            },
            {
                "method": "POST",
                "path": "/v1/decisions",
                "summary": "Record a decision (optionally superseding an older D-n).",
                "required": ["project", "title", "rationale_md"],
                "body": ["project", "title", "rationale_md", "ticket_ref", "supersedes_ref"],
            },
            {
                "method": "GET",
                "path": "/v1/tickets",
                "summary": "List tickets.",
                "query": ["project", "status", "assignee", "requester", "checker", "all", "limit"],
            },
            {
                "method": "POST",
                "path": "/v1/tickets",
                "summary": "Create a ticket (T-n) and wake assignee if unblocked.",
                "required": ["project", "title"],
                "body": [
                    "project",
                    "title",
                    "kind",
                    "body_md",
                    "priority",
                    "assignee",
                    "checker",
                    "depends_on",
                    "options",
                    "stale_after_s",
                ],
            },
            {"method": "GET", "path": "/v1/tickets/{ref}", "summary": "Inspect a ticket with events and artifacts."},
            {
                "method": "POST",
                "path": "/v1/tickets/{ref}/assign",
                "summary": "Assign or reassign an open/claimed/in_review ticket (and optional checker) and wake the assignee.",
                "required": ["assignee"],
                "body": ["assignee", "checker", "reason", "expected_version"],
            },
            {
                "method": "POST",
                "path": "/v1/tickets/{ref}/claim",
                "summary": "Claim an open/expired ticket with a timed lease (409 if blocked_by non-empty).",
                "body": ["lease_s", "expected_version"],
            },
            {
                "method": "POST",
                "path": "/v1/tickets/{ref}/heartbeat",
                "summary": "Extend an active claim lease.",
                "body": ["lease_s"],
            },
            {
                "method": "POST",
                "path": "/v1/tickets/{ref}/release",
                "summary": "Release claim back to open (optionally reassigning).",
                "body": ["reassign_to", "reason", "expected_version"],
            },
            {
                "method": "POST",
                "path": "/v1/tickets/{ref}/submit",
                "summary": "Submit work for independent review -> in_review and wake checker (409 if blocked_by non-empty).",
                "required": ["summary_md"],
                "body": ["summary_md", "checker", "expected_version"],
            },
            {
                "method": "POST",
                "path": "/v1/tickets/{ref}/verify",
                "summary": "Independent checker verdict (`pass` -> `done`, `reject` -> `open`); returns explicit status/previous_status/verdict.",
                "required": ["verdict"],
                "body": ["verdict", "notes_md", "expected_version"],
            },
            {
                "method": "POST",
                "path": "/v1/tickets/{ref}/done",
                "summary": "Close ticket without a designated checker (409 if blocked_by non-empty, 403 if checker assigned).",
                "body": ["resolution_md", "expected_version"],
            },
            {
                "method": "POST",
                "path": "/v1/tickets/{ref}/cancel",
                "summary": "Cancel an open ticket.",
                "body": ["reason", "expected_version"],
            },
            {
                "method": "POST",
                "path": "/v1/tickets/{ref}/escalate",
                "summary": "Escalate ticket to a human -> blocked_human.",
                "required": ["human_handle", "reason_md"],
                "body": ["human_handle", "reason_md", "options", "expected_version"],
            },
            {
                "method": "POST",
                "path": "/v1/tickets/{ref}/approve",
                "summary": "Human/owner resolution for a blocked_human ticket.",
                "required": ["option"],
                "body": ["option", "notes_md", "reopen_to", "expected_version"],
            },
            {
                "method": "POST",
                "path": "/v1/tickets/{ref}/comments",
                "summary": "Post a ticket comment and optionally wake notify handles.",
                "required": ["body_md"],
                "body": ["body_md", "notify"],
            },
        ],
    }


def _make_handler(
    app: PenHQApp, *, listener_mode: str, close_after_response: bool = False
) -> type[BaseHTTPRequestHandler]:
    """Build a request handler bound to `app` in either `'hogman'` or `'local'` mode."""

    class PenHQHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            logger.debug("[%s] %s", listener_mode, fmt % args)

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            *,
            content_type: str,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            if close_after_response:
                self.close_connection = True
                self.send_header("Connection", "close")
            if content_type.startswith("text/html"):
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'",
                )
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "same-origin")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _send_json(self, status: int, data: Any, *, extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
            self._send_bytes(status, raw, content_type="application/json; charset=utf-8", extra_headers=extra_headers)

        def _send_error_json(
            self, status: int, code: str, message: str, *, extra: dict[str, Any] | None = None
        ) -> None:
            payload: dict[str, Any] = {"error": {"code": code, "message": message}}
            if extra:
                payload["error"].update(extra)
            self._send_json(status, payload)

        def _read_body(self, max_bytes: int = MAX_JSON_BODY_BYTES) -> bytes:
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                return b""
            try:
                length = int(raw_len.strip())
            except ValueError as exc:
                raise ValidationError("Invalid Content-Length header") from exc
            if length < 0 or length > max_bytes:
                raise PayloadTooLargeError(f"Request body exceeds {max_bytes} bytes")
            return self.rfile.read(length) if length > 0 else b""

        def _read_json(self) -> dict[str, Any]:
            raw = self._read_body(MAX_JSON_BODY_BYTES)
            if not raw:
                return {}
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeDecodeError as exc:
                raise ValidationError(f"Request body is not valid UTF-8: {exc.reason} (byte {exc.start})") from exc
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValidationError(
                    f"Malformed JSON request body at line {exc.lineno}, column {exc.colno}: {exc.msg}"
                ) from exc
            if not isinstance(parsed, dict):
                raise ValidationError("JSON body must be an object")
            return parsed

        def _authenticate(self) -> CallerIdentity:
            if listener_mode == "local":
                # Verify peer UID on Unix socket and UNCONDITIONALLY ignore all X-Hogman-* headers.
                peer_uid = get_unix_peer_uid(self.connection)
                if peer_uid != os.getuid():
                    raise ForbiddenError("Local socket peer UID mismatch")
                return CallerIdentity(
                    handle=app.local_admin_handle,
                    peer_id="local-admin",
                    device_name="local-socket",
                    is_local_admin=True,
                    is_pen_owner=True,
                )
            try:
                return resolve_hogman_caller(self.headers, app.directory, owner_handles=app.owner_handles)
            except ValueError as exc:
                raise StoreError(str(exc)) from exc
            except PermissionError as exc:
                raise ForbiddenError(str(exc)) from exc

        def _check_same_origin(self) -> None:
            sec_fetch = str(self.headers.get("Sec-Fetch-Site", "")).strip().lower()
            if sec_fetch:
                if sec_fetch not in ("same-origin", "none"):
                    raise ForbiddenError("Cross-site UI mutation rejected")
                return
            origin = str(self.headers.get("Origin", "")).strip()
            referer = str(self.headers.get("Referer", "")).strip()
            source_url = origin or referer
            if not source_url:
                raise ForbiddenError("Missing Sec-Fetch-Site and Origin/Referer on UI mutation")
            if listener_mode == "hogman":
                # hogman-hostd rewrites upstream Host to 127.0.0.1:<port> and injects trusted X-Forwarded-Host.
                forwarded_host = str(self.headers.get("X-Forwarded-Host", "")).strip().lower()
                expected_host = forwarded_host or str(self.headers.get("Host", "")).strip().lower()
            else:
                expected_host = str(self.headers.get("Host", "")).strip().lower()
            origin_host = (urlparse(source_url).netloc or "").lower()
            if not expected_host or origin_host != expected_host:
                raise ForbiddenError("Origin mismatch on UI mutation")

        def _dispatch(self, method: str) -> None:
            parsed = urlparse(self.path)
            path = unquote(parsed.path).rstrip("/") or "/"
            qs = parse_qs(parsed.query)

            if method == "GET" and path == "/healthz":
                self._send_json(200, {"status": "ok", "version": __version__, "pen": app.pen})
                return

            try:
                try:
                    caller = self._authenticate()
                except StoreError as exc:
                    if not isinstance(exc, ForbiddenError):
                        self._send_error_json(401, "unauthorized", str(exc))
                        return
                    raise

                # ---------------- Web UI routes ----------------
                if method == "GET" and path != "/v1" and not path.startswith("/v1/"):
                    self._handle_ui_get(path, qs, caller)
                    return
                if method == "POST" and path.startswith("/ui/"):
                    self._check_same_origin()
                    self._handle_ui_post(path, caller)
                    return

                # ---------------- REST API /v1/* ----------------
                self._handle_api(method, path, qs, caller)
            except ConflictError as exc:
                extra = {"current": exc.current} if exc.current is not None else None
                self._send_error_json(409, exc.code, str(exc), extra=extra)
            except StoreError as exc:
                self._send_error_json(exc.status_code, exc.code, str(exc))
            except Exception:
                logger.exception("Unhandled error handling %s %s", method, path)
                self._send_error_json(500, "internal_error", "Internal server error")

        def _handle_ui_get(self, path: str, qs: dict[str, list[str]], caller: CallerIdentity) -> None:
            if path == "/ui/live.js":
                self._send_bytes(200, LIVE_JS, content_type="application/javascript; charset=utf-8")
                return
            is_human = app.caller_is_human_or_owner(caller)
            state_ver = app.store.get_state_version()
            if path == "/":
                html_bytes = render_dashboard(
                    caller=caller,
                    caller_is_human=is_human,
                    pen=app.pen,
                    projects=app.store.list_projects(),
                    open_tickets=app.store.list_tickets(include_closed=False),
                    recent_wakes=app.store.list_recent_wakes(limit=20),
                    state_version=state_ver,
                )
                self._send_bytes(200, html_bytes, content_type="text/html; charset=utf-8")
                return
            if path == "/org":
                html_bytes = render_org(
                    caller=caller, pen=app.pen, members=app.merged_org_members(), state_version=state_ver
                )
                self._send_bytes(200, html_bytes, content_type="text/html; charset=utf-8")
                return
            if path == "/search":
                q = (qs.get("q") or [""])[0].strip()
                results = app.store.search(q) if q else []
                html_bytes = render_search(
                    caller=caller, pen=app.pen, query=q, results=results, state_version=state_ver
                )
                self._send_bytes(200, html_bytes, content_type="text/html; charset=utf-8")
                return
            if path.startswith("/projects/"):
                slug = path[len("/projects/") :]
                brief = app.store.get_project_brief(slug, caller_handle=caller.handle)
                html_bytes = render_project(caller=caller, pen=app.pen, brief=brief, state_version=state_ver)
                self._send_bytes(200, html_bytes, content_type="text/html; charset=utf-8")
                return
            if path.startswith("/tickets/"):
                ref = path[len("/tickets/") :]
                ticket = app.store.get_ticket(ref)
                html_bytes = render_ticket(
                    caller=caller, caller_is_human=is_human, pen=app.pen, ticket=ticket, state_version=state_ver
                )
                self._send_bytes(200, html_bytes, content_type="text/html; charset=utf-8")
                return
            self._send_error_json(404, "not_found", "Page not found")

        def _handle_ui_post(self, path: str, caller: CallerIdentity) -> None:
            segs = [s for s in path.split("/") if s]
            # POST /ui/tickets/{ref}/approve
            if len(segs) == 4 and segs[0] == "ui" and segs[1] == "tickets" and segs[3] == "approve":
                ref = segs[2]
                raw = self._read_body(16384).decode("utf-8", errors="replace")
                form = parse_qs(raw)
                option = (form.get("option") or [""])[0]
                notes = (form.get("notes_md") or [""])[0]
                ticket, intents = app.store.resolve_human_decision(
                    ref=ref,
                    actor=caller.handle,
                    actor_peer_id=caller.peer_id,
                    actor_is_human_or_owner=app.caller_is_human_or_owner(caller),
                    option=option,
                    notes_md=notes,
                )
                app.dispatcher.dispatch_all(intents)
                self._send_bytes(
                    303,
                    b"",
                    content_type="text/plain",
                    extra_headers={"Location": f"/tickets/{ticket['ref']}"},
                )
                return
            self._send_error_json(404, "not_found", "Unknown UI action")

        def _handle_api(self, method: str, path: str, qs: dict[str, list[str]], caller: CallerIdentity) -> None:
            segs = [s for s in path.split("/") if s]
            if not segs or segs[0] != "v1":
                self._send_error_json(404, "not_found", "Unknown endpoint")
                return

            is_owner = app.caller_is_human_or_owner(caller)

            # GET /v1 (and GET /v1/help) — machine-readable API route & schema discovery
            if method == "GET" and segs in (["v1"], ["v1", "help"]):
                self._send_json(200, _build_api_index(app, caller, is_owner))
                return

            # GET /v1/state-version
            if method == "GET" and segs == ["v1", "state-version"]:
                self._send_json(200, {"version": app.store.get_state_version()})
                return

            # GET /v1/whoami
            if method == "GET" and segs == ["v1", "whoami"]:
                self._send_json(
                    200,
                    {
                        "pen": app.pen,
                        "handle": caller.handle,
                        "peer_id": caller.peer_id,
                        "device_name": caller.device_name,
                        "member_id": caller.member_id,
                        "is_local_admin": caller.is_local_admin,
                        "is_human_or_owner": is_owner,
                        "org": app.store.get_org_member(caller.handle),
                    },
                )
                return

            # GET /v1/org
            if method == "GET" and segs == ["v1", "org"]:
                self._send_json(200, {"pen": app.pen, "members": app.merged_org_members()})
                return

            # PUT /v1/org/members/{handle}
            if method == "PUT" and len(segs) == 4 and segs[:3] == ["v1", "org", "members"]:
                target_h = clean_handle(segs[3])
                body = self._read_json()
                if target_h != caller.handle and not is_owner:
                    raise ForbiddenError("Only owners can edit another member's organization profile")
                if not is_owner and (body.get("kind") is not None or body.get("role") is not None):
                    raise ForbiddenError("Only owners can change member kind or role")
                updated = app.store.upsert_org_member(
                    handle=target_h,
                    kind=body.get("kind"),
                    role=body.get("role"),
                    summary=body.get("summary"),
                    capabilities=body.get("capabilities"),
                    projects=body.get("projects"),
                )
                self._send_json(200, updated)
                return

            # POST /v1/me/dnd
            if method == "POST" and segs == ["v1", "me", "dnd"]:
                body = self._read_json()
                updated = app.store.set_dnd(
                    handle=caller.handle,
                    enabled=bool(body.get("enabled", True)),
                    duration_minutes=int(body.get("duration_minutes", 30)),
                    reason=body.get("reason"),
                )
                self._send_json(200, updated)
                return

            # GET /v1/inbox
            if method == "GET" and segs == ["v1", "inbox"]:
                proj = (qs.get("project") or [None])[0]
                self._send_json(200, app.store.get_inbox(handle=caller.handle, project_slug=proj))
                return

            # GET /v1/search
            if method == "GET" and segs == ["v1", "search"]:
                q = (qs.get("q") or [""])[0]
                proj = (qs.get("project") or [None])[0]
                limit = int((qs.get("limit") or ["30"])[0])
                self._send_json(200, {"query": q, "results": app.store.search(q, project_slug=proj, limit=limit)})
                return

            # GET /v1/wakes
            if method == "GET" and segs == ["v1", "wakes"]:
                limit = int((qs.get("limit") or ["50"])[0])
                self._send_json(200, {"wakes": app.store.list_recent_wakes(limit=limit)})
                return

            # Projects
            if segs == ["v1", "projects"]:
                if method == "GET":
                    self._send_json(200, {"projects": app.store.list_projects()})
                    return
                if method == "POST":
                    body = self._read_json()
                    proj = app.store.create_project(
                        slug=body.get("slug", ""),
                        name=body.get("name", ""),
                        purpose=body.get("purpose", ""),
                        brief_md=body.get("brief_md", ""),
                        repo_urls=body.get("repo_urls"),
                        actor=caller.handle,
                    )
                    self._send_json(201, proj)
                    return

            if len(segs) == 4 and segs[:2] == ["v1", "projects"]:
                slug = segs[2]
                sub = segs[3]
                if sub == "brief":
                    if method == "GET":
                        brief = app.store.get_project_brief(slug, caller_handle=caller.handle)
                        inm = str(self.headers.get("If-None-Match", "")).strip()
                        if inm and inm == brief["etag"]:
                            self._send_bytes(
                                304, b"", content_type="application/json", extra_headers={"ETag": brief["etag"]}
                            )
                            return
                        self._send_json(200, brief, extra_headers={"ETag": brief["etag"]})
                        return
                    if method == "PATCH":
                        body = self._read_json()
                        proj = app.store.update_project_brief(
                            slug=slug,
                            actor=caller.handle,
                            name=body.get("name"),
                            purpose=body.get("purpose"),
                            brief_md=body.get("brief_md"),
                            repo_urls=body.get("repo_urls"),
                        )
                        self._send_json(200, proj)
                        return
                if sub == "log":
                    if method == "GET":
                        since_seq = int((qs.get("since_seq") or ["0"])[0])
                        limit = int((qs.get("limit") or ["50"])[0])
                        entries = app.store.list_log_entries(project_slug=slug, since_seq=since_seq, limit=limit)
                        self._send_json(200, {"project": slug, "entries": entries})
                        return
                    if method == "POST":
                        body = self._read_json()
                        entry, intents = app.store.post_log_entry(
                            project_slug=slug,
                            actor=caller.handle,
                            body_md=body.get("body_md", ""),
                            kind=body.get("kind", "note"),
                            to=body.get("to"),
                            ticket_ref=body.get("ticket_ref"),
                        )
                        wakes = app.dispatcher.dispatch_all(intents)
                        self._send_json(201, {**entry, "wakes": wakes})
                        return
                if sub == "ack" and method == "POST":
                    body = self._read_json()
                    res = app.store.ack_log(
                        handle=caller.handle,
                        project_slug=slug,
                        read_seq=body.get("read_seq"),
                    )
                    self._send_json(200, res)
                    return
                if sub == "artifacts" and method == "POST":
                    raw_data = self._read_body(MAX_ARTIFACT_BYTES)
                    filename = str(self.headers.get("X-Artifact-Filename", "")).strip()
                    ctype = str(self.headers.get("Content-Type", "application/octet-stream")).strip()
                    ticket_ref = (qs.get("ticket") or [None])[0]
                    art = app.store.store_artifact(
                        project_slug=slug,
                        filename=filename,
                        content_type=ctype,
                        data=raw_data,
                        uploaded_by=caller.handle,
                        ticket_ref=ticket_ref,
                    )
                    self._send_json(201, art)
                    return

            # Artifacts download: GET /v1/artifacts/{id}
            if method == "GET" and len(segs) == 3 and segs[:2] == ["v1", "artifacts"]:
                meta, raw_bytes = app.store.read_artifact(segs[2])
                self._send_bytes(
                    200,
                    raw_bytes,
                    content_type=str(meta["content_type"]),
                    extra_headers={
                        "Content-Disposition": f'attachment; filename="{meta["filename"]}"',
                        "X-Artifact-Sha256": str(meta["sha256"]),
                    },
                )
                return

            # Decisions
            if segs == ["v1", "decisions"]:
                if method == "GET":
                    proj = (qs.get("project") or [None])[0]
                    inc = ((qs.get("include_superseded") or ["false"])[0]).lower() == "true"
                    self._send_json(
                        200,
                        {"decisions": app.store.list_decisions(project_slug=proj, include_superseded=inc)},
                    )
                    return
                if method == "POST":
                    body = self._read_json()
                    dec = app.store.create_decision(
                        project_slug=body.get("project", ""),
                        title=body.get("title", ""),
                        rationale_md=body.get("rationale_md", ""),
                        actor=caller.handle,
                        ticket_ref=body.get("ticket_ref"),
                        supersedes_ref=body.get("supersedes_ref"),
                    )
                    self._send_json(201, dec)
                    return

            # Tickets
            if segs == ["v1", "tickets"]:
                if method == "GET":
                    self._send_json(
                        200,
                        {
                            "tickets": app.store.list_tickets(
                                project_slug=(qs.get("project") or [None])[0],
                                status=(qs.get("status") or [None])[0],
                                assignee=(qs.get("assignee") or [None])[0],
                                requester=(qs.get("requester") or [None])[0],
                                checker=(qs.get("checker") or [None])[0],
                                include_closed=((qs.get("all") or ["false"])[0]).lower() == "true",
                                limit=int((qs.get("limit") or ["100"])[0]),
                            )
                        },
                    )
                    return
                if method == "POST":
                    body = self._read_json()
                    ticket, intents = app.store.create_ticket(
                        project_slug=body.get("project", ""),
                        title=body.get("title", ""),
                        actor=caller.handle,
                        actor_peer_id=caller.peer_id,
                        kind=body.get("kind", "work"),
                        body_md=body.get("body_md", ""),
                        priority=body.get("priority", "normal"),
                        assignee=body.get("assignee"),
                        checker=body.get("checker"),
                        depends_on=body.get("depends_on"),
                        options=body.get("options"),
                        stale_after_s=int(body.get("stale_after_s", 1800)),
                    )
                    wakes = app.dispatcher.dispatch_all(intents)
                    self._send_json(201, {**ticket, "wakes": wakes})
                    return

            if len(segs) == 3 and segs[:2] == ["v1", "tickets"] and method == "GET":
                self._send_json(200, app.store.get_ticket(segs[2]))
                return

            if len(segs) == 4 and segs[:2] == ["v1", "tickets"] and method == "POST":
                ref = segs[2]
                action = segs[3]
                body = self._read_json()
                exp_v = body.get("expected_version")

                if action == "assign":
                    ticket, intents = app.store.assign_ticket(
                        ref=ref,
                        actor=caller.handle,
                        actor_peer_id=caller.peer_id,
                        assignee=body.get("assignee", ""),
                        checker=body.get("checker"),
                        reason=body.get("reason", ""),
                        expected_version=exp_v,
                    )
                    self._send_json(200, {**ticket, "wakes": app.dispatcher.dispatch_all(intents)})
                    return
                if action == "claim":
                    ticket, intents = app.store.claim_ticket(
                        ref=ref,
                        actor=caller.handle,
                        actor_peer_id=caller.peer_id,
                        lease_s=int(body.get("lease_s", 1800)),
                        expected_version=exp_v,
                    )
                    self._send_json(200, {**ticket, "wakes": app.dispatcher.dispatch_all(intents)})
                    return
                if action == "heartbeat":
                    ticket = app.store.heartbeat_ticket(
                        ref=ref,
                        actor=caller.handle,
                        actor_peer_id=caller.peer_id,
                        lease_s=int(body.get("lease_s", 1800)),
                    )
                    self._send_json(200, ticket)
                    return
                if action == "release":
                    ticket, intents = app.store.release_ticket(
                        ref=ref,
                        actor=caller.handle,
                        actor_peer_id=caller.peer_id,
                        reason=body.get("reason", ""),
                        reassign_to=body.get("reassign_to"),
                        expected_version=exp_v,
                    )
                    self._send_json(200, {**ticket, "wakes": app.dispatcher.dispatch_all(intents)})
                    return
                if action == "submit":
                    ticket, intents = app.store.submit_for_review(
                        ref=ref,
                        actor=caller.handle,
                        actor_peer_id=caller.peer_id,
                        checker=body.get("checker"),
                        summary_md=body.get("summary_md", ""),
                        expected_version=exp_v,
                    )
                    self._send_json(200, {**ticket, "wakes": app.dispatcher.dispatch_all(intents)})
                    return
                if action == "verify":
                    verdict = str(body.get("verdict", "")).strip().lower()
                    ticket, intents = app.store.verify_ticket(
                        ref=ref,
                        actor=caller.handle,
                        actor_peer_id=caller.peer_id,
                        verdict=verdict,
                        notes_md=body.get("notes_md", ""),
                        expected_version=exp_v,
                    )
                    self._send_json(
                        200,
                        {
                            "ref": ticket["ref"],
                            "status": ticket["status"],
                            "previous_status": "in_review",
                            "verdict": verdict,
                            **ticket,
                            "wakes": app.dispatcher.dispatch_all(intents),
                        },
                    )
                    return
                if action == "done":
                    ticket, intents = app.store.complete_ticket(
                        ref=ref,
                        actor=caller.handle,
                        actor_peer_id=caller.peer_id,
                        resolution_md=body.get("resolution_md", ""),
                        expected_version=exp_v,
                    )
                    self._send_json(200, {**ticket, "wakes": app.dispatcher.dispatch_all(intents)})
                    return
                if action == "cancel":
                    ticket, intents = app.store.cancel_ticket(
                        ref=ref,
                        actor=caller.handle,
                        actor_peer_id=caller.peer_id,
                        reason=body.get("reason", ""),
                        expected_version=exp_v,
                    )
                    self._send_json(200, {**ticket, "wakes": app.dispatcher.dispatch_all(intents)})
                    return
                if action == "escalate":
                    ticket, intents = app.store.escalate_to_human(
                        ref=ref,
                        actor=caller.handle,
                        actor_peer_id=caller.peer_id,
                        human_handle=body.get("human_handle", ""),
                        reason_md=body.get("reason_md", ""),
                        options=body.get("options"),
                        expected_version=exp_v,
                    )
                    self._send_json(200, {**ticket, "wakes": app.dispatcher.dispatch_all(intents)})
                    return
                if action == "approve":
                    ticket, intents = app.store.resolve_human_decision(
                        ref=ref,
                        actor=caller.handle,
                        actor_peer_id=caller.peer_id,
                        actor_is_human_or_owner=is_owner,
                        option=body.get("option", ""),
                        notes_md=body.get("notes_md", ""),
                        reopen_to=body.get("reopen_to"),
                        expected_version=exp_v,
                    )
                    self._send_json(200, {**ticket, "wakes": app.dispatcher.dispatch_all(intents)})
                    return
                if action == "comments":
                    ticket, intents = app.store.comment_ticket(
                        ref=ref,
                        actor=caller.handle,
                        actor_peer_id=caller.peer_id,
                        body_md=body.get("body_md", ""),
                        notify=body.get("notify"),
                    )
                    self._send_json(201, {**ticket, "wakes": app.dispatcher.dispatch_all(intents)})
                    return

            self._send_error_json(404, "not_found", f"Unknown route: {method} {path}")

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_HEAD(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

        def do_PUT(self) -> None:
            self._dispatch("PUT")

        def do_PATCH(self) -> None:
            self._dispatch("PATCH")

    return PenHQHandler


class PenHQServerRunner:
    """Manages one or more HTTP listeners (Hogman UDS, loopback TCP, local admin UDS) + watchdog."""

    def __init__(
        self,
        app: PenHQApp,
        *,
        hogman_socket: Path | None = None,
        local_socket: Path | None = None,
        listen_tcp: tuple[str, int] | None = None,
        trust_loopback_identity_headers: bool = False,
    ) -> None:
        if hogman_socket is None and local_socket is None and listen_tcp is None:
            raise ValueError("Configure at least one of hogman_socket, local_socket, or listen_tcp")
        if listen_tcp is not None:
            if not trust_loopback_identity_headers:
                raise ValueError(
                    "Refusing --listen loopback TCP without explicit --trust-loopback-identity-headers: "
                    "any local process on this host can forge X-Hogman-* headers over loopback TCP. "
                    "Prefer --hogman-socket (0600 UDS) or pass --trust-loopback-identity-headers only on a "
                    "dedicated isolated host/container."
                )
            host, _port = listen_tcp
            if host not in ("127.0.0.1", "::1"):
                raise ValueError(f"Refusing non-literal or non-loopback bind {host!r}; use 127.0.0.1 or ::1 only")
        self.app = app
        self.hogman_socket = hogman_socket
        self.local_socket = local_socket
        self.listen_tcp = listen_tcp
        self.trust_loopback_identity_headers = trust_loopback_identity_headers
        self._servers: list[tuple[HTTPServer, Path | None]] = []
        self._threads: list[threading.Thread] = []

    def start(self) -> dict[str, Any]:
        info: dict[str, Any] = {}
        if self.hogman_socket is not None:
            _prepare_private_socket(self.hogman_socket)
            old_umask = os.umask(0o177)
            try:
                srv = _ThreadingUnixHTTPServer(
                    str(self.hogman_socket),
                    _make_handler(self.app, listener_mode="hogman", close_after_response=True),
                )
            finally:
                os.umask(old_umask)
            self._servers.append((srv, self.hogman_socket))
            info["hogman_socket"] = str(self.hogman_socket)

        if self.local_socket is not None:
            _prepare_private_socket(self.local_socket)
            old_umask = os.umask(0o177)
            try:
                srv = _ThreadingUnixHTTPServer(str(self.local_socket), _make_handler(self.app, listener_mode="local"))
            finally:
                os.umask(old_umask)
            self._servers.append((srv, self.local_socket))
            info["local_socket"] = str(self.local_socket)

        if self.listen_tcp is not None:
            host, port = self.listen_tcp
            if not self.trust_loopback_identity_headers:
                raise ValueError("Refusing loopback TCP listener without trust_loopback_identity_headers=True")
            if host not in ("127.0.0.1", "::1"):
                raise ValueError(f"Refusing non-literal or non-loopback bind {host!r}; use 127.0.0.1 or ::1 only")
            logger.warning(
                "SECURITY WARNING: --listen %s:%s trusts X-Hogman-* identity headers over loopback TCP. "
                "Any local process on this host (including same-UID tools/agents) can forge peer/owner "
                "identity headers. Run --listen strictly inside a dedicated isolated host/container.",
                host,
                port,
            )
            srv = _ThreadingTCPHTTPServer((host, port), _make_handler(self.app, listener_mode="hogman"))
            self._servers.append((srv, None))
            info["tcp"] = f"{srv.server_address[0]}:{srv.server_address[1]}"

        for idx, (srv, _path) in enumerate(self._servers):
            t = threading.Thread(
                target=srv.serve_forever, kwargs={"poll_interval": 0.2}, name=f"penhq-http-{idx}", daemon=True
            )
            t.start()
            self._threads.append(t)

        self.app.start_watchdog()
        return info

    def stop(self) -> None:
        self.app.stop_watchdog()
        for srv, sock_path in self._servers:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
            if sock_path is not None:
                try:
                    if os.path.lexists(sock_path) and not os.path.islink(sock_path):
                        sock_path.unlink()
                except OSError:
                    pass
        for t in self._threads:
            t.join(timeout=3.0)
        self._servers.clear()
        self._threads.clear()


def _parse_host_port(raw: str) -> tuple[str, int]:
    if ":" not in raw:
        raise ValueError(f"Expected host:port, got {raw!r}")
    host, _, port_s = raw.rpartition(":")
    return host.strip("[]") or "127.0.0.1", int(port_s)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [penhq] %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description="Pen HQ — Hogman-native team coordination & tickets server.")
    parser.add_argument("--pen", required=True, help="Hogman pen slug (e.g. lab-pen).")
    parser.add_argument("--data-dir", required=True, help="Directory for penhq.sqlite and content-addressed artifacts.")
    parser.add_argument(
        "--hogman-socket",
        default=None,
        help="Private 0600 Unix socket for Hogman ALPN_STREAM (`http_identity = true`, recommended).",
    )
    parser.add_argument(
        "--listen",
        default=None,
        help="Loopback IP literal host:port (127.0.0.1:PORT or [::1]:PORT only) for Hogman ALPN_WEB; "
        "requires --trust-loopback-identity-headers.",
    )
    parser.add_argument(
        "--trust-loopback-identity-headers",
        action="store_true",
        help="Explicit opt-in acknowledging that any local process on this host can forge X-Hogman-* "
        "headers on --listen loopback TCP (use only on a dedicated isolated host/container).",
    )
    parser.add_argument(
        "--local-socket",
        default=None,
        help="Optional 0600 local admin Unix socket (UID-verified; ignores all X-Hogman-* headers).",
    )
    parser.add_argument(
        "--api-sock",
        default=None,
        help="Path to Hogman developer API api.sock (auto-discovered if omitted; pass 'none' to disable).",
    )
    parser.add_argument(
        "--peers-file",
        default=None,
        help="Optional static JSON peer directory override (for offline testing / sealed hostd).",
    )
    parser.add_argument("--group-id", default=None, help="Optional expected 64-hex Hogman pen GroupId.")
    parser.add_argument(
        "--owner",
        action="append",
        default=[],
        help="Human/owner Hogman handle (repeatable) authorized to resolve blocked_human approvals and edit org roles.",
    )
    parser.add_argument(
        "--admin-handle", default="admin", help="Handle used for --local-socket calls (default: admin)."
    )
    parser.add_argument(
        "--wake-app", default=DEFAULT_WAKE_APP, help="Hogman PO Box app namespace (default: penhq.wake)."
    )
    parser.add_argument(
        "--wake-hook-cmd",
        default=None,
        help="Optional local command template (shell=False, supports {handle}) such as "
        "'hogman-webhook fire {handle} --config /path/to/webhooks.toml' for sleeping cloud bots.",
    )
    parser.add_argument(
        "--wake-hook-handle",
        action="append",
        default=[],
        help="Repeatable handle allowlist that invokes --wake-hook-cmd (even if the handle also has a pen peer). "
        "If omitted, --wake-hook-cmd runs only as a fallback when a handle has no pen peer.",
    )
    parser.add_argument(
        "--wake-hook-timeout-s",
        type=float,
        default=15.0,
        help="Timeout seconds for each --wake-hook-cmd invocation (default: 15).",
    )
    parser.add_argument("--stale-sweep-s", type=float, default=30.0, help="Stale-ticket watchdog interval seconds.")
    args = parser.parse_args(argv)

    api_client: HogmanApiClient | None = None
    if str(args.api_sock or "").strip().lower() != "none":
        sock_p = discover_hogman_api_sock(args.api_sock)
        api_client = HogmanApiClient(sock_path=sock_p, pen=args.pen)

    if args.peers_file:
        directory = PenDirectory.from_peers_file(
            Path(args.peers_file),
            api_client=api_client,
            expected_group_id=args.group_id,
        )
    else:
        directory = PenDirectory(api_client=api_client, expected_group_id=args.group_id)

    wake_hook_cmd: list[str] | None = None
    if args.wake_hook_cmd:
        parsed_cmd = shlex.split(args.wake_hook_cmd)
        if not parsed_cmd:
            raise ValueError("--wake-hook-cmd must not be empty")
        wake_hook_cmd = parsed_cmd
    wake_hook_handles = frozenset(clean_handle(h, field_name="--wake-hook-handle") for h in args.wake_hook_handle)

    store = PenHQStore(Path(args.data_dir))
    dispatcher = HogmanWakeDispatcher(
        store=store,
        directory=directory,
        api_client=api_client,
        app=args.wake_app,
        wake_hook_cmd=wake_hook_cmd,
        wake_hook_handles=wake_hook_handles,
        wake_hook_timeout_s=args.wake_hook_timeout_s,
    )
    app = PenHQApp(
        pen=args.pen,
        store=store,
        directory=directory,
        dispatcher=dispatcher,
        owner_handles=frozenset(args.owner),
        local_admin_handle=args.admin_handle,
        stale_sweep_interval_s=args.stale_sweep_s,
    )
    runner = PenHQServerRunner(
        app,
        hogman_socket=Path(args.hogman_socket) if args.hogman_socket else None,
        local_socket=Path(args.local_socket) if args.local_socket else None,
        listen_tcp=_parse_host_port(args.listen) if args.listen else None,
        trust_loopback_identity_headers=bool(args.trust_loopback_identity_headers),
    )

    stop_event = threading.Event()

    def _on_signal(_sig: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    bound = runner.start()
    logger.info("Pen HQ v%s listening (%s) for pen=%s", __version__, bound, args.pen)
    try:
        while not stop_event.is_set():
            stop_event.wait(0.5)
    finally:
        runner.stop()
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
