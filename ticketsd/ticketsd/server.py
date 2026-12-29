"""Hardened dual-socket HTTP/1.1 Unix-domain server for ticketsd.

Implements strict dual-socket isolation:
1. `--hogman-socket` (`tickets-hogman.sock`, `0600` in `0700` dir):
   Consumed EXCLUSIVELY by `hogman listen --http-identity`. Requires all 4 single-valued
   GMK-free verified headers (`X-Hogman-Peer-Id`, `X-Hogman-Group-Id`, `X-Hogman-Service`,
   `X-Hogman-Scope: root`). If a peer declares `allowed_subroles`, a bound Bearer token is
   MANDATORY (zero unauthenticated fallback to peer default!).
2. `--local-socket` (`tickets-local.sock`, `0600` in `0700` dir):
   UNCONDITIONALLY IGNORES all `X-Hogman-*` headers and authenticates strictly via local
   (unbound) `Authorization: Bearer <token>` compared via SHA-256 + `hmac.compare_digest`.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import re
import signal
import socket
import socketserver
import sqlite3
import stat
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

from .store import (
    MAX_INT64,
    VALID_ROLES,
    ConflictError,
    TicketStore,
    TicketStoreError,
    ValidationError,
)

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")
SAFE_HEADER_VALUE_RE = re.compile(r"^[\x20-\x7e]+$")
MAX_JSON_BODY_BYTES = 256 * 1024
MAX_REQUEST_HEADERS = 32
MAX_REQUEST_HEADER_BYTES = 16 * 1024
MAX_SSE_LIFETIME_S = 300.0
_BIND_UMASK_LOCK = threading.Lock()


@dataclass(frozen=True)
class Actor:
    actor_id: str
    role: str
    peer_id: str | None
    auth_mode: str  # "hogman_identity" | "hogman_peer_plus_token" | "local_token"


@dataclass
class PeerGrant:
    actor_id: str
    role: str
    allowed_subroles: set[str] = field(default_factory=set)


@dataclass
class TokenGrant:
    actor_id: str
    role: str
    token_sha256: str
    bound_peer_id: str | None = None


@dataclass
class PolicyConfig:
    group_id: str | None
    service: str = "tickets"
    peers: dict[str, PeerGrant] = field(default_factory=dict)
    tokens: list[TokenGrant] = field(default_factory=list)


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def load_policy(path: Path) -> PolicyConfig:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Policy JSON root must be an object")

    gid = raw.get("group_id")
    if gid is not None:
        if not isinstance(gid, str) or not HEX64_RE.match(gid.strip().lower()):
            raise ValueError(f"Policy group_id must be 64-hex, got {gid!r}")
        gid = gid.strip().lower()

    service = str(raw.get("service", "tickets")).strip()
    if not service or not SAFE_HEADER_VALUE_RE.match(service):
        raise ValueError("Policy service must be non-empty printable ASCII")

    peers: dict[str, PeerGrant] = {}
    for pid, entry in (raw.get("peers") or {}).items():
        if not isinstance(entry, dict):
            raise ValueError(f"Invalid peer grant for {pid!r}")
        pid_norm = str(pid).strip().lower()
        if not HEX64_RE.match(pid_norm):
            raise ValueError(f"Invalid peer_id in policy: {pid!r}")
        actor_id = str(entry.get("actor_id") or "").strip()
        role = str(entry.get("role") or "").strip()
        if not actor_id:
            raise ValueError(f"Empty actor_id for peer {pid_norm}")
        if role not in VALID_ROLES:
            raise ValueError(f"Invalid role {role!r} for peer {pid_norm}")
        subroles_raw = entry.get("allowed_subroles") or []
        if not isinstance(subroles_raw, list):
            raise ValueError(f"allowed_subroles for peer {pid_norm} must be a list")
        subroles = {str(r).strip() for r in subroles_raw}
        for sr in subroles:
            if sr not in VALID_ROLES:
                raise ValueError(f"Invalid subrole {sr!r} for peer {pid_norm}")
            if sr in {"human", "admin"}:
                raise ValueError("human/admin cannot be delegated via allowed_subroles")
        if subroles and role in {"human", "admin"}:
            raise ValueError("human/admin peer cannot declare allowed_subroles")
        peers[pid_norm] = PeerGrant(actor_id=actor_id, role=role, allowed_subroles=subroles)

    tokens: list[TokenGrant] = []
    seen_hashes: set[str] = set()
    for entry in raw.get("tokens") or []:
        if not isinstance(entry, dict):
            raise ValueError("Invalid token grant entry")
        actor_id = str(entry.get("actor_id") or "").strip()
        role = str(entry.get("role") or "").strip()
        if not actor_id:
            raise ValueError("Token entry actor_id must be non-empty")
        if role not in VALID_ROLES:
            raise ValueError(f"Invalid token role {role!r}")
        if "token_sha256" in entry:
            digest = str(entry["token_sha256"]).strip().lower()
            if not HEX64_RE.match(digest):
                raise ValueError("token_sha256 must be 64-hex")
        elif "token_env" in entry:
            val = os.environ.get(str(entry["token_env"]), "")
            if not val:
                raise ValueError(f"Missing env var {entry['token_env']!r} referenced in policy")
            digest = hash_token(val)
        else:
            raise ValueError("Token entry must specify 'token_sha256' or 'token_env'")
        if digest in seen_hashes:
            raise ValueError("Duplicate token_sha256 in policy")
        seen_hashes.add(digest)

        bound = entry.get("bound_peer_id")
        if bound is not None:
            bound = str(bound).strip().lower()
            if not HEX64_RE.match(bound):
                raise ValueError(f"Invalid bound_peer_id {bound!r}")
        tokens.append(TokenGrant(actor_id=actor_id, role=role, token_sha256=digest, bound_peer_id=bound))
    return PolicyConfig(group_id=gid, service=service, peers=peers, tokens=tokens)


def _match_bearer_token(
    policy: PolicyConfig,
    auth_header: str | None,
    *,
    required_peer: str | None,
    require_unbound: bool = False,
) -> TokenGrant | None:
    if not auth_header:
        return None
    parts = auth_header.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    candidate_hash = hash_token(parts[1].strip())
    matched: TokenGrant | None = None
    for grant in policy.tokens:
        if hmac.compare_digest(grant.token_sha256, candidate_hash):
            if require_unbound and grant.bound_peer_id is not None:
                continue
            if required_peer is not None and grant.bound_peer_id != required_peer:
                continue
            matched = grant
    return matched


def _prepare_hardened_unix_socket(path: Path) -> Path:
    """Verifies/creates 0700 owner-only parent without following symlinks and refuses hijacking live sockets."""
    parent = path.parent
    if parent.is_symlink():
        raise RuntimeError(f"Refusing symlink socket parent {parent}")
    if not parent.exists():
        parent.mkdir(parents=True, mode=0o700, exist_ok=True)

    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    dir_fd = os.open(str(parent), flags)
    try:
        st_parent = os.fstat(dir_fd)
        if not stat.S_ISDIR(st_parent.st_mode):
            raise RuntimeError(f"Socket parent {parent} is not a directory")
        if st_parent.st_uid != os.getuid():
            raise RuntimeError(f"Socket parent {parent} not owned by current UID")
        os.fchmod(dir_fd, 0o700)
    finally:
        os.close(dir_fd)

    if path.exists() or path.is_symlink():
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISSOCK(st.st_mode):
            raise RuntimeError(f"Refusing to replace non-socket/symlink at {path}")
        if st.st_uid != os.getuid():
            raise RuntimeError(f"Refusing to replace foreign-owned socket at {path}")
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(0.5)
        try:
            probe.connect(str(path))
            raise RuntimeError(f"Socket {path} is already active (live daemon listening)")
        except ConnectionRefusedError:
            pass
        finally:
            probe.close()
        path.unlink()
    return path


class _HardenedUnixHTTPServer(socketserver.ThreadingUnixStreamServer):
    allow_reuse_address = False
    daemon_threads = True
    request_queue_size = 64

    def __init__(
        self,
        socket_path: Path,
        handler_cls: type[BaseHTTPRequestHandler],
        *,
        store: TicketStore,
        policy: PolicyConfig,
        socket_role: str,
        shutdown_event: threading.Event,
        max_concurrent_requests: int = 64,
        max_sse_clients: int = 16,
        max_sse_per_actor: int = 2,
        body_read_timeout_s: float = 30.0,
    ) -> None:
        self.socket_path = _prepare_hardened_unix_socket(socket_path)
        self.store = store
        self.policy = policy
        self.socket_role = socket_role
        self.shutdown_event = shutdown_event
        self.body_read_timeout_s = body_read_timeout_s
        self.req_sem = threading.BoundedSemaphore(max_concurrent_requests)
        self.sse_lock = threading.Lock()
        self.max_sse_clients = max_sse_clients
        self.max_sse_per_actor = max_sse_per_actor
        self.sse_total = 0
        self.sse_by_actor: dict[str, int] = {}
        self._active_lock = threading.Lock()
        self._active_sockets: set[socket.socket] = set()
        self._active_threads: set[threading.Thread] = set()
        self._bound_dev_ino: tuple[int, int] | None = None

        with _BIND_UMASK_LOCK:
            old_umask = os.umask(0o177)
            try:
                super().__init__(str(self.socket_path), handler_cls)
                os.chmod(self.socket_path, 0o600)
                st = os.lstat(self.socket_path)
                self._bound_dev_ino = (st.st_dev, st.st_ino)
            finally:
                os.umask(old_umask)

    def acquire_sse_slot(self, actor_id: str) -> bool:
        with self.sse_lock:
            cur_actor = self.sse_by_actor.get(actor_id, 0)
            if self.sse_total >= self.max_sse_clients or cur_actor >= self.max_sse_per_actor:
                return False
            self.sse_total += 1
            self.sse_by_actor[actor_id] = cur_actor + 1
            return True

    def release_sse_slot(self, actor_id: str) -> None:
        with self.sse_lock:
            self.sse_total = max(0, self.sse_total - 1)
            cur = self.sse_by_actor.get(actor_id, 0) - 1
            if cur <= 0:
                self.sse_by_actor.pop(actor_id, None)
            else:
                self.sse_by_actor[actor_id] = cur

    def process_request(self, request: socket.socket, client_address: Any) -> None:
        if not self.req_sem.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n"
                    b"Connection: close\r\nContent-Length: 31\r\n\r\n{\"error\":\"server saturated\"}\n"
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return

        t = threading.Thread(target=self._tracked_worker, args=(request, client_address), daemon=True)
        with self._active_lock:
            self._active_sockets.add(request)
            self._active_threads.add(t)
        t.start()

    def _tracked_worker(self, request: socket.socket, client_address: Any) -> None:
        try:
            self.process_request_thread(request, client_address)
        finally:
            self.req_sem.release()
            with self._active_lock:
                self._active_sockets.discard(request)
                self._active_threads.discard(threading.current_thread())

    def close_active_clients_and_join(self, timeout_s: float = 3.0) -> None:
        with self._active_lock:
            sockets = list(self._active_sockets)
            threads = list(self._active_threads)
        # Only shutdown() active sockets here (never close() concurrently while worker threads own the FD).
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        deadline = time.monotonic() + timeout_s
        for t in threads:
            rem = max(0.05, deadline - time.monotonic())
            t.join(timeout=rem)

    def server_close(self) -> None:
        super().server_close()
        try:
            if self._bound_dev_ino is not None and (self.socket_path.exists() or self.socket_path.is_symlink()):
                st = os.lstat(self.socket_path)
                if stat.S_ISSOCK(st.st_mode) and (st.st_dev, st.st_ino) == self._bound_dev_ino:
                    self.socket_path.unlink()
        except OSError:
            pass


class _TicketHTTPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 15.0
    server: _HardenedUnixHTTPServer  # type: ignore[assignment]

    def version_string(self) -> str:
        return "ticketsd"

    def log_message(self, format: str, *args: Any) -> None:
        # Never log headers or request bodies.
        return

    def setup(self) -> None:
        super().setup()
        self.close_connection = True

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        self.close_connection = True
        try:
            self._send_json(code, {"error": message or "request error"})
        except OSError:
            pass

    def _safe_header(self, name: str, value: str) -> None:
        if not SAFE_HEADER_VALUE_RE.match(value):
            raise ValueError(f"Unsafe response header value for {name}")
        self.send_header(name, value)

    def _send_json(self, status: int, payload: dict[str, Any], *, drain_early: bool = False) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)
            self.wfile.flush()
            if drain_early:
                # RFC 9112 §9.6: write-side half-close + short bounded drain so clients receive early 413/401/403
                # instead of TCP/UDS RST wiping the buffered HTTP response.
                try:
                    self.connection.shutdown(socket.SHUT_WR)
                    self.connection.settimeout(0.15)
                    drained = 0
                    while drained < 65536:
                        chunk = self.connection.recv(8192)
                        if not chunk:
                            break
                        drained += len(chunk)
                except OSError:
                    pass
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            pass
        finally:
            self.close_connection = True

    def _single_header(self, name: str) -> str | None:
        vals = self.headers.get_all(name) or []
        if len(vals) > 1:
            raise ValidationError(f"Duplicate {name} header rejected")
        return vals[0] if vals else None

    def _check_header_bounds(self) -> None:
        items = self.headers.items()
        if len(items) > MAX_REQUEST_HEADERS:
            raise ValidationError("Too many HTTP headers")
        total = sum(len(k) + len(v) + 4 for k, v in items)
        if total > MAX_REQUEST_HEADER_BYTES:
            err = ValidationError("HTTP headers exceed maximum size")
            err.status_code = 431
            raise err
        if "transfer-encoding" in {k.lower() for k in self.headers.keys()}:
            raise ValidationError("Transfer-Encoding is not supported; send Content-Length")

    def _authenticate(self) -> Actor | None:
        policy = self.server.policy
        auth_present = "authorization" in {k.lower() for k in self.headers.keys()}
        auth_hdr = self._single_header("Authorization")

        if self.server.socket_role == "local":
            # Local socket UNCONDITIONALLY ignores all X-Hogman-* headers and rejects remote-peer-bound tokens.
            grant = _match_bearer_token(policy, auth_hdr, required_peer=None, require_unbound=True)
            if grant is None:
                self._send_json(401, {"error": "unauthorized"}, drain_early=True)
                return None
            return Actor(actor_id=grant.actor_id, role=grant.role, peer_id=None, auth_mode="local_token")

        # Hogman socket (`hogman listen --http-identity`): require all 4 single-valued GMK-free headers.
        peer_id = (self._single_header("X-Hogman-Peer-Id") or "").strip().lower()
        group_id = (self._single_header("X-Hogman-Group-Id") or "").strip().lower()
        service = (self._single_header("X-Hogman-Service") or "").strip()
        scope = (self._single_header("X-Hogman-Scope") or "").strip()

        if not HEX64_RE.match(peer_id) or not HEX64_RE.match(group_id) or not service or scope != "root":
            self._send_json(401, {"error": "missing or invalid identity headers"}, drain_early=True)
            return None
        if policy.group_id is not None and not hmac.compare_digest(group_id, policy.group_id):
            self._send_json(403, {"error": "forbidden"}, drain_early=True)
            return None
        if not hmac.compare_digest(service, policy.service):
            self._send_json(403, {"error": "forbidden"}, drain_early=True)
            return None

        peer_grant = policy.peers.get(peer_id)
        if peer_grant is None:
            self._send_json(403, {"error": "forbidden"}, drain_early=True)
            return None

        # CRITICAL INVARIANT: If a peer delegates sub-roles, a bound Bearer token is MANDATORY.
        # Dropping Authorization MUST NEVER fall back to peer_grant (prevents self-grading bypass!).
        if peer_grant.allowed_subroles:
            if not auth_present:
                self._send_json(401, {"error": "sub-role bearer token required for multi-role peer"}, drain_early=True)
                return None
            tok = _match_bearer_token(policy, auth_hdr, required_peer=peer_id)
            if tok is None or tok.role not in peer_grant.allowed_subroles:
                self._send_json(403, {"error": "forbidden"}, drain_early=True)
                return None
            return Actor(
                actor_id=tok.actor_id,
                role=tok.role,
                peer_id=peer_id,
                auth_mode="hogman_peer_plus_token",
            )

        # Single-role peer: fail closed if an unexpected/empty Authorization header was supplied.
        if auth_present:
            self._send_json(403, {"error": "forbidden"}, drain_early=True)
            return None

        return Actor(
            actor_id=peer_grant.actor_id,
            role=peer_grant.role,
            peer_id=peer_id,
            auth_mode="hogman_identity",
        )

    def _read_body(self, max_bytes: int) -> bytes:
        raw_cl = self._single_header("Content-Length")
        if raw_cl is None:
            err = ValidationError("Content-Length required")
            err.status_code = 411
            raise err
        cl_str = raw_cl.strip()
        if not ASCII_DIGITS_RE.fullmatch(cl_str):
            raise ValidationError("Invalid Content-Length")
        length = int(cl_str)
        if length > max_bytes:
            err = ValidationError(f"Request body exceeds limit ({length} > {max_bytes})")
            err.status_code = 413
            raise err
        if length == 0:
            return b""
        deadline = time.monotonic() + self.server.body_read_timeout_s
        chunks: list[bytes] = []
        remaining = length
        prev_timeout = self.connection.gettimeout()
        try:
            while remaining > 0:
                rem_time = deadline - time.monotonic()
                if rem_time <= 0:
                    err = ValidationError("Request body read timed out")
                    err.status_code = 408
                    raise err
                self.connection.settimeout(min(15.0, max(0.05, rem_time)))
                try:
                    # read1() performs at most one underlying recv(), preventing slow-loris trickle bypass.
                    piece = self.rfile.read1(min(remaining, 65536))
                except TimeoutError as exc:
                    err = ValidationError("Request body read timed out")
                    err.status_code = 408
                    raise err from exc
                if not piece:
                    raise ValidationError("Truncated request body")
                chunks.append(piece)
                remaining -= len(piece)
        finally:
            try:
                self.connection.settimeout(prev_timeout)
            except OSError:
                pass
        return b"".join(chunks)

    def _read_json(self) -> dict[str, Any]:
        raw = self._read_body(MAX_JSON_BODY_BYTES)
        if not raw:
            return {}
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError(f"Malformed JSON body: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValidationError("JSON body must be an object")
        return obj

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_DELETE(self) -> None:
        self._send_json(405, {"error": "DELETE is forbidden; ticket history is append-only"})

    def do_PUT(self) -> None:
        self._send_json(405, {"error": "Use explicit POST state-transition routes"})

    def _dispatch(self, method: str) -> None:
        self.close_connection = True
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        try:
            self._check_header_bounds()
            if method == "GET" and path == "/healthz":
                self._send_json(200, {"ok": True, "socket_role": self.server.socket_role})
                return

            actor = self._authenticate()
            if actor is None:
                return

            store = self.server.store
            if method == "GET" and path == "/v1/whoami":
                self._send_json(
                    200,
                    {
                        "actor_id": actor.actor_id,
                        "role": actor.role,
                        "peer_id": actor.peer_id,
                        "auth_mode": actor.auth_mode,
                        "socket_role": self.server.socket_role,
                    },
                )
                return

            if method == "GET" and path == "/v1/tickets":
                limit_raw = qs.get("limit", ["100"])[0]
                if not ASCII_DIGITS_RE.fullmatch(limit_raw):
                    raise ValidationError("limit must be a positive integer")
                res = store.list_tickets(
                    status=qs.get("status", [None])[0],
                    kind=qs.get("kind", [None])[0],
                    owner_actor_id=qs.get("owner", [None])[0],
                    claimable_only=qs.get("claimable", ["false"])[0].lower() in ("1", "true", "yes"),
                    limit=int(limit_raw),
                )
                self._send_json(200, res)
                return

            if method == "POST" and path == "/v1/tickets":
                body = self._read_json()
                ticket = store.create_ticket(
                    actor_id=actor.actor_id,
                    actor_role=actor.role,
                    peer_id=actor.peer_id,
                    title=body.get("title"),
                    spec=body.get("spec"),
                    kind=body.get("kind", "work"),
                    parent_id=body.get("parent_id"),
                    acceptance_checks=body.get("acceptance_checks"),
                    priority=body.get("priority", 2),
                    max_attempts=body.get("max_attempts", 3),
                )
                self._send_json(201, ticket)
                return

            if method == "GET" and path == "/v1/events":
                self._handle_sse_events(actor, qs)
                return

            m_art = re.fullmatch(r"/v1/artifacts/([A-Za-z0-9_-]+)", path)
            if method == "GET" and m_art:
                meta, data = store.get_artifact(m_art.group(1))
                # Validate all response headers BEFORE sending HTTP/1.1 200 status line.
                hdr_pairs = [
                    ("Content-Type", meta["content_type"]),
                    ("X-Artifact-Id", meta["artifact_id"]),
                    ("X-Artifact-Sha256", meta["sha256"]),
                    ("X-Artifact-Filename", meta["filename"]),
                ]
                for h_name, h_val in hdr_pairs:
                    if not SAFE_HEADER_VALUE_RE.match(h_val):
                        raise ValueError(f"Unsafe response header value for {h_name}")
                self.send_response(200)
                for h_name, h_val in hdr_pairs:
                    self.send_header(h_name, h_val)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(data)
                self.wfile.flush()
                return

            m_tk = re.fullmatch(r"/v1/tickets/([A-Za-z0-9_-]+)", path)
            if method == "GET" and m_tk:
                self._send_json(200, store.get_ticket(m_tk.group(1)))
                return

            m_act = re.fullmatch(r"/v1/tickets/([A-Za-z0-9_-]+)/([a-z_]+)", path)
            if method == "POST" and m_act:
                tid, action = m_act.group(1), m_act.group(2)
                if action == "artifacts":
                    filename = qs.get("filename", [self._single_header("X-Artifact-Filename") or "artifact.bin"])[0]
                    ctype = self._single_header("Content-Type") or "application/octet-stream"
                    data = self._read_body(store.max_artifact_bytes)
                    meta = store.put_artifact(
                        ticket_id=tid,
                        actor_id=actor.actor_id,
                        actor_role=actor.role,
                        peer_id=actor.peer_id,
                        filename=filename,
                        content_type=ctype,
                        data=data,
                    )
                    self._send_json(201, meta)
                    return

                body = self._read_json()
                exp_v = body.get("expected_version")
                if action == "claim":
                    res = store.claim_ticket(
                        ticket_id=tid,
                        actor_id=actor.actor_id,
                        actor_role=actor.role,
                        peer_id=actor.peer_id,
                        auth_mode=actor.auth_mode,
                        expected_version=exp_v,
                        lease_seconds=body.get("lease_seconds"),
                    )
                    self._send_json(200, res)
                    return
                if action == "release":
                    res = store.release_ticket(
                        ticket_id=tid,
                        actor_id=actor.actor_id,
                        actor_role=actor.role,
                        peer_id=actor.peer_id,
                        reason=body.get("reason", "released"),
                        expected_version=exp_v,
                    )
                    self._send_json(200, res)
                    return
                if action == "submit":
                    res = store.submit_ticket(
                        ticket_id=tid,
                        actor_id=actor.actor_id,
                        actor_role=actor.role,
                        peer_id=actor.peer_id,
                        summary=body.get("summary"),
                        sensor_report=body.get("sensor_report"),
                        artifact_ids=body.get("artifact_ids"),
                        workspace_artifact_id=body.get("workspace_artifact_id"),
                        expected_version=exp_v,
                    )
                    self._send_json(200, res)
                    return
                if action == "verify":
                    res = store.verify_ticket(
                        ticket_id=tid,
                        actor_id=actor.actor_id,
                        actor_role=actor.role,
                        peer_id=actor.peer_id,
                        auth_mode=actor.auth_mode,
                        verdict=body.get("verdict"),
                        reason=body.get("reason"),
                        artifact_ids=body.get("artifact_ids"),
                        expected_version=exp_v,
                    )
                    self._send_json(200, res)
                    return
                if action == "escalate":
                    res = store.escalate_to_human(
                        ticket_id=tid,
                        actor_id=actor.actor_id,
                        actor_role=actor.role,
                        peer_id=actor.peer_id,
                        reason=body.get("reason"),
                        question=body.get("question"),
                        target_status=body.get("target_status", "blocked_human"),
                        expected_version=exp_v,
                    )
                    self._send_json(200, res)
                    return
                if action == "decide":
                    res = store.human_decide(
                        ticket_id=tid,
                        actor_id=actor.actor_id,
                        actor_role=actor.role,
                        peer_id=actor.peer_id,
                        action=body.get("action"),
                        note=body.get("note"),
                        extra_attempts=body.get("extra_attempts", 0),
                        expected_version=exp_v,
                    )
                    self._send_json(200, res)
                    return
                if action == "comments":
                    res = store.add_comment(
                        ticket_id=tid,
                        actor_id=actor.actor_id,
                        actor_role=actor.role,
                        peer_id=actor.peer_id,
                        body=body.get("body"),
                        artifact_ids=body.get("artifact_ids"),
                    )
                    self._send_json(201, res)
                    return

            self._send_json(404, {"error": f"Unknown route: {method} {path}"})
        except ConflictError as exc:
            self._send_json(409, {"error": str(exc), "current": exc.current})
        except TicketStoreError as exc:
            self._send_json(exc.status_code, {"error": str(exc)}, drain_early=(exc.status_code in (408, 411, 413, 431)))
        except (ValueError, KeyError, TypeError) as exc:
            self._send_json(400, {"error": str(exc)})
        except sqlite3.OperationalError:
            self._send_json(503, {"error": "storage busy"})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            return
        except Exception:
            self._send_json(500, {"error": "internal server error"})

    def _handle_sse_events(self, actor: Actor, qs: dict[str, list[str]]) -> None:
        # Validate ALL query parameters BEFORE flushing 200 headers.
        since_raw = qs.get("since_seq", ["0"])[0]
        max_raw = qs.get("max_events", ["0"])[0]
        timeout_raw = qs.get("timeout_s", ["60"])[0]
        ticket_id = qs.get("ticket_id", [None])[0]

        if not ASCII_DIGITS_RE.fullmatch(since_raw) or not ASCII_DIGITS_RE.fullmatch(max_raw):
            raise ValidationError("since_seq and max_events must be non-negative integers")
        since_seq = int(since_raw)
        max_events = int(max_raw)
        if since_seq > MAX_INT64 or max_events > 10000:
            raise ValidationError("since_seq or max_events out of bounds")
        try:
            timeout_s = float(timeout_raw)
        except ValueError as exc:
            raise ValidationError("timeout_s must be a finite number") from exc
        if not math.isfinite(timeout_s) or timeout_s < 0:
            raise ValidationError("timeout_s must be finite and >= 0")
        effective_timeout = MAX_SSE_LIFETIME_S if timeout_s == 0 else min(timeout_s, MAX_SSE_LIFETIME_S)

        if not self.server.acquire_sse_slot(actor.actor_id):
            self._send_json(429, {"error": "concurrent SSE stream limit reached"})
            return

        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.flush()

            sent = 0
            cursor = since_seq
            deadline = time.monotonic() + effective_timeout

            while not self.server.shutdown_event.is_set():
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                wait_t = min(20.0, max(0.05, rem))
                events = self.server.store.wait_for_events(
                    cursor,
                    timeout_s=wait_t,
                    ticket_id=ticket_id,
                    stop_event=self.server.shutdown_event,
                )
                if self.server.shutdown_event.is_set():
                    break
                if not events:
                    if time.monotonic() >= deadline:
                        break
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    continue
                for ev in events:
                    cursor = int(ev["seq"])
                    frame = f"id: {cursor}\nevent: {ev['event_type']}\ndata: {json.dumps(ev, separators=(',', ':'))}\n\n"
                    self.wfile.write(frame.encode("utf-8"))
                    self.wfile.flush()
                    sent += 1
                    if max_events > 0 and sent >= max_events:
                        return
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            return
        finally:
            self.server.release_sse_slot(actor.actor_id)


class DualSocketTicketServer:
    """Manages tickets-hogman.sock + tickets-local.sock cleanly with graceful socket & thread shutdown."""

    def __init__(
        self,
        *,
        db_path: Path,
        policy: PolicyConfig,
        hogman_socket: Path | None = None,
        local_socket: Path | None = None,
        max_artifact_bytes: int = 16 * 1024 * 1024,
        max_total_artifact_bytes: int = 256 * 1024 * 1024,
        default_lease_s: int = 300,
        max_concurrent_requests: int = 64,
        max_sse_clients: int = 16,
        max_sse_per_actor: int = 2,
        body_read_timeout_s: float = 30.0,
    ) -> None:
        if hogman_socket is None and local_socket is None:
            raise ValueError("At least one of hogman_socket or local_socket must be provided")
        self.store = TicketStore(
            db_path,
            max_artifact_bytes=max_artifact_bytes,
            max_total_artifact_bytes=max_total_artifact_bytes,
            default_lease_s=default_lease_s,
        )
        self.policy = policy
        self.hogman_socket = hogman_socket
        self.local_socket = local_socket
        self.max_concurrent_requests = max_concurrent_requests
        self.max_sse_clients = max_sse_clients
        self.max_sse_per_actor = max_sse_per_actor
        self.body_read_timeout_s = body_read_timeout_s
        self._shutdown_event = threading.Event()
        self._servers: list[_HardenedUnixHTTPServer] = []
        self._started_servers: list[_HardenedUnixHTTPServer] = []
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        try:
            if self.hogman_socket is not None:
                srv = _HardenedUnixHTTPServer(
                    self.hogman_socket,
                    _TicketHTTPHandler,
                    store=self.store,
                    policy=self.policy,
                    socket_role="hogman",
                    shutdown_event=self._shutdown_event,
                    max_concurrent_requests=self.max_concurrent_requests,
                    max_sse_clients=self.max_sse_clients,
                    max_sse_per_actor=self.max_sse_per_actor,
                    body_read_timeout_s=self.body_read_timeout_s,
                )
                self._servers.append(srv)
            if self.local_socket is not None:
                srv = _HardenedUnixHTTPServer(
                    self.local_socket,
                    _TicketHTTPHandler,
                    store=self.store,
                    policy=self.policy,
                    socket_role="local",
                    shutdown_event=self._shutdown_event,
                    max_concurrent_requests=self.max_concurrent_requests,
                    max_sse_clients=self.max_sse_clients,
                    max_sse_per_actor=self.max_sse_per_actor,
                    body_read_timeout_s=self.body_read_timeout_s,
                )
                self._servers.append(srv)
            for srv in self._servers:
                t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
                t.start()
                self._started_servers.append(srv)
                self._threads.append(t)
        except Exception:
            self.stop()
            raise

    def stop(self) -> None:
        self._shutdown_event.set()
        # 1. Stop accepting new connections ONLY on servers whose serve_forever() actually started.
        for srv in self._started_servers:
            srv.shutdown()
        # 2. Wake SSE waiters and shut down active client sockets, then join handler threads.
        self.store.notify_event()
        for srv in self._started_servers:
            srv.close_active_clients_and_join(timeout_s=2.0)
        # 3. Close and unlink ALL bound listening sockets (including any from partial start()).
        for srv in self._servers:
            srv.server_close()
        for t in self._threads:
            t.join(timeout=3.0)
        self._started_servers.clear()
        self._servers.clear()
        self._threads.clear()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run dual-socket SQLite/HTTP ticketsd daemon.")
    parser.add_argument("--db", type=Path, required=True, help="Path to SQLite database file")
    parser.add_argument("--policy", type=Path, required=True, help="Path to JSON policy file")
    parser.add_argument("--hogman-socket", type=Path, default=None, help="0600 UDS consumed ONLY by hogman listen --http-identity")
    parser.add_argument("--local-socket", type=Path, default=None, help="0600 UDS for local Bearer-authenticated clients (ignores X-Hogman-*)")
    parser.add_argument("--max-artifact-bytes", type=int, default=16 * 1024 * 1024)
    parser.add_argument("--default-lease-s", type=int, default=300)
    args = parser.parse_args()

    policy = load_policy(args.policy)
    server = DualSocketTicketServer(
        db_path=args.db,
        policy=policy,
        hogman_socket=args.hogman_socket,
        local_socket=args.local_socket,
        max_artifact_bytes=args.max_artifact_bytes,
        default_lease_s=args.default_lease_s,
    )
    stop_evt = threading.Event()

    def _sig_handler(_signum: int, _frame: Any) -> None:
        stop_evt.set()

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    server.start()
    print(
        json.dumps(
            {
                "status": "ready",
                "db": str(args.db),
                "hogman_socket": str(args.hogman_socket) if args.hogman_socket else None,
                "local_socket": str(args.local_socket) if args.local_socket else None,
            }
        ),
        flush=True,
    )
    try:
        while not stop_evt.is_set():
            stop_evt.wait(timeout=0.5)
    finally:
        server.stop()


if __name__ == "__main__":
    main()
