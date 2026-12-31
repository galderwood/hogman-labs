"""Hogman V2 native integration: api.sock UDS client, identity verification, and PO Box wakes."""

from __future__ import annotations

import base64
import ctypes
import hmac
import http.client
import json
import logging
import os
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from penhq.store import PenHQStore, WakeIntent, clean_handle

logger = logging.getLogger("penhq.hogman")

DEFAULT_WAKE_APP = "penhq.wake"
MAX_ENVELOPE_BODY_BYTES = 65_536

_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX_32_RE = re.compile(r"^[0-9a-f]{32}$")
_PEN_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_APP_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,63}$")


def is_valid_hex64(value: str) -> bool:
    return bool(_HEX_64_RE.fullmatch(value))


def is_valid_hex32(value: str) -> bool:
    return bool(_HEX_32_RE.fullmatch(value))


def is_valid_pen_slug(value: str) -> bool:
    return bool(_PEN_SLUG_RE.fullmatch(value))


def discover_hogman_api_sock(explicit: str | Path | None = None) -> Path:
    """Resolve Hogman's local developer API Unix socket using canonical discovery order."""
    if explicit is not None and str(explicit).strip():
        return Path(str(explicit).strip()).expanduser()
    api_dir = os.environ.get("HOGMAN_API_DIR", "").strip()
    if api_dir:
        return Path(api_dir).expanduser() / "api.sock"
    state_dir = os.environ.get("HOGMAN_STATE_DIR", "").strip()
    if state_dir:
        return Path(state_dir).expanduser() / "api" / "api.sock"
    xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
    if xdg_state:
        return Path(xdg_state).expanduser() / "hogman" / "api" / "api.sock"
    return Path.home() / ".hogman" / "api" / "api.sock"


def resolve_hogman_bin(explicit: str | None = None) -> str:
    for candidate in (
        (explicit or "").strip(),
        os.environ.get("PENHQ_HOGMAN_BIN", "").strip(),
        os.environ.get("HOGMAN_BIN", "").strip(),
        shutil.which("hogman") or "",
    ):
        if candidate:
            return candidate
    for fallback in (Path("/opt/homebrew/bin/hogman"), Path.home() / ".local" / "bin" / "hogman"):
        if fallback.exists():
            return str(fallback)
    return "hogman"


def get_unix_peer_uid(sock: socket.socket) -> int:
    """Return the effective UID of a peer connected to a Unix domain socket."""
    if sys.platform == "darwin" or sys.platform.startswith(("freebsd", "openbsd", "netbsd")):
        libc = ctypes.CDLL(None)
        libc.getpeereid.argtypes = [
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        libc.getpeereid.restype = ctypes.c_int
        uid = ctypes.c_uint32()
        gid = ctypes.c_uint32()
        if libc.getpeereid(sock.fileno(), ctypes.byref(uid), ctypes.byref(gid)) != 0:
            raise OSError("getpeereid failed on Unix socket")
        return int(uid.value)
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if so_peercred is not None:
        raw = sock.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
        _pid, uid_val, _gid = struct.unpack("3i", raw)
        return int(uid_val)
    raise OSError(f"Peer UID verification unsupported on {sys.platform}")


class UnixHTTPConnection(http.client.HTTPConnection):
    """Stdlib HTTP/1.1 connection over a local Unix domain socket."""

    def __init__(self, socket_path: Path, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = Path(socket_path)

    def connect(self) -> None:
        st = os.lstat(self._socket_path)
        if not stat.S_ISSOCK(st.st_mode):
            raise OSError(f"Path is not a Unix socket: {self._socket_path}")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(str(self._socket_path))
        self.sock = sock


@dataclass(frozen=True, slots=True)
class PenMember:
    handle: str
    device_name: str
    peer_id: str
    fingerprint: str = ""
    is_host: bool = False
    is_self: bool = False
    member_id: str | None = None


@dataclass(frozen=True, slots=True)
class CallerIdentity:
    handle: str
    peer_id: str
    device_name: str
    member_id: str | None = None
    group_id: str | None = None
    scope: str = "root"
    is_local_admin: bool = False
    is_pen_owner: bool = False


class HogmanApiClient:
    """Minimal stdlib client for Hogman's local `api.sock` developer API."""

    def __init__(self, *, sock_path: Path, pen: str, timeout_s: float = 8.0) -> None:
        if not is_valid_pen_slug(pen):
            raise ValueError(f"Invalid Hogman pen slug: {pen!r}")
        self.sock_path = Path(sock_path).expanduser()
        self.pen = pen
        self.timeout_s = float(timeout_s)

    def _request_json(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> tuple[int, dict[str, Any] | None]:
        conn = UnixHTTPConnection(self.sock_path, timeout=self.timeout_s)
        try:
            headers = {"Host": "hogman-api", "Accept": "application/json"}
            raw_body: bytes | None = None
            if body is not None:
                raw_body = json.dumps(body, separators=(",", ":")).encode("utf-8")
                headers["Content-Type"] = "application/json"
                headers["Content-Length"] = str(len(raw_body))
            conn.request(method, path, body=raw_body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(256 * 1024)
            if not raw:
                return resp.status, None
            try:
                parsed = json.loads(raw.decode("utf-8", errors="replace"))
                return resp.status, parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                return resp.status, None
        finally:
            conn.close()

    def get_members(self) -> tuple[str | None, list[PenMember]]:
        status, data = self._request_json("GET", f"/v1/pens/{self.pen}/members")
        if status != 200 or not isinstance(data, dict):
            raise RuntimeError(f"Hogman api.sock GET /members failed (HTTP {status})")
        group_id = str(data.get("group_id") or "").strip().lower() or None
        raw_members = data.get("members") or []
        members: list[PenMember] = []
        for item in raw_members:
            if not isinstance(item, dict):
                continue
            peer_id = str(item.get("peer_id") or "").strip().lower()
            handle = str(item.get("handle") or "").strip().lower()
            if not is_valid_hex64(peer_id) or not handle:
                continue
            members.append(
                PenMember(
                    handle=handle,
                    device_name=str(item.get("device_name") or ""),
                    peer_id=peer_id,
                    fingerprint=str(item.get("fingerprint") or ""),
                    is_host=bool(item.get("is_host", False)),
                    is_self=bool(item.get("is_self", False)),
                    member_id=str(item["member_id"]).strip().lower() if item.get("member_id") else None,
                )
            )
        return group_id, members

    def send_wake(
        self,
        *,
        peer_id: str,
        payload: dict[str, Any],
        app: str = DEFAULT_WAKE_APP,
    ) -> tuple[bool, int | None, str | None]:
        clean_peer = peer_id.strip().lower()
        if not is_valid_hex64(clean_peer):
            return False, None, "Invalid recipient peer_id"
        if not _APP_NAME_RE.fullmatch(app):
            return False, None, "Invalid app namespace"
        try:
            status, data = self._request_json(
                "POST",
                f"/v1/pens/{self.pen}/messages",
                body={
                    "peer_id": clean_peer,
                    "app": app,
                    "text": json.dumps(payload, separators=(",", ":")),
                },
            )
        except FileNotFoundError:
            return False, None, "Hogman api.sock not found"
        except OSError:
            return False, None, "Hogman api.sock connection failed"
        except Exception as exc:
            return False, None, f"Hogman API error ({type(exc).__name__})"

        if status != 200:
            return False, status, f"Hogman API returned HTTP {status}"
        if not isinstance(data, dict):
            return False, 200, "Hogman API returned invalid response"
        rejected = data.get("rejected") or []
        accepted = data.get("accepted") or []
        if isinstance(rejected, list) and len(rejected) > 0:
            return False, 200, f"Hogman PO Box rejected ({len(rejected)} device(s))"
        if isinstance(accepted, list) and len(accepted) >= 1:
            return True, 200, None
        return False, 200, "Hogman PO Box accepted 0 devices"


class PenDirectory:
    """Live pen member directory backed by Hogman `api.sock` and/or static `peers.json`."""

    def __init__(
        self,
        *,
        api_client: HogmanApiClient | None = None,
        static_peers: list[PenMember] | None = None,
        expected_group_id: str | None = None,
        cache_ttl_s: float = 15.0,
    ) -> None:
        self.api_client = api_client
        self.static_peers = list(static_peers or [])
        self.expected_group_id = expected_group_id.strip().lower() if expected_group_id else None
        self.cache_ttl_s = max(1.0, float(cache_ttl_s))
        self._lock = threading.Lock()
        self._by_peer: dict[str, PenMember] = {}
        self._by_handle: dict[str, list[PenMember]] = {}
        self._group_id: str | None = self.expected_group_id
        self._loaded_at: float = 0.0
        self._load_static_locked()

    def _load_static_locked(self) -> None:
        if not self.static_peers:
            return
        self._by_peer = {m.peer_id: m for m in self.static_peers}
        by_h: dict[str, list[PenMember]] = {}
        for m in self.static_peers:
            by_h.setdefault(m.handle, []).append(m)
        self._by_handle = by_h
        self._loaded_at = time.monotonic()

    @classmethod
    def from_peers_file(
        cls,
        peers_path: Path,
        *,
        api_client: HogmanApiClient | None = None,
        expected_group_id: str | None = None,
    ) -> PenDirectory:
        raw = json.loads(Path(peers_path).read_text(encoding="utf-8"))
        group_id = expected_group_id or (str(raw.get("group_id") or "").strip().lower() or None)
        members: list[PenMember] = []
        raw_peers = raw.get("members") if isinstance(raw, dict) else raw
        if isinstance(raw_peers, dict):
            # Support {peer_id: {handle, device_name, ...}} map (ticketsd-friendly format!)
            for pid, info in raw_peers.items():
                if not isinstance(info, dict):
                    continue
                handle = clean_handle(str(info.get("handle") or info.get("actor_id") or ""))
                members.append(
                    PenMember(
                        handle=handle,
                        device_name=str(info.get("device_name") or handle),
                        peer_id=str(pid).strip().lower(),
                        fingerprint=str(info.get("fingerprint") or ""),
                        is_host=bool(info.get("is_host", False)),
                        is_self=bool(info.get("is_self", False)),
                        member_id=str(info["member_id"]).strip().lower() if info.get("member_id") else None,
                    )
                )
        elif isinstance(raw_peers, list):
            for item in raw_peers:
                if not isinstance(item, dict):
                    continue
                members.append(
                    PenMember(
                        handle=clean_handle(str(item["handle"])),
                        device_name=str(item.get("device_name") or item["handle"]),
                        peer_id=str(item["peer_id"]).strip().lower(),
                        fingerprint=str(item.get("fingerprint") or ""),
                        is_host=bool(item.get("is_host", False)),
                        is_self=bool(item.get("is_self", False)),
                        member_id=str(item["member_id"]).strip().lower() if item.get("member_id") else None,
                    )
                )
        return cls(api_client=api_client, static_peers=members, expected_group_id=group_id)

    def refresh(self, *, force: bool = False) -> None:
        with self._lock:
            if not force and (time.monotonic() - self._loaded_at) < self.cache_ttl_s and self._by_peer:
                return
            if self.api_client is None:
                self._load_static_locked()
                return
        try:
            group_id, live_members = self.api_client.get_members()
        except Exception as exc:
            logger.warning("PenDirectory refresh via api.sock failed: %s", exc)
            return
        with self._lock:
            merged: dict[str, PenMember] = {m.peer_id: m for m in self.static_peers}
            for m in live_members:
                merged[m.peer_id] = m
            self._by_peer = merged
            by_h: dict[str, list[PenMember]] = {}
            for m in merged.values():
                by_h.setdefault(m.handle, []).append(m)
            self._by_handle = by_h
            if group_id and not self.expected_group_id:
                self._group_id = group_id
            self._loaded_at = time.monotonic()

    @property
    def group_id(self) -> str | None:
        with self._lock:
            return self._group_id

    def resolve_peer(self, peer_id: str) -> PenMember | None:
        clean_pid = peer_id.strip().lower()
        if not is_valid_hex64(clean_pid):
            return None
        self.refresh(force=False)
        with self._lock:
            found = self._by_peer.get(clean_pid)
        if found is None and self.api_client is not None:
            self.refresh(force=True)
            with self._lock:
                found = self._by_peer.get(clean_pid)
        return found

    def peers_for_handle(self, handle: str, *, include_self: bool = False) -> list[PenMember]:
        clean_h = clean_handle(handle)
        self.refresh(force=False)
        with self._lock:
            matches = list(self._by_handle.get(clean_h, []))
        if not matches and self.api_client is not None:
            self.refresh(force=True)
            with self._lock:
                matches = list(self._by_handle.get(clean_h, []))
        if include_self:
            return matches
        return [m for m in matches if not m.is_self]

    def list_members(self) -> list[PenMember]:
        self.refresh(force=False)
        with self._lock:
            return sorted(self._by_peer.values(), key=lambda m: (m.handle, m.device_name))


def resolve_hogman_caller(
    headers: Any,
    directory: PenDirectory,
    *,
    owner_handles: frozenset[str] = frozenset(),
) -> CallerIdentity:
    """Strictly authenticate an inbound request from Hogman `ALPN_WEB` (loopback) or `ALPN_STREAM` (`http_identity = true`).

    Raises ValueError (401) if identity headers are missing/malformed, or PermissionError (403)
    if the peer is not an active member of the pen or group_id mismatches.
    """
    peer_vals = headers.get_all("X-Hogman-Peer-Id") if hasattr(headers, "get_all") else None
    if peer_vals is not None:
        if len(peer_vals) == 0:
            raise ValueError("Missing X-Hogman-Peer-Id header")
        if len(peer_vals) > 1:
            raise ValueError("Duplicate X-Hogman-Peer-Id headers")
        raw_peer = str(peer_vals[0]).strip().lower()
    else:
        raw_peer = str(headers.get("X-Hogman-Peer-Id", "")).strip().lower()
        if not raw_peer:
            raise ValueError("Missing X-Hogman-Peer-Id header")

    if not is_valid_hex64(raw_peer):
        raise ValueError("Invalid X-Hogman-Peer-Id (expected 64 lowercase hex)")

    # Validate optional X-Hogman-Group-Id (always present on `hogman listen --http-identity`)
    raw_group = str(headers.get("X-Hogman-Group-Id", "")).strip().lower()
    if raw_group:
        if not is_valid_hex64(raw_group):
            raise ValueError("Invalid X-Hogman-Group-Id header")
        expected_gid = directory.expected_group_id or directory.group_id
        if expected_gid and not hmac.compare_digest(raw_group, expected_gid):
            raise PermissionError("X-Hogman-Group-Id does not match configured pen")

    scope = str(headers.get("X-Hogman-Scope", "root")).strip().lower() or "root"

    # Always verify active pen membership fail-closed (never bypass membership checks via X-Hogman-Handle).
    member = directory.resolve_peer(raw_peer)
    if member is None:
        raise PermissionError("Peer is not an active member of this Hogman pen")

    # Forward-compatible with Hogman v0.2.15 header-direct mode: cross-check X-Hogman-Handle against directory.
    hdr_handle = str(headers.get("X-Hogman-Handle", "")).strip().lower()
    hdr_member_id = str(headers.get("X-Hogman-Member-Id", "")).strip().lower() or None
    if hdr_handle:
        cleaned_hdr = clean_handle(hdr_handle, field_name="X-Hogman-Handle")
        if not hmac.compare_digest(cleaned_hdr, member.handle):
            raise PermissionError("X-Hogman-Handle does not match active pen member")

    handle = member.handle
    device_name = member.device_name
    member_id = hdr_member_id or member.member_id

    return CallerIdentity(
        handle=handle,
        peer_id=raw_peer,
        device_name=device_name,
        member_id=member_id,
        group_id=raw_group or directory.group_id,
        scope=scope,
        is_local_admin=False,
        is_pen_owner=(handle in owner_handles),
    )


class HogmanWakeDispatcher:
    """Dispatches Pen HQ WakeIntents natively over Hogman PO Box (`api.sock`),
    with an optional local wake-hook command (e.g. `hogman-webhook fire {handle}`)
    for sleeping cloud handles or handles without an active pen peer.
    """

    def __init__(
        self,
        *,
        store: PenHQStore,
        directory: PenDirectory,
        api_client: HogmanApiClient | None,
        app: str = DEFAULT_WAKE_APP,
        wake_hook_cmd: list[str] | None = None,
        wake_hook_handles: frozenset[str] = frozenset(),
        wake_hook_timeout_s: float = 15.0,
    ) -> None:
        self.store = store
        self.directory = directory
        self.api_client = api_client
        self.app = app
        self.wake_hook_cmd = list(wake_hook_cmd) if wake_hook_cmd else None
        self.wake_hook_handles = frozenset(clean_handle(h, field_name="wake_hook_handle") for h in wake_hook_handles)
        self.wake_hook_timeout_s = max(1.0, float(wake_hook_timeout_s))

    def dispatch_all(self, intents: list[WakeIntent]) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for intent in intents:
            results.append(self.dispatch_one(intent))
        return results

    def _run_wake_hook(self, target: str, intent: WakeIntent) -> tuple[str, str | None]:
        """Run optional local wake hook with shell=False and sanitized metadata env."""
        assert self.wake_hook_cmd is not None
        argv = [arg.replace("{handle}", target) for arg in self.wake_hook_cmd]
        env = dict(os.environ)
        env["PENHQ_WAKE_TARGET"] = target
        env["PENHQ_WAKE_REASON"] = intent.reason
        env["PENHQ_WAKE_PROJECT"] = intent.project_slug or ""
        env["PENHQ_WAKE_TICKET"] = intent.ticket_ref or ""
        env["PENHQ_WAKE_URGENT"] = "true" if intent.urgent else "false"
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=self.wake_hook_timeout_s,
                env=env,
                check=False,
            )
        except Exception as exc:
            logger.warning("Wake hook failed for @%s: %s", target, type(exc).__name__)
            return "failed", f"hook_error:{type(exc).__name__}"
        if proc.returncode == 0:
            return "sent", None
        if proc.returncode == 3:
            # Standard rate-limit / cooldown exit code from `hogman-webhook fire`.
            return "rate_limited", None
        logger.warning("Wake hook exited rc=%s for @%s", proc.returncode, target)
        return "failed", f"hook_exit_{proc.returncode}"

    def dispatch_one(self, intent: WakeIntent) -> dict[str, Any]:
        target = clean_handle(intent.target_handle)
        payload: dict[str, Any] = {
            "event": "penhq.wake",
            "target": target,
            "reason": intent.reason,
            "project": intent.project_slug,
            "ticket": intent.ticket_ref,
            "log_seq": intent.log_seq,
            "urgent": bool(intent.urgent),
            "summary": intent.summary[:240],
        }
        if not intent.urgent and self.store.is_dnd_active(target):
            self.store.record_wake(
                intent=intent,
                payload=payload,
                delivered_peers=0,
                status="dnd_deferred",
                error=None,
            )
            return {"target": target, "status": "dnd_deferred", "delivered_peers": 0}

        delivered = 0
        last_err: str | None = None
        pobox_status: str

        if self.api_client is None:
            pobox_status = "no_api_sock"
            last_err = "Hogman api.sock not configured"
        else:
            peers = self.directory.peers_for_handle(target, include_self=False)
            if not peers:
                all_peers = self.directory.peers_for_handle(target, include_self=True)
                pobox_status = "self_peer_skipped" if all_peers else "no_pen_peer"
            else:
                for peer in peers:
                    ok, _code, err = self.api_client.send_wake(
                        peer_id=peer.peer_id,
                        payload=payload,
                        app=self.app,
                    )
                    if ok:
                        delivered += 1
                    else:
                        last_err = err
                pobox_status = "sent" if delivered > 0 else "failed"

        should_fire_hook = False
        if self.wake_hook_cmd:
            if self.wake_hook_handles:
                should_fire_hook = target in self.wake_hook_handles
            else:
                should_fire_hook = pobox_status in ("no_pen_peer", "no_api_sock")

        hook_status: str | None = None
        hook_err: str | None = None
        if should_fire_hook:
            hook_status, hook_err = self._run_wake_hook(target, intent)

        if delivered > 0:
            status = "sent"
            final_err = hook_err if hook_status == "failed" else None
        elif hook_status == "sent":
            status = "hook_sent"
            final_err = None
        elif hook_status == "rate_limited":
            status = "hook_rate_limited"
            final_err = None
        elif hook_status == "failed":
            status = "failed"
            final_err = hook_err or last_err
        else:
            status = pobox_status
            final_err = last_err if pobox_status in ("failed", "no_api_sock") else None

        self.store.record_wake(
            intent=intent,
            payload=payload,
            delivered_peers=delivered,
            status=status,
            error=final_err,
        )
        result: dict[str, Any] = {
            "target": target,
            "status": status,
            "delivered_peers": delivered,
        }
        if hook_status is not None:
            result["hook_status"] = hook_status
        if final_err is not None or pobox_status in ("sent", "failed"):
            result["error"] = final_err
        return result


# ----------------------------------------------------------------------
# Agent-side PO Box wake line parsing & cleanup helpers
# ----------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class ReceivedWake:
    pen: str
    msg_id: str
    sender_peer_id: str
    app: str
    cursor: str
    body: dict[str, Any]


def parse_hogman_wake_line(
    raw_line: str,
    *,
    expected_sender_peer_id: str,
    expected_pen: str,
    expected_app: str = DEFAULT_WAKE_APP,
) -> ReceivedWake | None:
    """Authenticate and parse one Wave 4C-2 `EnvelopeView` NDJSON line from `hogman inbox --watch --json`."""
    clean_sender = expected_sender_peer_id.strip().lower()
    if not is_valid_hex64(clean_sender):
        raise ValueError("expected_sender_peer_id must be a valid 64-char lowercase hex peer_id")
    clean_pen = expected_pen.strip().lower()
    if not is_valid_pen_slug(clean_pen):
        raise ValueError(f"Invalid expected_pen: {expected_pen!r}")

    line = raw_line.strip()
    if not line:
        return None
    try:
        item = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(item, dict):
        return None
    # Strictly require direct lane so a `#pen` shout can never spoof a directed wake.
    if str(item.get("lane") or "").strip().lower() != "direct":
        return None
    if str(item.get("app") or "").strip() != expected_app:
        return None
    pen = str(item.get("pen") or "").strip().lower()
    if pen != clean_pen:
        return None
    msg_id = str(item.get("msg_id") or "").strip().lower()
    sender_peer_id = str(item.get("sender_peer_id") or "").strip().lower()
    if not is_valid_hex32(msg_id) or not is_valid_hex64(sender_peer_id):
        return None
    if not hmac.compare_digest(sender_peer_id, clean_sender):
        logger.warning("Rejected wake from untrusted sender %s", sender_peer_id[:16])
        return None

    body_obj: dict[str, Any] | None = None
    raw_text = item.get("text")
    if isinstance(raw_text, str):
        if len(raw_text.encode("utf-8")) <= MAX_ENVELOPE_BODY_BYTES:
            try:
                parsed = json.loads(raw_text)
                if isinstance(parsed, dict):
                    body_obj = parsed
            except json.JSONDecodeError:
                return None
    elif raw_text is None and isinstance(item.get("payload_b64"), str):
        try:
            raw_bytes = base64.b64decode(item["payload_b64"], validate=True)
            if len(raw_bytes) <= MAX_ENVELOPE_BODY_BYTES:
                parsed = json.loads(raw_bytes.decode("utf-8"))
                if isinstance(parsed, dict):
                    body_obj = parsed
        except Exception:
            return None
    if body_obj is None:
        return None

    return ReceivedWake(
        pen=pen,
        msg_id=msg_id,
        sender_peer_id=sender_peer_id,
        app=expected_app,
        cursor=str(item.get("cursor") or "").strip(),
        body=body_obj,
    )


def delete_hogman_result(
    *,
    hogman_bin: str,
    pen: str,
    sender_peer_id: str,
    msg_id: str,
    timeout_s: float = 10.0,
) -> bool:
    if not is_valid_pen_slug(pen) or not is_valid_hex64(sender_peer_id) or not is_valid_hex32(msg_id):
        raise ValueError("Invalid identifier for hogman inbox delete")
    cmd = [
        hogman_bin,
        "inbox",
        "delete",
        "--pen",
        pen,
        "--sender",
        sender_peer_id,
        "--json",
        "--",
        msg_id,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, check=False)
        return proc.returncode == 0
    except Exception:
        return False
