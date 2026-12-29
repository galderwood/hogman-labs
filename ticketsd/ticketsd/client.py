"""Pure-stdlib HTTP/1.1 client for ticketsd over Unix Domain Socket or loopback TCP.

Always sends `Connection: close` so every request maps 1:1 to a fresh ALPN_STREAM
bi-stream (`hogman dial --bind <uds>` or `hogman dial --bind 127.0.0.1:0 --http`)
with zero keep-alive pool starvation against `max_streams_per_peer`.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import socket
import urllib.parse
from pathlib import Path
from typing import Any, Iterator

MAX_SSE_LINE_BYTES = 1024 * 1024
MAX_ARTIFACT_DOWNLOAD_BYTES = 64 * 1024 * 1024


class TicketClientError(RuntimeError):
    def __init__(self, status: int, message: str, body: dict[str, Any] | None = None) -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.body = body or {}


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 30.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


def _parse_loopback_tcp(host_port: str) -> tuple[str, int, str]:
    raw = host_port.strip()
    if raw.startswith("["):
        if "]:" not in raw:
            raise ValueError(f"Invalid IPv6 host:port {host_port!r}")
        host, port_s = raw[1:].split("]:", 1)
        host_hdr = f"[{host}]:{port_s}"
    else:
        if ":" not in raw:
            raise ValueError(f"Invalid host:port {host_port!r}")
        host, port_s = raw.rsplit(":", 1)
        host_hdr = f"{host}:{port_s}"
    port = int(port_s)
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid TCP port {port}")
    if host.lower() != "localhost":
        ip = ipaddress.ip_address(host)
        if not ip.is_loopback:
            raise ValueError(f"Refusing non-loopback plaintext TCP target {host_port!r}")
    return host, port, host_hdr


def _parse_json_object(raw: bytes) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"raw": raw.decode("utf-8", errors="replace")}
    if isinstance(parsed, dict):
        return parsed
    return {"data": parsed}


class UdsHttpClient:
    """Thin HTTP/1.1 client supporting UDS or loopback-only TCP (`hogman dial --bind 127.0.0.1:0 --http`)."""

    def __init__(
        self,
        *,
        socket_path: str | Path | None = None,
        tcp_host_port: str | None = None,
        bearer_token: str | None = None,
        extra_headers: dict[str, str] | None = None,
        timeout_s: float = 30.0,
    ) -> None:
        if bool(socket_path) == bool(tcp_host_port):
            raise ValueError("Specify exactly one of socket_path or tcp_host_port")
        self.socket_path = str(socket_path) if socket_path else None
        self._tcp_parsed = _parse_loopback_tcp(tcp_host_port) if tcp_host_port else None
        self.bearer_token = bearer_token
        self.extra_headers = dict(extra_headers or {})
        self.timeout_s = timeout_s

    def _open_conn(self, timeout: float | None = None) -> http.client.HTTPConnection:
        t = timeout if timeout is not None else self.timeout_s
        if self.socket_path is not None:
            return _UnixHTTPConnection(self.socket_path, timeout=t)
        assert self._tcp_parsed is not None
        host, port, _ = self._tcp_parsed
        return http.client.HTTPConnection(host, port, timeout=t)

    def _base_headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        hdrs: dict[str, str] = {"Connection": "close"}
        if self.socket_path is not None:
            hdrs["Host"] = "localhost"
        elif self._tcp_parsed is not None:
            hdrs["Host"] = self._tcp_parsed[2]
        if self.bearer_token:
            hdrs["Authorization"] = f"Bearer {self.bearer_token}"
        hdrs.update(self.extra_headers)
        if extra:
            hdrs.update(extra)
        return hdrs

    def _send_and_read(
        self,
        conn: http.client.HTTPConnection,
        method: str,
        path: str,
        body: bytes | None,
        headers: dict[str, str],
    ) -> tuple[http.client.HTTPResponse, bytes]:
        send_exc: OSError | None = None
        try:
            conn.request(method, path, body=body, headers=headers)
        except (BrokenPipeError, ConnectionResetError) as exc:
            # Server may have already written an early 413/401/403 before draining the body.
            send_exc = exc
        try:
            resp = conn.getresponse()
            raw = resp.read()
            return resp, raw
        except (http.client.HTTPException, OSError):
            if send_exc is not None:
                raise send_exc
            raise

    def request_json(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        body: bytes | None = None
        extra: dict[str, str] = {}
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            extra["Content-Type"] = "application/json"
            extra["Content-Length"] = str(len(body))
        elif method in ("POST", "PUT"):
            body = b"{}"
            extra["Content-Type"] = "application/json"
            extra["Content-Length"] = "2"

        conn = self._open_conn()
        try:
            resp, raw = self._send_and_read(conn, method, path, body, self._base_headers(extra))
            parsed = _parse_json_object(raw)
            if resp.status >= 400:
                raise TicketClientError(resp.status, str(parsed.get("error") or resp.reason), parsed)
            return parsed
        finally:
            conn.close()

    def whoami(self) -> dict[str, Any]:
        return self.request_json("GET", "/v1/whoami")

    def create_ticket(
        self,
        *,
        title: str,
        spec: str,
        kind: str = "work",
        parent_id: str | None = None,
        acceptance_checks: list[str] | None = None,
        priority: int = 2,
        max_attempts: int = 3,
    ) -> dict[str, Any]:
        return self.request_json(
            "POST",
            "/v1/tickets",
            {
                "title": title,
                "spec": spec,
                "kind": kind,
                "parent_id": parent_id,
                "acceptance_checks": acceptance_checks or [],
                "priority": priority,
                "max_attempts": max_attempts,
            },
        )

    def get_ticket(self, ticket_id: str) -> dict[str, Any]:
        return self.request_json("GET", f"/v1/tickets/{urllib.parse.quote(ticket_id, safe='')}")

    def list_tickets(
        self,
        *,
        status: str | None = None,
        kind: str | None = None,
        owner: str | None = None,
        claimable: bool = False,
        limit: int = 100,
    ) -> dict[str, Any]:
        params: dict[str, str] = {"limit": str(limit)}
        if status:
            params["status"] = status
        if kind:
            params["kind"] = kind
        if owner:
            params["owner"] = owner
        if claimable:
            params["claimable"] = "true"
        return self.request_json("GET", f"/v1/tickets?{urllib.parse.urlencode(params)}")

    def claim_ticket(
        self,
        ticket_id: str,
        *,
        expected_version: int | None = None,
        lease_seconds: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if expected_version is not None:
            payload["expected_version"] = expected_version
        if lease_seconds is not None:
            payload["lease_seconds"] = lease_seconds
        return self.request_json("POST", f"/v1/tickets/{urllib.parse.quote(ticket_id, safe='')}/claim", payload)

    def release_ticket(
        self,
        ticket_id: str,
        *,
        reason: str = "released",
        expected_version: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"reason": reason}
        if expected_version is not None:
            payload["expected_version"] = expected_version
        return self.request_json("POST", f"/v1/tickets/{urllib.parse.quote(ticket_id, safe='')}/release", payload)

    def submit_ticket(
        self,
        ticket_id: str,
        *,
        summary: str,
        sensor_report: dict[str, Any],
        artifact_ids: list[str] | None = None,
        workspace_artifact_id: str | None = None,
        expected_version: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "summary": summary,
            "sensor_report": sensor_report,
            "artifact_ids": artifact_ids or [],
        }
        if workspace_artifact_id is not None:
            payload["workspace_artifact_id"] = workspace_artifact_id
        if expected_version is not None:
            payload["expected_version"] = expected_version
        return self.request_json("POST", f"/v1/tickets/{urllib.parse.quote(ticket_id, safe='')}/submit", payload)

    def verify_ticket(
        self,
        ticket_id: str,
        *,
        verdict: str,
        reason: str,
        artifact_ids: list[str] | None = None,
        expected_version: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "verdict": verdict,
            "reason": reason,
            "artifact_ids": artifact_ids or [],
        }
        if expected_version is not None:
            payload["expected_version"] = expected_version
        return self.request_json("POST", f"/v1/tickets/{urllib.parse.quote(ticket_id, safe='')}/verify", payload)

    def escalate_ticket(
        self,
        ticket_id: str,
        *,
        reason: str,
        question: str,
        target_status: str = "blocked_human",
        expected_version: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "reason": reason,
            "question": question,
            "target_status": target_status,
        }
        if expected_version is not None:
            payload["expected_version"] = expected_version
        return self.request_json("POST", f"/v1/tickets/{urllib.parse.quote(ticket_id, safe='')}/escalate", payload)

    def human_decide(
        self,
        ticket_id: str,
        *,
        action: str,
        note: str,
        extra_attempts: int = 0,
        expected_version: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"action": action, "note": note, "extra_attempts": extra_attempts}
        if expected_version is not None:
            payload["expected_version"] = expected_version
        return self.request_json("POST", f"/v1/tickets/{urllib.parse.quote(ticket_id, safe='')}/decide", payload)

    def add_comment(self, ticket_id: str, *, body: str, artifact_ids: list[str] | None = None) -> dict[str, Any]:
        return self.request_json(
            "POST",
            f"/v1/tickets/{urllib.parse.quote(ticket_id, safe='')}/comments",
            {"body": body, "artifact_ids": artifact_ids or []},
        )

    def put_artifact(
        self,
        ticket_id: str,
        *,
        filename: str,
        data: bytes,
        content_type: str = "text/plain; charset=utf-8",
    ) -> dict[str, Any]:
        path = f"/v1/tickets/{urllib.parse.quote(ticket_id, safe='')}/artifacts?{urllib.parse.urlencode({'filename': filename})}"
        extra = {
            "Content-Type": content_type,
            "Content-Length": str(len(data)),
            "X-Artifact-Filename": filename,
        }
        conn = self._open_conn()
        try:
            resp, raw = self._send_and_read(conn, "POST", path, data, self._base_headers(extra))
            parsed = _parse_json_object(raw)
            if resp.status >= 400:
                raise TicketClientError(resp.status, str(parsed.get("error") or resp.reason), parsed)
            return parsed
        finally:
            conn.close()

    def get_artifact(self, artifact_id: str, *, max_bytes: int = MAX_ARTIFACT_DOWNLOAD_BYTES) -> tuple[dict[str, str], bytes]:
        path = f"/v1/artifacts/{urllib.parse.quote(artifact_id, safe='')}"
        conn = self._open_conn()
        try:
            conn.request("GET", path, headers=self._base_headers())
            resp = conn.getresponse()
            data = resp.read(max_bytes + 1)
            if resp.status >= 400:
                parsed = _parse_json_object(data)
                raise TicketClientError(resp.status, str(parsed.get("error") or resp.reason), parsed)
            if len(data) > max_bytes:
                raise TicketClientError(413, f"Downloaded artifact exceeds client cap ({max_bytes} bytes)")
            expected_sha = (resp.getheader("X-Artifact-Sha256") or "").strip().lower()
            actual_sha = hashlib.sha256(data).hexdigest()
            if not expected_sha or actual_sha != expected_sha:
                raise TicketClientError(502, f"Artifact SHA-256 mismatch: expected {expected_sha!r}, got {actual_sha}")
            raw_fname = resp.getheader("X-Artifact-Filename", "")
            meta = {
                "artifact_id": resp.getheader("X-Artifact-Id", artifact_id),
                "sha256": actual_sha,
                "filename": Path(raw_fname).name if raw_fname else "",
                "content_type": resp.getheader("Content-Type", "application/octet-stream"),
            }
            return meta, data
        finally:
            conn.close()

    def watch_events(
        self,
        *,
        since_seq: int = 0,
        ticket_id: str | None = None,
        max_events: int = 0,
        timeout_s: float = 30.0,
    ) -> Iterator[dict[str, Any]]:
        params: dict[str, str] = {"since_seq": str(since_seq)}
        if ticket_id:
            params["ticket_id"] = ticket_id
        if max_events > 0:
            params["max_events"] = str(max_events)
        if timeout_s > 0:
            params["timeout_s"] = str(timeout_s)
        path = f"/v1/events?{urllib.parse.urlencode(params)}"
        conn = self._open_conn(timeout=max(timeout_s + 5.0, 35.0))
        try:
            conn.request("GET", path, headers=self._base_headers({"Accept": "text/event-stream"}))
            resp = conn.getresponse()
            if resp.status >= 400:
                parsed = _parse_json_object(resp.read())
                raise TicketClientError(resp.status, str(parsed.get("error") or resp.reason), parsed)
            data_lines: list[str] = []
            while True:
                raw_line = resp.readline(MAX_SSE_LINE_BYTES + 1)
                if not raw_line:
                    break
                if len(raw_line) > MAX_SSE_LINE_BYTES:
                    raise TicketClientError(502, "SSE line exceeded maximum length")
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                if not line:
                    if data_lines:
                        try:
                            ev = json.loads("\n".join(data_lines))
                        except json.JSONDecodeError as exc:
                            raise TicketClientError(502, f"Malformed SSE JSON frame: {exc}") from exc
                        data_lines.clear()
                        if isinstance(ev, dict):
                            yield ev
                    continue
                if line.startswith(":"):
                    continue
                if line.startswith("data:"):
                    val = line[5:]
                    if val.startswith(" "):
                        val = val[1:]
                    data_lines.append(val)
        finally:
            conn.close()
