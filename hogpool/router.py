#!/usr/bin/env python3
"""hogpool: User-space multi-host compute router built purely on Hogman `api.sock` + `dial.sock`.

Zero changes to Hogman core, zero custom QUIC ALPNs, zero third-party Python dependencies.
  - Discovers workers dynamically via `api.sock` (`/v1/pens/{pen}/shares` + `/members` + `/v1/events`)
    plus optional static `--static-peer` entries for GMK-free `hogman hostd sidecar` nodes.
  - Probes real worker health & loaded models over `dial.sock` (`GET /health`).
  - Routes HTTP/1.1 requests (including SSE token streams) by model affinity + least in-flight +
    EWMA latency over `dial.sock`, with automatic failover on dial errors or `502`/`503` drain.
"""

from __future__ import annotations

import argparse
import dataclasses
import http.client
import http.server
import json
import os
import signal
import socket
import socketserver
import threading
import time
from pathlib import Path
from typing import Any


def resolve_api_dir(explicit: Path | None = None) -> Path:
    if explicit is not None:
        return explicit
    if os.environ.get("HOGMAN_API_DIR"):
        return Path(os.environ["HOGMAN_API_DIR"])
    if os.environ.get("HOGMAN_STATE_DIR"):
        return Path(os.environ["HOGMAN_STATE_DIR"]) / "api"
    if os.environ.get("XDG_STATE_HOME"):
        return Path(os.environ["XDG_STATE_HOME"]) / "hogman" / "api"
    return Path.home() / ".hogman" / "api"


def dial_hogman_stream(
    dial_sock: Path,
    pen: str,
    peer_id: str,
    service: str,
    *,
    allow_relay: bool = False,
    timeout_ms: int = 5000,
    sock_timeout_s: float = 30.0,
) -> tuple[socket.socket, dict[str, Any]]:
    """Coalescing-safe `dial.sock` client: reads strictly 1 byte at a time until `\\n`."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(max(sock_timeout_s, timeout_ms / 1000.0 + 2.0))
    sock.connect(str(dial_sock))
    req = {
        "pen": pen,
        "peer_id": peer_id,
        "service": service,
        "allow_relay": allow_relay,
        "timeout_ms": timeout_ms,
    }
    sock.sendall((json.dumps(req, separators=(",", ":")) + "\n").encode("utf-8"))
    line = bytearray()
    while not line.endswith(b"\n"):
        ch = sock.recv(1)
        if not ch:
            sock.close()
            raise EOFError("dial.sock closed before ack line")
        line.extend(ch)
        if len(line) > 16384:
            sock.close()
            raise RuntimeError("dial.sock ack line exceeded 16 KiB")
    resp = json.loads(line.decode("utf-8"))
    if not resp.get("ok"):
        sock.close()
        raise RuntimeError(f"dial.sock {resp.get('code')}: {resp.get('error')}")
    return sock, resp


def _api_sock_get_json(api_sock: Path, path: str, timeout_s: float = 5.0) -> dict[str, Any]:
    class _UnixConn(http.client.HTTPConnection):
        def connect(self) -> None:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            s.connect(str(api_sock))
            self.sock = s

    conn = _UnixConn("localhost", timeout=timeout_s)
    try:
        conn.request("GET", path, headers={"Host": "localhost", "Connection": "close"})
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status != 200:
            raise RuntimeError(f"api.sock GET {path} -> HTTP {resp.status}: {raw[:200]!r}")
        return json.loads(raw.decode("utf-8"))
    finally:
        conn.close()


def _http_read_head(sock: socket.socket) -> tuple[int, str, list[tuple[str, str]], bytes]:
    """Read HTTP/1.1 status line + headers from a raw socket without losing trailing body bytes."""
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError(f"upstream closed before HTTP headers ({len(buf)} bytes)")
        buf.extend(chunk)
        if len(buf) > 65536:
            raise RuntimeError("upstream HTTP header block > 64 KiB")
    sep = buf.index(b"\r\n\r\n")
    head_bytes = bytes(buf[:sep])
    remainder = bytes(buf[sep + 4 :])
    lines = head_bytes.decode("iso-8859-1").split("\r\n")
    parts = lines[0].split(" ", 2)
    status_code = int(parts[1])
    reason = parts[2] if len(parts) > 2 else ""
    headers: list[tuple[str, str]] = []
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers.append((k.strip(), v.strip()))
    return status_code, reason, headers, remainder


@dataclasses.dataclass
class WorkerState:
    peer_id: str
    handle: str = ""
    device_name: str = ""
    worker_name: str = ""
    models: list[str] = dataclasses.field(default_factory=list)
    healthy: bool = False
    last_error: str = ""
    ewma_rtt_ms: float = 100.0
    in_flight: int = 0
    total_requests: int = 0
    last_probe_monotonic: float = 0.0
    source: str = "discovered"  # "discovered" | "static"


class HogpoolRouter:
    def __init__(
        self,
        *,
        api_dir: Path,
        pen: str,
        service: str,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        static_peers: list[str] | None = None,
        allow_relay: bool = False,
        probe_interval_s: float = 3.0,
        dial_timeout_ms: int = 4000,
    ) -> None:
        self.api_sock = api_dir / "api.sock"
        self.dial_sock = api_dir / "dial.sock"
        self.pen = pen
        self.service = service
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.static_peers = [p.strip().lower() for p in (static_peers or []) if len(p.strip()) == 64]
        self.allow_relay = allow_relay
        self.probe_interval_s = probe_interval_s
        self.dial_timeout_ms = dial_timeout_ms

        self._lock = threading.Lock()
        self._workers: dict[str, WorkerState] = {}
        self._failovers = 0
        self._events_received = 0
        self._stop = threading.Event()
        self._refresh_wakeup = threading.Event()
        self._server: socketserver.ThreadingTCPServer | None = None
        self._threads: list[threading.Thread] = []
        self._sse_sock: socket.socket | None = None
        self.bound_port: int = 0

    def refresh_and_probe_once(self) -> None:
        """Discover active host peers advertising `self.service` via `api.sock` and probe via `dial.sock`."""
        members_resp = _api_sock_get_json(self.api_sock, f"/v1/pens/{self.pen}/members")
        shares_resp = _api_sock_get_json(self.api_sock, f"/v1/pens/{self.pen}/shares")

        active_hosts: dict[str, dict[str, Any]] = {}
        for m in members_resp.get("members") or []:
            pid = str(m.get("peer_id") or "").lower()
            if pid and m.get("is_host") is True and not m.get("is_self"):
                active_hosts[pid] = m

        candidate_ids: dict[str, str] = {}
        for svc in shares_resp.get("stream_services") or []:
            if svc.get("slug") == self.service and not svc.get("local_owned"):
                pid = str(svc.get("host_peer_id") or "").lower()
                if pid in active_hosts:
                    candidate_ids[pid] = "discovered"
        for sp in self.static_peers:
            if sp in active_hosts:
                candidate_ids.setdefault(sp, "static")

        with self._lock:
            # Evict any worker that lost `is_host` or was kicked or removed its stream service
            for stale_pid in [pid for pid in self._workers if pid not in candidate_ids]:
                del self._workers[stale_pid]
            for pid, src in candidate_ids.items():
                meta = active_hosts[pid]
                if pid not in self._workers:
                    self._workers[pid] = WorkerState(
                        peer_id=pid,
                        handle=str(meta.get("handle") or ""),
                        device_name=str(meta.get("device_name") or ""),
                        source=src,
                    )
                else:
                    self._workers[pid].handle = str(meta.get("handle") or "")
                    self._workers[pid].device_name = str(meta.get("device_name") or "")
            to_probe = list(self._workers.keys())

        for pid in to_probe:
            self._probe_worker(pid)

    def _probe_worker(self, peer_id: str) -> None:
        t0 = time.perf_counter()
        try:
            s, _ = dial_hogman_stream(
                self.dial_sock,
                self.pen,
                peer_id,
                self.service,
                allow_relay=self.allow_relay,
                timeout_ms=1500,
                sock_timeout_s=3.0,
            )
            try:
                s.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                status, _, _, rem = _http_read_head(s)
                chunks = [rem]
                while True:
                    c = s.recv(16384)
                    if not c:
                        break
                    chunks.append(c)
                body = b"".join(chunks)
            finally:
                s.close()
            rtt_ms = (time.perf_counter() - t0) * 1000.0
            if status == 200:
                info = json.loads(body.decode("utf-8"))
                with self._lock:
                    w = self._workers.get(peer_id)
                    if w is not None:
                        w.healthy = True
                        w.last_error = ""
                        w.worker_name = str(info.get("worker") or w.device_name or peer_id[:12])
                        w.models = [str(m) for m in (info.get("models") or [])]
                        w.ewma_rtt_ms = round(rtt_ms if w.last_probe_monotonic == 0 else (0.7 * w.ewma_rtt_ms + 0.3 * rtt_ms), 3)
                        w.last_probe_monotonic = time.monotonic()
            else:
                with self._lock:
                    w = self._workers.get(peer_id)
                    if w is not None:
                        w.healthy = False
                        w.last_error = f"health HTTP {status}"
                        w.last_probe_monotonic = time.monotonic()
        except Exception as exc:
            with self._lock:
                w = self._workers.get(peer_id)
                if w is not None:
                    w.healthy = False
                    w.last_error = str(exc)
                    w.last_probe_monotonic = time.monotonic()

    def _select_candidates(self, model: str | None) -> list[str]:
        with self._lock:
            healthy = [w for w in self._workers.values() if w.healthy]
            if model:
                matched = [w for w in healthy if model in w.models]
                if matched:
                    healthy = matched
            healthy.sort(key=lambda w: (w.in_flight, w.ewma_rtt_ms, w.total_requests))
            return [w.peer_id for w in healthy]

    def _mark_unhealthy(self, peer_id: str, reason: str) -> None:
        with self._lock:
            w = self._workers.get(peer_id)
            if w is not None:
                w.healthy = False
                w.last_error = reason

    def status_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "pen": self.pen,
                "service": self.service,
                "events_received": self._events_received,
                "failovers": self._failovers,
                "workers": [dataclasses.asdict(w) for w in self._workers.values()],
            }

    def _events_loop(self) -> None:
        while not self._stop.is_set():
            sock: socket.socket | None = None
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(1.5)
                sock.connect(str(self.api_sock))
                self._sse_sock = sock
                req = (
                    f"GET /v1/events?pen={self.pen} HTTP/1.1\r\n"
                    "Host: localhost\r\n"
                    "Accept: application/x-ndjson\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                sock.sendall(req)
                buf = b""
                head_done = False
                while not self._stop.is_set():
                    try:
                        chunk = sock.recv(4096)
                    except socket.timeout:
                        continue
                    if not chunk:
                        break
                    buf += chunk
                    if not head_done:
                        if b"\r\n\r\n" in buf:
                            _, buf = buf.split(b"\r\n\r\n", 1)
                            head_done = True
                        else:
                            continue
                    while b"\n" in buf:
                        ln, buf = buf.split(b"\n", 1)
                        s = ln.decode("utf-8", errors="replace").strip()
                        if s.startswith("data:"):
                            s = s[5:].strip()
                        if s.startswith("{"):
                            try:
                                ev = json.loads(s)
                            except json.JSONDecodeError:
                                continue
                            ev_type = ev.get("type")
                            if ev_type in (
                                "directory_updated",
                                "member_joined",
                                "member_revoked",
                                "stream_share_updated",
                                "pen_revoked",
                            ):
                                with self._lock:
                                    self._events_received += 1
                                self._refresh_wakeup.set()
            except OSError:
                time.sleep(0.5)
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                self._sse_sock = None

    def _probe_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.refresh_and_probe_once()
            except Exception:
                pass
            self._refresh_wakeup.wait(timeout=self.probe_interval_s)
            self._refresh_wakeup.clear()

    def start(self) -> int:
        # Initial synchronous discovery & health probe so router starts warm
        self.refresh_and_probe_once()

        t_ev = threading.Thread(target=self._events_loop, daemon=True)
        t_pr = threading.Thread(target=self._probe_loop, daemon=True)
        t_ev.start()
        t_pr.start()
        self._threads.extend([t_ev, t_pr])

        router = self

        class _ThreadedTcpServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
            allow_reuse_address = True
            daemon_threads = True

        class _GatewayHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send_json(self, code: int, obj: dict[str, Any]) -> None:
                body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/pool/status":
                    self._send_json(200, router.status_snapshot())
                    return
                self._proxy_request("GET", b"")

            def do_POST(self) -> None:  # noqa: N802
                cl = int(self.headers.get("Content-Length") or "0")
                body = self.rfile.read(cl) if cl > 0 else b""
                self._proxy_request("POST", body)

            def _proxy_request(self, method: str, body: bytes) -> None:
                model: str | None = None
                if body:
                    try:
                        parsed = json.loads(body.decode("utf-8"))
                        if isinstance(parsed, dict) and parsed.get("model"):
                            model = str(parsed["model"])
                    except Exception:
                        pass

                candidates = router._select_candidates(model)
                if not candidates:
                    self._send_json(503, {"error": "no healthy workers available", "model": model})
                    return

                # Forward safe client headers (also allow forwarding any X-Hogman-Spoof so tests can verify hostd strips it)
                fwd_hdrs = [
                    f"{method} {self.path} HTTP/1.1",
                    "Host: localhost",
                    "Connection: close",
                ]
                for k, v in self.headers.items():
                    kl = k.lower()
                    if kl in ("host", "connection", "content-length", "transfer-encoding"):
                        continue
                    fwd_hdrs.append(f"{k}: {v}")
                if body:
                    fwd_hdrs.append(f"Content-Length: {len(body)}")
                raw_req = ("\r\n".join(fwd_hdrs) + "\r\n\r\n").encode("iso-8859-1") + body

                last_err = "no workers tried"
                for attempt, peer_id in enumerate(candidates):
                    if attempt > 0:
                        with router._lock:
                            router._failovers += 1
                    with router._lock:
                        w = router._workers.get(peer_id)
                        if w is not None:
                            w.in_flight += 1
                    t0 = time.perf_counter()
                    upstream: socket.socket | None = None
                    try:
                        upstream, _ = dial_hogman_stream(
                            router.dial_sock,
                            router.pen,
                            peer_id,
                            router.service,
                            allow_relay=router.allow_relay,
                            timeout_ms=router.dial_timeout_ms,
                            sock_timeout_s=30.0,
                        )
                        upstream.sendall(raw_req)
                        status_code, reason, hdrs, rem = _http_read_head(upstream)
                        if status_code in (502, 503):
                            router._mark_unhealthy(peer_id, f"upstream HTTP {status_code}")
                            last_err = f"peer {peer_id[:12]} returned HTTP {status_code}"
                            continue

                        # Stream response headers + body directly back to client (zero SSE buffering!)
                        self.send_response(status_code, reason)
                        for hk, hv in hdrs:
                            if hk.lower() in ("connection", "transfer-encoding"):
                                continue
                            self.send_header(hk, hv)
                        self.send_header("X-Hogpool-Worker", peer_id[:12])
                        self.send_header("Connection", "close")
                        self.end_headers()
                        if rem:
                            self.wfile.write(rem)
                            self.wfile.flush()
                        while True:
                            chunk = upstream.recv(65536)
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                            self.wfile.flush()
                        rtt_ms = (time.perf_counter() - t0) * 1000.0
                        with router._lock:
                            w = router._workers.get(peer_id)
                            if w is not None:
                                w.total_requests += 1
                                w.ewma_rtt_ms = round(0.7 * w.ewma_rtt_ms + 0.3 * rtt_ms, 3)
                        return
                    except Exception as exc:
                        router._mark_unhealthy(peer_id, str(exc))
                        last_err = f"peer {peer_id[:12]}: {exc}"
                        continue
                    finally:
                        if upstream is not None:
                            try:
                                upstream.close()
                            except OSError:
                                pass
                        with router._lock:
                            w = router._workers.get(peer_id)
                            if w is not None:
                                w.in_flight = max(0, w.in_flight - 1)

                self._send_json(503, {"error": "all workers failed", "detail": last_err})

        self._server = _ThreadedTcpServer((self.listen_host, self.listen_port), _GatewayHandler)
        self.bound_port = int(self._server.server_address[1])
        t_srv = threading.Thread(target=self._server.serve_forever, daemon=True)
        t_srv.start()
        self._threads.append(t_srv)
        return self.bound_port

    def stop(self) -> None:
        self._stop.set()
        self._refresh_wakeup.set()
        if self._sse_sock is not None:
            try:
                self._sse_sock.close()
            except OSError:
                pass
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        for t in self._threads:
            t.join(timeout=3.0)
        self._threads.clear()


def main() -> int:
    parser = argparse.ArgumentParser(description="hogpool: Multi-host compute router on Hogman api.sock + dial.sock")
    parser.add_argument("--api-dir", type=Path, default=None)
    parser.add_argument("--pen", required=True)
    parser.add_argument("--service", default="ollama")
    parser.add_argument("--listen", default="127.0.0.1:18080")
    parser.add_argument("--static-peer", action="append", default=[])
    parser.add_argument("--allow-relay", action="store_true")
    args = parser.parse_args()

    host, port_s = args.listen.rsplit(":", 1)
    router = HogpoolRouter(
        api_dir=resolve_api_dir(args.api_dir),
        pen=args.pen,
        service=args.service,
        listen_host=host,
        listen_port=int(port_s),
        static_peers=args.static_peer,
        allow_relay=args.allow_relay,
    )
    bound = router.start()
    stop_ev = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop_ev.set())
    signal.signal(signal.SIGTERM, lambda *_: stop_ev.set())
    print(json.dumps({"ready": True, "listen": f"{host}:{bound}", "pen": args.pen, "service": args.service}), flush=True)
    stop_ev.wait()
    router.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
