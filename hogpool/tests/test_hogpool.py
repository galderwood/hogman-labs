"""Self-contained offline unit tests for hogpool (mock api.sock + mock dial.sock)."""

from __future__ import annotations

import http.client
import http.server
import json
import os
import socket
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from mock_worker import MockComputeWorker
from router import HogpoolRouter, dial_hogman_stream, resolve_api_dir


class _ThreadedUnixHttpServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 64


class _MockApiSockServer:
    """Minimal mock of Hogman's api.sock (/members, /shares, /events)."""

    def __init__(self, sock_path: Path, pen: str) -> None:
        self.sock_path = sock_path
        self.pen = pen
        self.members: list[dict[str, Any]] = []
        self.stream_services: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._event_cond = threading.Condition(self._lock)
        self._events: list[dict[str, Any]] = []
        self._stop = threading.Event()
        self._srv: _ThreadedUnixHttpServer | None = None
        self._thread: threading.Thread | None = None

    def push_event(self, ev: dict[str, Any]) -> None:
        with self._event_cond:
            self._events.append(ev)
            self._event_cond.notify_all()

    def start(self) -> None:
        if self.sock_path.exists():
            self.sock_path.unlink()
        mock = self

        class _Handler(http.server.BaseHTTPRequestHandler):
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
                if self.path == f"/v1/pens/{mock.pen}/members":
                    with mock._lock:
                        members = list(mock.members)
                    self._send_json(200, {"members": members})
                    return
                if self.path == f"/v1/pens/{mock.pen}/shares":
                    with mock._lock:
                        services = list(mock.stream_services)
                    self._send_json(200, {"stream_services": services})
                    return
                if self.path.startswith("/v1/events"):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-ndjson")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    idx = 0
                    while not mock._stop.is_set():
                        with mock._event_cond:
                            if idx >= len(mock._events):
                                mock._event_cond.wait(timeout=0.2)
                                continue
                            ev = mock._events[idx]
                            idx += 1
                        try:
                            self.wfile.write((json.dumps(ev) + "\n").encode("utf-8"))
                            self.wfile.flush()
                        except OSError:
                            break
                    return
                self._send_json(404, {"error": "not_found"})

        self._srv = _ThreadedUnixHttpServer(str(self.sock_path), _Handler)
        os.chmod(self.sock_path, 0o600)
        self._thread = threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        with self._event_cond:
            self._event_cond.notify_all()
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


class _MockDialSockServer:
    """Minimal mock of Hogman's dial.sock forwarding bytes to local worker UDS sockets."""

    def __init__(self, sock_path: Path, peer_targets: dict[str, Path], caller_peer_id: str, group_id: str) -> None:
        self.sock_path = sock_path
        self.peer_targets = dict(peer_targets)
        self.caller_peer_id = caller_peer_id
        self.group_id = group_id
        self._srv: socketserver.ThreadingUnixStreamServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self.sock_path.exists():
            self.sock_path.unlink()
        dial = self

        class _DialServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True
            request_queue_size = 64

        class _Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                req_sock: socket.socket = self.request
                line = bytearray()
                while not line.endswith(b"\n"):
                    ch = req_sock.recv(1)
                    if not ch:
                        return
                    line.extend(ch)
                req = json.loads(line.decode("utf-8"))
                peer_id = str(req.get("peer_id", "")).lower()
                service = str(req.get("service", ""))
                target = dial.peer_targets.get(peer_id)
                if target is None:
                    req_sock.sendall(
                        (json.dumps({"ok": False, "code": "denied", "error": "unknown peer"}) + "\n").encode("utf-8")
                    )
                    return

                upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                upstream.settimeout(5.0)
                try:
                    upstream.connect(str(target))
                except OSError as exc:
                    req_sock.sendall(
                        (json.dumps({"ok": False, "code": "dial_failed", "error": str(exc)}) + "\n").encode("utf-8")
                    )
                    return

                req_sock.sendall((json.dumps({"ok": True, "peer_id": peer_id}) + "\n").encode("utf-8"))

                # Bridge HTTP/1.1 request, injecting verified X-Hogman-* headers like listen --http-identity.
                try:
                    req_sock.settimeout(5.0)
                    buf = bytearray()
                    while b"\r\n\r\n" not in buf:
                        chunk = req_sock.recv(4096)
                        if not chunk:
                            return
                        buf.extend(chunk)
                    sep = buf.index(b"\r\n\r\n")
                    head_lines = bytes(buf[:sep]).decode("iso-8859-1").split("\r\n")
                    rem = bytes(buf[sep + 4 :])
                    clean_lines = [head_lines[0]]
                    content_len = 0
                    for ln in head_lines[1:]:
                        if ":" not in ln:
                            continue
                        k, v = ln.split(":", 1)
                        kl = k.strip().lower()
                        if kl.startswith("x-hogman-"):
                            continue
                        if kl == "content-length":
                            content_len = int(v.strip())
                        clean_lines.append(ln)
                    clean_lines.extend(
                        [
                            f"X-Hogman-Peer-Id: {dial.caller_peer_id}",
                            f"X-Hogman-Group-Id: {dial.group_id}",
                            f"X-Hogman-Service: {service}",
                            "X-Hogman-Scope: root",
                        ]
                    )
                    body = bytearray(rem)
                    while len(body) < content_len:
                        chunk = req_sock.recv(min(65536, content_len - len(body)))
                        if not chunk:
                            break
                        body.extend(chunk)
                    upstream.sendall(("\r\n".join(clean_lines) + "\r\n\r\n").encode("iso-8859-1") + bytes(body))
                    while True:
                        chunk = upstream.recv(65536)
                        if not chunk:
                            break
                        req_sock.sendall(chunk)
                finally:
                    upstream.close()

        self._srv = _DialServer(str(self.sock_path), _Handler)
        os.chmod(self.sock_path, 0o600)
        self._thread = threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


class TestHogpool(unittest.TestCase):
    def setUp(self) -> None:
        # Keep paths short to stay well under macOS's 104-byte Unix socket sun_path limit.
        self._tmp = tempfile.TemporaryDirectory(prefix="hp_", dir="/tmp")
        self.root = Path(self._tmp.name)
        self.api_dir = self.root / "api"
        self.api_dir.mkdir(mode=0o700)
        self.pen = "demo-pen"
        self.peer_a = "a" * 64
        self.peer_b = "b" * 64
        self.router_peer = "c" * 64
        self.group_id = "d" * 64

        self.worker_a = MockComputeWorker(self.root / "wa" / "w.sock", "gpu-a", ["llama3-8b", "coder-32b"])
        self.worker_b = MockComputeWorker(self.root / "wb" / "w.sock", "gpu-b", ["llama3-8b", "vision-11b"])
        self.worker_a.start()
        self.worker_b.start()

        self.api_srv = _MockApiSockServer(self.api_dir / "api.sock", self.pen)
        self.api_srv.members = [
            {"peer_id": self.peer_a, "handle": "hosta", "device_name": "gpu-a", "is_host": True, "is_self": False},
            {"peer_id": self.peer_b, "handle": "hostb", "device_name": "gpu-b", "is_host": True, "is_self": False},
            {"peer_id": self.router_peer, "handle": "router", "device_name": "gw", "is_host": False, "is_self": True},
        ]
        self.api_srv.stream_services = [
            {"slug": "ollama", "host_peer_id": self.peer_a, "local_owned": False},
            {"slug": "ollama", "host_peer_id": self.peer_b, "local_owned": False},
        ]
        self.api_srv.start()

        self.dial_srv = _MockDialSockServer(
            self.api_dir / "dial.sock",
            {self.peer_a: self.worker_a.sock_path, self.peer_b: self.worker_b.sock_path},
            caller_peer_id=self.router_peer,
            group_id=self.group_id,
        )
        self.dial_srv.start()
        self.router: HogpoolRouter | None = None

    def tearDown(self) -> None:
        if self.router is not None:
            self.router.stop()
        self.dial_srv.stop()
        self.api_srv.stop()
        self.worker_a.stop()
        self.worker_b.stop()
        self._tmp.cleanup()

    def _http(self, port: int, method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
        try:
            headers = {"Host": "localhost", "Connection": "close"}
            raw = b""
            if body is not None:
                raw = json.dumps(body).encode("utf-8")
                headers["Content-Type"] = "application/json"
                headers["Content-Length"] = str(len(raw))
            conn.request(method, path, body=raw if body is not None else None, headers=headers)
            resp = conn.getresponse()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, hdrs, resp.read()
        finally:
            conn.close()

    def test_resolve_api_dir_precedence(self) -> None:
        explicit = Path("/tmp/explicit-api")
        self.assertEqual(resolve_api_dir(explicit), explicit)
        old_api = os.environ.get("HOGMAN_API_DIR")
        old_state = os.environ.get("HOGMAN_STATE_DIR")
        try:
            os.environ["HOGMAN_API_DIR"] = "/tmp/env-api"
            os.environ["HOGMAN_STATE_DIR"] = "/tmp/env-state"
            self.assertEqual(resolve_api_dir(None), Path("/tmp/env-api"))
            os.environ.pop("HOGMAN_API_DIR", None)
            self.assertEqual(resolve_api_dir(None), Path("/tmp/env-state/api"))
        finally:
            if old_api is None:
                os.environ.pop("HOGMAN_API_DIR", None)
            else:
                os.environ["HOGMAN_API_DIR"] = old_api
            if old_state is None:
                os.environ.pop("HOGMAN_STATE_DIR", None)
            else:
                os.environ["HOGMAN_STATE_DIR"] = old_state

    def test_dial_hogman_stream_preserves_coalesced_server_first_bytes(self) -> None:
        sock_path = self.root / "coalesce.sock"

        class _CoalesceHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                line = bytearray()
                while not line.endswith(b"\n"):
                    ch = self.request.recv(1)
                    if not ch:
                        return
                    line.extend(ch)
                # Send ack line AND immediate server-first banner in one single sendall().
                self.request.sendall(b'{"ok":true}\nSERVER_BANNER_1234\n')

        srv = socketserver.UnixStreamServer(str(sock_path), _CoalesceHandler)
        t = threading.Thread(target=srv.handle_request, daemon=True)
        t.start()
        try:
            s, resp = dial_hogman_stream(sock_path, self.pen, self.peer_a, "ollama")
            try:
                self.assertTrue(resp["ok"])
                banner = s.recv(64)
                self.assertEqual(banner, b"SERVER_BANNER_1234\n")
            finally:
                s.close()
        finally:
            t.join(timeout=2.0)
            srv.server_close()

    def test_model_affinity_sse_and_drain_failover(self) -> None:
        self.router = HogpoolRouter(
            api_dir=self.api_dir,
            pen=self.pen,
            service="ollama",
            listen_host="127.0.0.1",
            listen_port=0,
            probe_interval_s=10.0,
        )
        port = self.router.start()

        # 1. Status lists both discovered workers with their probed models.
        code, _, raw = self._http(port, "GET", "/pool/status")
        self.assertEqual(code, 200)
        snap = json.loads(raw.decode("utf-8"))
        self.assertEqual(len(snap["workers"]), 2)
        self.assertTrue(all(w["healthy"] for w in snap["workers"]))

        # 2. Model-affinity routing sends coder-32b to gpu-a and vision-11b to gpu-b.
        code, hdrs, raw = self._http(port, "POST", "/v1/chat/completions", {"model": "coder-32b", "stream": False})
        self.assertEqual(code, 200)
        data = json.loads(raw.decode("utf-8"))
        self.assertEqual(data["worker"], "gpu-a")
        self.assertEqual(data["caller"]["peer_id"], self.router_peer)
        self.assertEqual(hdrs.get("x-hogpool-worker"), self.peer_a[:12])

        code, _, raw = self._http(port, "POST", "/v1/chat/completions", {"model": "vision-11b", "stream": False})
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw.decode("utf-8"))["worker"], "gpu-b")

        # 3. SSE streaming forwards all chunks + [DONE].
        code, hdrs, raw = self._http(port, "POST", "/v1/chat/completions", {"model": "coder-32b", "stream": True})
        self.assertEqual(code, 200)
        self.assertIn("text/event-stream", hdrs.get("content-type", ""))
        self.assertIn(b"data: [DONE]", raw)
        self.assertIn(b"gpu-a", raw)

        # 4. Graceful 503 drain failover: drain gpu-a, verify shared model routes cleanly to gpu-b.
        self.worker_a.draining = True
        for _ in range(3):
            code, _, raw = self._http(port, "POST", "/v1/chat/completions", {"model": "llama3-8b", "stream": False})
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(raw.decode("utf-8"))["worker"], "gpu-b")

        # 5. Live eviction when peer_a loses is_host.
        self.api_srv.members[0]["is_host"] = False
        self.router.refresh_and_probe_once()
        snap2 = self.router.status_snapshot()
        self.assertEqual([w["peer_id"] for w in snap2["workers"]], [self.peer_b])

    def test_static_peer_discovery_without_advertised_stream_service(self) -> None:
        # Remove peer_b from advertised stream_services; confirm --static-peer still discovers it.
        self.api_srv.stream_services = [{"slug": "ollama", "host_peer_id": self.peer_a, "local_owned": False}]
        self.router = HogpoolRouter(
            api_dir=self.api_dir,
            pen=self.pen,
            service="ollama",
            listen_host="127.0.0.1",
            listen_port=0,
            static_peers=[self.peer_b],
            probe_interval_s=10.0,
        )
        port = self.router.start()
        code, _, raw = self._http(port, "POST", "/v1/chat/completions", {"model": "vision-11b", "stream": False})
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw.decode("utf-8"))["worker"], "gpu-b")
        workers = {w["peer_id"]: w for w in self.router.status_snapshot()["workers"]}
        self.assertEqual(workers[self.peer_b]["source"], "static")


if __name__ == "__main__":
    unittest.main()
