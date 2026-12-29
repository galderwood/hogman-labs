#!/usr/bin/env python3
"""Mock Ollama/OpenAI-compatible compute worker behind `hogman listen --http-identity`.

Listens on an owner-only `0600` Unix domain socket inside a `0700` directory and verifies
Hogman's injected `X-Hogman-Peer-Id`, `X-Hogman-Group-Id`, and `X-Hogman-Service` headers.
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import signal
import socketserver
import sys
import threading
import time
from pathlib import Path
from typing import Any


class _ThreadedUnixHttpServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 64


class MockComputeWorker:
    def __init__(self, sock_path: Path, name: str, models: list[str]) -> None:
        self.sock_path = sock_path
        self.name = name
        self.models = list(models)
        self.draining = False
        self.request_count = 0
        self.seen_peers: set[str] = set()
        self._lock = threading.Lock()
        self._srv: _ThreadedUnixHttpServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self.sock_path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.sock_path.parent, 0o700)
        if self.sock_path.exists():
            self.sock_path.unlink()
        worker = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _identity(self) -> dict[str, str]:
                return {
                    "peer_id": self.headers.get("X-Hogman-Peer-Id", ""),
                    "group_id": self.headers.get("X-Hogman-Group-Id", ""),
                    "service": self.headers.get("X-Hogman-Service", ""),
                    "scope": self.headers.get("X-Hogman-Scope", ""),
                    "spoof_header": self.headers.get("X-Hogman-Spoof", ""),
                }

            def _send_json(self, code: int, obj: dict[str, Any]) -> None:
                body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass

            def do_GET(self) -> None:  # noqa: N802
                ident = self._identity()
                if worker.draining and self.path in ("/health", "/api/tags"):
                    self._send_json(503, {"status": "draining", "worker": worker.name})
                    return
                if self.path == "/health":
                    self._send_json(
                        200,
                        {
                            "status": "ok",
                            "worker": worker.name,
                            "models": worker.models,
                            "draining": worker.draining,
                            "caller": ident,
                        },
                    )
                    return
                if self.path == "/api/tags":
                    self._send_json(
                        200,
                        {
                            "worker": worker.name,
                            "models": [{"name": m} for m in worker.models],
                            "caller_peer_id": ident["peer_id"],
                        },
                    )
                    return
                self._send_json(404, {"error": "not found", "path": self.path})

            def do_POST(self) -> None:  # noqa: N802
                cl = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(cl) if cl > 0 else b"{}"
                try:
                    payload = json.loads(raw.decode("utf-8")) if raw else {}
                except json.JSONDecodeError:
                    self._send_json(400, {"error": "invalid json"})
                    return

                if self.path == "/admin/drain":
                    worker.draining = bool(payload.get("drain", True))
                    self._send_json(200, {"worker": worker.name, "draining": worker.draining})
                    return

                if worker.draining:
                    self._send_json(503, {"error": "worker draining", "worker": worker.name})
                    return

                ident = self._identity()
                with worker._lock:
                    worker.request_count += 1
                    if ident["peer_id"]:
                        worker.seen_peers.add(ident["peer_id"])

                model = str(payload.get("model") or (worker.models[0] if worker.models else "default"))
                if worker.models and model not in worker.models:
                    self._send_json(404, {"error": f"model '{model}' not loaded on {worker.name}"})
                    return

                delay_ms = int(payload.get("delay_ms") or 0)
                if delay_ms > 0:
                    time.sleep(min(delay_ms, 5000) / 1000.0)

                if payload.get("stream"):
                    chunks = int(payload.get("chunks") or 6)
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    try:
                        for idx in range(chunks):
                            ev = {
                                "worker": worker.name,
                                "model": model,
                                "chunk": idx,
                                "delta": f"tok-{idx}",
                                "caller_peer_id": ident["peer_id"],
                            }
                            self.wfile.write(f"data: {json.dumps(ev, separators=(',', ':'))}\n\n".encode("utf-8"))
                            self.wfile.flush()
                            time.sleep(0.02)
                        self.wfile.write(b"data: [DONE]\n\n")
                        self.wfile.flush()
                    except OSError:
                        pass
                    return

                self._send_json(
                    200,
                    {
                        "worker": worker.name,
                        "model": model,
                        "output": f"reply from {worker.name} ({model})",
                        "caller": ident,
                    },
                )

        self._srv = _ThreadedUnixHttpServer(str(self.sock_path), _Handler)
        os.chmod(self.sock_path, 0o600)
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a mock compute worker on a Unix socket.")
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--models", required=True, help="Comma-separated model list")
    args = parser.parse_args()
    models = [m.strip() for m in args.models.split(",") if m.strip()]
    w = MockComputeWorker(args.socket, args.name, models)
    w.start()
    stop_ev = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop_ev.set())
    signal.signal(signal.SIGTERM, lambda *_: stop_ev.set())
    print(json.dumps({"ready": True, "worker": args.name, "socket": str(args.socket), "models": models}), flush=True)
    stop_ev.wait()
    w.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
