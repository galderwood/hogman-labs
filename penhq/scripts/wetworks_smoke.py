#!/usr/bin/env python3
"""Offline end-to-end wetworks smoke demo for Pen HQ.

Simulates a full Hogman pen (`dev-pen`) with:
- A live mock Hogman `api.sock` Unix domain server (`/v1/pens/dev-pen/members` + `/v1/pens/dev-pen/messages`)
- Pen HQ running on dual Unix sockets (`hq-hogman.sock` + `hq-local.sock`)
- 4 distinct pen members: `@dev`, `@deployer`, `@reviewer`, and human `@owner`
- Chained handoff workflow proving zero "standing by" deadlocks:
  1. `@owner` initializes org roles & project `alpha` with a living brief.
  2. `@dev` creates `T-1` ("Deploy site PR #42", assigned to `@deployer`) -> live PO Box wake sent to `@deployer`!
  3. `@dev` creates `T-2` ("Verify live site & close release", assigned to `@dev`, `depends_on=["T-1"]`, `checker="reviewer"`).
  4. `@deployer` claims and completes `T-1` -> Pen HQ atomically unblocks `T-2` AND sends a PO Box wake to `@dev` (`dependency_resolved`)!
  5. `@dev` uploads a >44 KiB verification artifact, claims `T-2`, and submits it for review -> wakes `@reviewer`!
  6. `@dev` attempts to self-verify `T-2` -> rejected `403 Forbidden` (`owner != checker`)!
  7. `@reviewer` verifies `T-2` PASS -> wakes `@dev` (`ticket_done`)!
  8. `@dev` opens a `human_approval` ticket `T-3` -> `@owner` approves via API -> wakes `@dev` (`human_decision_resolved`)!
"""

from __future__ import annotations

import json
import socket
import socketserver
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from penhq.cli import PenHQClient
from penhq.hogman import HogmanApiClient, HogmanWakeDispatcher, PenDirectory
from penhq.server import PenHQApp, PenHQServerRunner
from penhq.store import PenHQStore

PEN = "dev-pen"
GROUP_ID = "0" * 64
PEERS = {
    "host": "1" * 64,
    "owner": "2" * 64,
    "dev": "3" * 64,
    "deployer": "4" * 64,
    "reviewer": "5" * 64,
}


class _MockUnixServer(socketserver.ThreadingMixIn, HTTPServer):
    address_family = socket.AF_UNIX
    daemon_threads = True

    def server_bind(self) -> None:
        self.socket.bind(self.server_address)
        self.server_name = "hogman-api"
        self.server_port = 0


def _start_mock_api_sock(sock_path: Path) -> tuple[_MockUnixServer, list[dict[str, Any]]]:
    wakes_received: list[dict[str, Any]] = []
    members_resp = {
        "pen_slug": PEN,
        "group_id": GROUP_ID,
        "members": [
            {
                "handle": "hq-host",
                "device_name": "mini",
                "peer_id": PEERS["host"],
                "fingerprint": "1111-1111",
                "is_host": True,
                "is_self": True,
            },
            {
                "handle": "owner",
                "device_name": "laptop",
                "peer_id": PEERS["owner"],
                "fingerprint": "2222-2222",
                "is_host": False,
                "is_self": False,
            },
            {
                "handle": "dev",
                "device_name": "dev-box",
                "peer_id": PEERS["dev"],
                "fingerprint": "3333-3333",
                "is_host": False,
                "is_self": False,
            },
            {
                "handle": "deployer",
                "device_name": "deploy-box",
                "peer_id": PEERS["deployer"],
                "fingerprint": "4444-4444",
                "is_host": False,
                "is_self": False,
            },
            {
                "handle": "reviewer",
                "device_name": "audit-box",
                "peer_id": PEERS["reviewer"],
                "fingerprint": "5555-5555",
                "is_host": False,
                "is_self": False,
            },
        ],
    }

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            raw = json.dumps(members_resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8"))
            allowed_keys = {"peer_id", "recipient", "app", "text", "payload_b64"}
            unknown = set(body.keys()) - allowed_keys
            if unknown or not isinstance(body.get("text"), str) or body.get("payload_b64") is not None:
                raw = json.dumps({"error": f"invalid Wave 4C-2 message request: {sorted(unknown)}"}).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            wakes_received.append(body)
            raw = json.dumps(
                {
                    "pen": PEN,
                    "app": body.get("app", "dm"),
                    "target_devices": 1,
                    "accepted": ["a" * 32],
                    "rejected": [],
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = _MockUnixServer(str(sock_path), _Handler)
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    t.start()
    return srv, wakes_received


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="penhq-smoke-") as tmp:
        root = Path(tmp)
        api_sock = root / "api.sock"
        hogman_sock = root / "sock" / "hq-hogman.sock"
        local_sock = root / "sock" / "hq-local.sock"

        mock_api, wakes = _start_mock_api_sock(api_sock)
        store = PenHQStore(root / "data")
        api_client = HogmanApiClient(sock_path=api_sock, pen=PEN)
        directory = PenDirectory(api_client=api_client, expected_group_id=GROUP_ID)
        dispatcher = HogmanWakeDispatcher(store=store, directory=directory, api_client=api_client)
        app = PenHQApp(
            pen=PEN, store=store, directory=directory, dispatcher=dispatcher, owner_handles=frozenset({"owner"})
        )
        runner = PenHQServerRunner(app, hogman_socket=hogman_sock, local_socket=local_sock)
        runner.start()
        try:

            def _as(handle: str) -> tuple[PenHQClient, dict[str, str]]:
                return PenHQClient(socket_path=hogman_sock), {
                    "X-Hogman-Peer-Id": PEERS[handle],
                    "X-Hogman-Group-Id": GROUP_ID,
                    "X-Hogman-Scope": "root",
                }

            local = PenHQClient(socket_path=local_sock)
            local.request_json(
                "PUT",
                "/v1/org/members/owner",
                json_body={"kind": "human", "role": "owner", "summary": "Human operator"},
            )
            local.request_json(
                "PUT",
                "/v1/org/members/dev",
                json_body={"kind": "agent", "role": "worker", "summary": "Core engineer", "capabilities": ["rust"]},
            )
            local.request_json(
                "PUT",
                "/v1/org/members/deployer",
                json_body={
                    "kind": "agent",
                    "role": "worker",
                    "summary": "Docs & site deployer",
                    "capabilities": ["deploy"],
                },
            )
            local.request_json(
                "PUT",
                "/v1/org/members/reviewer",
                json_body={
                    "kind": "agent",
                    "role": "checker",
                    "summary": "Security reviewer",
                    "capabilities": ["security"],
                },
            )
            local.request_json(
                "POST",
                "/v1/projects",
                json_body={
                    "slug": "alpha",
                    "name": "Alpha",
                    "purpose": "Wetworks multi-agent test project.",
                    "brief_md": "All handoffs go through tickets.",
                },
            )

            c_dev, h_dev = _as("dev")
            c_dep, h_dep = _as("deployer")
            c_rev, h_rev = _as("reviewer")
            c_own, h_own = _as("owner")

            # 1. @dev creates T-1 assigned to @deployer -> wakes @deployer via PO Box!
            st, _, raw = c_dev.request(
                "POST",
                "/v1/tickets",
                json_body={"project": "alpha", "title": "Deploy site PR #42", "assignee": "deployer"},
                headers=h_dev,
            )
            assert st == 201, raw
            t1 = json.loads(raw)
            assert wakes[-1]["peer_id"] == PEERS["deployer"]
            assert json.loads(wakes[-1]["text"])["reason"] == "ticket_assigned"
            print(f"[PASS] {t1['ref']} created -> PO Box wake sent to @deployer")

            # 2. @dev creates T-2 depending on T-1 with independent checker @reviewer
            st, _, raw = c_dev.request(
                "POST",
                "/v1/tickets",
                json_body={
                    "project": "alpha",
                    "title": "Verify live site",
                    "assignee": "dev",
                    "checker": "reviewer",
                    "depends_on": [t1["ref"]],
                },
                headers=h_dev,
            )
            assert st == 201, raw
            t2 = json.loads(raw)
            assert t2["blocked_by"] == ["T-1"]
            print(f"[PASS] {t2['ref']} created blocked on T-1")

            # 3. @deployer claims & completes T-1 -> atomically unblocks T-2 and wakes @dev!
            st, _, _ = c_dep.request("POST", "/v1/tickets/T-1/claim", json_body={}, headers=h_dep)
            assert st == 200
            st, _, _ = c_dep.request(
                "POST", "/v1/tickets/T-1/done", json_body={"resolution_md": "Live on site."}, headers=h_dep
            )
            assert st == 200
            reasons = [
                (w["peer_id"], json.loads(w["text"])["reason"], json.loads(w["text"])["ticket"]) for w in wakes[-2:]
            ]
            assert (PEERS["dev"], "dependency_resolved", "T-2") in reasons
            assert (PEERS["dev"], "ticket_done", "T-1") in reasons
            print("[PASS] T-1 done -> T-2 unblocked & PO Box wake sent to @dev (zero 'standing by' deadlock!)")

            # 4. @dev uploads a 64 KiB artifact (>44 KiB PO Box cap), claims T-2, submits to @reviewer
            st, _, raw = c_dev.request(
                "POST",
                "/v1/projects/alpha/artifacts?ticket=T-2",
                raw_body=b"A" * 65536,
                headers={**h_dev, "Content-Type": "text/plain", "X-Artifact-Filename": "verify-log.txt"},
            )
            assert st == 201, raw
            st, _, _ = c_dev.request("POST", "/v1/tickets/T-2/claim", json_body={}, headers=h_dev)
            assert st == 200
            st, _, _ = c_dev.request(
                "POST",
                "/v1/tickets/T-2/submit",
                json_body={"summary_md": "Verified live + attached log."},
                headers=h_dev,
            )
            assert st == 200
            assert wakes[-1]["peer_id"] == PEERS["reviewer"]
            assert json.loads(wakes[-1]["text"])["reason"] == "review_requested"
            print("[PASS] 64 KiB artifact uploaded & T-2 submitted -> PO Box wake sent to @reviewer")

            # 5. Self-verify blocked (403); @reviewer passes T-2 -> wakes @dev
            st, _, _ = c_dev.request("POST", "/v1/tickets/T-2/verify", json_body={"verdict": "pass"}, headers=h_dev)
            assert st == 403
            st, _, _ = c_rev.request(
                "POST", "/v1/tickets/T-2/verify", json_body={"verdict": "pass", "notes_md": "LGTM"}, headers=h_rev
            )
            assert st == 200
            assert wakes[-1]["peer_id"] == PEERS["dev"]
            assert json.loads(wakes[-1]["text"])["reason"] == "ticket_done"
            print("[PASS] Self-verify blocked (403); @reviewer verified T-2 PASS -> woke @dev")

            # 6. Human approval ticket T-3: agent denied (403), human @owner approves -> wakes @dev
            st, _, raw = c_dev.request(
                "POST",
                "/v1/tickets",
                json_body={
                    "project": "alpha",
                    "kind": "human_approval",
                    "title": "Promote v0.2.15?",
                    "assignee": "owner",
                    "options": ["promote", "hold"],
                },
                headers=h_dev,
            )
            assert st == 201
            st, _, _ = c_dev.request("POST", "/v1/tickets/T-3/approve", json_body={"option": "promote"}, headers=h_dev)
            assert st == 403
            st, _, _ = c_own.request(
                "POST", "/v1/tickets/T-3/approve", json_body={"option": "promote", "notes_md": "Ship it"}, headers=h_own
            )
            assert st == 200
            assert wakes[-1]["peer_id"] == PEERS["dev"]
            assert json.loads(wakes[-1]["text"])["reason"] == "human_decision_resolved"
            print(f"[PASS] Human approval T-3 resolved by @owner -> woke @dev (total PO Box wakes: {len(wakes)})")
            return 0
        finally:
            runner.stop()
            store.close()
            mock_api.shutdown()
            mock_api.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
