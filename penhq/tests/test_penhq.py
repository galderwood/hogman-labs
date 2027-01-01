from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import socket
import socketserver
import stat
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

from penhq.cli import PenHQClient
from penhq.hogman import (
    HogmanApiClient,
    HogmanWakeDispatcher,
    PenDirectory,
    parse_hogman_wake_line,
    resolve_hogman_bin,
)
from penhq.server import PenHQApp, PenHQServerRunner
from penhq.store import (
    ConflictError,
    ForbiddenError,
    PenHQStore,
    ValidationError,
    WakeIntent,
)
from penhq.watcher import HogmanWakeWatcher, WatchConfig, handle_wake_line

PEN = "lab-pen"
GROUP_ID = "0" * 64
HOST_PEER = "1" * 64
OWNER_PEER = "2" * 64
DEV_PEER = "3" * 64
DEPLOY_PEER = "4" * 64
REVIEW_PEER = "5" * 64
ROGUE_PEER = "9" * 64
MSG_1 = "a" * 32
MSG_2 = "b" * 32


class _MockUnixServer(socketserver.ThreadingMixIn, HTTPServer):
    address_family = socket.AF_UNIX
    daemon_threads = True

    def server_bind(self) -> None:
        self.socket.bind(self.server_address)
        self.server_name = "hogman-api"
        self.server_port = 0


def _start_mock_api_sock(sock_path: Path) -> tuple[_MockUnixServer, list[dict[str, Any]], dict[str, Any]]:
    sent_wakes: list[dict[str, Any]] = []
    state: dict[str, Any] = {
        "members": [
            {
                "handle": "hq-host",
                "device_name": "host",
                "peer_id": HOST_PEER,
                "fingerprint": "1111-1111",
                "is_host": True,
                "is_self": True,
            },
            {
                "handle": "alice",
                "device_name": "laptop",
                "peer_id": OWNER_PEER,
                "fingerprint": "2222-2222",
                "is_host": False,
                "is_self": False,
            },
            {
                "handle": "dev",
                "device_name": "dev-box",
                "peer_id": DEV_PEER,
                "fingerprint": "3333-3333",
                "is_host": False,
                "is_self": False,
            },
            {
                "handle": "deployer",
                "device_name": "dep-box",
                "peer_id": DEPLOY_PEER,
                "fingerprint": "4444-4444",
                "is_host": False,
                "is_self": False,
            },
            {
                "handle": "reviewer",
                "device_name": "rev-box",
                "peer_id": REVIEW_PEER,
                "fingerprint": "5555-5555",
                "is_host": False,
                "is_self": False,
            },
        ],
        "reject_next": False,
    }

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            raw = json.dumps({"pen_slug": PEN, "group_id": GROUP_ID, "members": state["members"]}).encode("utf-8")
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
            has_text = body.get("text") is not None
            has_b64 = body.get("payload_b64") is not None
            if unknown or (has_text == has_b64) or (has_text and not isinstance(body["text"], str)):
                err = json.dumps({"error": f"invalid Wave 4C-2 message request: unknown={sorted(unknown)}"}).encode(
                    "utf-8"
                )
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err)))
                self.end_headers()
                self.wfile.write(err)
                return
            sent_wakes.append(body)
            if state["reject_next"]:
                state["reject_next"] = False
                resp = {
                    "pen": PEN,
                    "app": body.get("app", "dm"),
                    "target_devices": 1,
                    "accepted": [],
                    "rejected": [{"reason": "unknown_peer"}],
                }
            else:
                resp = {
                    "pen": PEN,
                    "app": body.get("app", "dm"),
                    "target_devices": 1,
                    "accepted": [MSG_1],
                    "rejected": [],
                }
            raw = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = _MockUnixServer(str(sock_path), _Handler)
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    t.start()
    return srv, sent_wakes, state


class TestPenHQStore(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="penhq-store-test-")
        self.store = PenHQStore(Path(self._tmp.name))
        self.store.upsert_org_member(handle="alice", kind="human", role="owner", summary="Human operator")
        self.store.upsert_org_member(handle="dev", kind="agent", role="worker", summary="Engineer")
        self.store.upsert_org_member(handle="deployer", kind="agent", role="worker", summary="Deployer")
        self.store.upsert_org_member(handle="reviewer", kind="agent", role="checker", summary="Security auditor")
        self.store.create_project(slug="core", name="Core", purpose="Primary project", actor="alice")

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_ticket_cas_owner_neq_checker_and_review_lifecycle(self) -> None:
        # Assignee is always required
        with self.assertRaises(ValidationError):
            self.store.create_ticket(
                project_slug="core",
                title="Orphan ticket",
                actor="dev",
                actor_peer_id=DEV_PEER,
            )

        t1, w1 = self.store.create_ticket(
            project_slug="core",
            title="Deploy site",
            actor="dev",
            actor_peer_id=DEV_PEER,
            assignee="deployer",
        )
        self.assertEqual(t1["ref"], "T-1")
        self.assertEqual(t1["status"], "open")
        self.assertEqual(len(w1), 1)
        self.assertEqual(w1[0].target_handle, "deployer")
        self.assertEqual(w1[0].reason, "ticket_assigned")

        t2, w2 = self.store.create_ticket(
            project_slug="core",
            title="Verify live site",
            actor="dev",
            actor_peer_id=DEV_PEER,
            assignee="dev",
            checker="reviewer",
        )
        self.assertEqual(w2, [])

        # Optimistic CAS mismatch returns ConflictError with current ticket
        with self.assertRaises(ConflictError) as ctx:
            self.store.claim_ticket(ref="T-1", actor="deployer", actor_peer_id=DEPLOY_PEER, expected_version=99)
        self.assertIsNotNone(ctx.exception.current)
        self.assertEqual(ctx.exception.current["version"], 1)

        # Claim T-1 (-> in_progress) and verify double-claim by another agent fails with 409
        claimed, _ = self.store.claim_ticket(ref="T-1", actor="deployer", actor_peer_id=DEPLOY_PEER, expected_version=1)
        self.assertEqual(claimed["status"], "in_progress")
        with self.assertRaises(ConflictError):
            self.store.claim_ticket(ref="T-1", actor="dev", actor_peer_id=DEV_PEER)

        # Reassigning an in_progress ticket to someone else resets status -> open and clears claimed_by
        reassigned, r_wakes = self.store.assign_ticket(
            ref="T-1", actor="alice", actor_peer_id=OWNER_PEER, assignee="dev", reason="Handoff"
        )
        self.assertEqual(reassigned["status"], "open")
        self.assertIsNone(reassigned["claimed_by"])
        self.assertEqual(reassigned["assignee"], "dev")
        self.assertEqual([(w.target_handle, w.reason) for w in r_wakes], [("dev", "ticket_assigned")])

        # Completing T-1 directly (no checker) succeeds and wakes requester when actor != requester
        self.store.assign_ticket(ref="T-1", actor="alice", actor_peer_id=OWNER_PEER, assignee="deployer")
        done_t1, done_wakes = self.store.complete_ticket(ref="T-1", actor="deployer", actor_peer_id=DEPLOY_PEER)
        self.assertEqual(done_t1["status"], "done")
        self.assertIn(("dev", "ticket_done", "T-1"), {(w.target_handle, w.reason, w.ticket_ref) for w in done_wakes})

        # Dev cannot self-close T-2 when designated checker is set (403 Forbidden)
        with self.assertRaises(ForbiddenError):
            self.store.complete_ticket(ref="T-2", actor="dev", actor_peer_id=DEV_PEER)

        # Checker cannot claim T-2
        with self.assertRaises(ForbiddenError):
            self.store.claim_ticket(ref="T-2", actor="reviewer", actor_peer_id=REVIEW_PEER)

        # Dev claims T-2; empty/whitespace summary_md on /submit fails closed (400 ValidationError)
        self.store.claim_ticket(ref="T-2", actor="dev", actor_peer_id=DEV_PEER)
        with self.assertRaises(ValidationError):
            self.store.submit_for_review(ref="T-2", actor="dev", actor_peer_id=DEV_PEER, summary_md="")
        with self.assertRaises(ValidationError):
            self.store.submit_for_review(ref="T-2", actor="dev", actor_peer_id=DEV_PEER, summary_md="   ")

        # Valid non-empty summary_md submits T-2 -> wakes reviewer; cannot re-claim or re-submit while in_review
        sub_t2, sub_wakes = self.store.submit_for_review(
            ref="T-2", actor="dev", actor_peer_id=DEV_PEER, summary_md="Verified live endpoint."
        )
        self.assertEqual(sub_t2["status"], "in_review")
        self.assertEqual([(w.target_handle, w.reason) for w in sub_wakes], [("reviewer", "review_requested")])
        with self.assertRaises(ConflictError):
            self.store.claim_ticket(ref="T-2", actor="deployer", actor_peer_id=DEPLOY_PEER)
        with self.assertRaises(ConflictError):
            self.store.submit_for_review(ref="T-2", actor="dev", actor_peer_id=DEV_PEER, summary_md="Duplicate")

        # Self-verify forbidden by handle AND by same peer_id!
        with self.assertRaises(ForbiddenError):
            self.store.verify_ticket(ref="T-2", actor="dev", actor_peer_id=DEV_PEER, verdict="pass")
        with self.assertRaises(ForbiddenError):
            self.store.verify_ticket(ref="T-2", actor="reviewer", actor_peer_id=DEV_PEER, verdict="pass")

        # Independent reviewer rejects -> returns to open and wakes dev
        rej_t2, rej_wakes = self.store.verify_ticket(
            ref="T-2", actor="reviewer", actor_peer_id=REVIEW_PEER, verdict="reject", notes_md="Fix link"
        )
        self.assertEqual(rej_t2["status"], "open")
        self.assertEqual(
            rej_t2["events"][-1]["meta"],
            {"verdict": "reject", "previous_status": "in_review", "status": "open"},
        )
        self.assertEqual([(w.target_handle, w.reason) for w in rej_wakes], [("dev", "review_rejected")])

        # Re-submit and pass
        self.store.submit_for_review(ref="T-2", actor="dev", actor_peer_id=DEV_PEER, summary_md="Fixed broken link.")
        pass_t2, pass_wakes = self.store.verify_ticket(
            ref="T-2", actor="reviewer", actor_peer_id=REVIEW_PEER, verdict="pass", notes_md="Clean"
        )
        self.assertEqual(pass_t2["status"], "done")
        self.assertEqual(
            pass_t2["events"][-1]["meta"],
            {"verdict": "pass", "previous_status": "in_review", "status": "done"},
        )
        self.assertIn(("dev", "ticket_done"), {(w.target_handle, w.reason) for w in pass_wakes})

    def test_sticky_inbox_decisions_brief_and_search(self) -> None:
        # Sticky inbox vs log ack: log mention disappears on ack, assigned ticket stays!
        self.store.create_ticket(
            project_slug="core",
            title="Sticky task for deployer",
            actor="dev",
            actor_peer_id=DEV_PEER,
            assignee="deployer",
            checker="reviewer",
        )
        self.store.post_log_entry(
            project_slug="core",
            actor="dev",
            body_md="Note for deployer about deployment checklist",
            to=["deployer"],
        )
        before = self.store.get_inbox(handle="deployer")
        self.assertEqual(before["counts"]["assigned"], 1)
        self.assertEqual(before["counts"]["unread_mentions"], 1)

        self.store.ack_log(handle="deployer", project_slug="core", read_seq=1)
        after = self.store.get_inbox(handle="deployer")
        self.assertEqual(after["counts"]["unread_mentions"], 0)
        self.assertEqual(after["counts"]["assigned"], 1)  # Sticky!

        # Mutable project brief updates cleanly without version/ETag ceremony
        updated = self.store.update_project_brief(slug="core", actor="alice", brief_md="Updated living brief")
        self.assertEqual(updated["brief_md"], "Updated living brief")
        brief = self.store.get_project_brief("core", caller_handle="deployer")
        self.assertNotIn("etag", brief)
        self.assertEqual(len(brief["caller_summary"]["assigned_to_you"]), 1)

        # Decisions & supersede + FTS5 search
        d1 = self.store.create_decision(
            project_slug="core", title="Use SQLite WAL", rationale_md="Single file ACID.", actor="alice"
        )
        d2 = self.store.create_decision(
            project_slug="core",
            title="Use SQLite WAL with FTS5",
            rationale_md="Add full-text search across tickets and logs.",
            actor="alice",
            supersedes_ref=d1["ref"],
        )
        self.assertEqual(d2["ref"], "D-2")
        active = self.store.list_decisions(project_slug="core")
        self.assertEqual([d["ref"] for d in active], ["D-2"])
        hits = self.store.search("checklist")
        self.assertTrue(any(h["entity_type"] == "log" for h in hits))


class TestPenHQDualSocketServerAndWakes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="penhq-srv-test-")
        root = Path(self._tmp.name)
        self.api_sock = root / "api.sock"
        self.hogman_sock = root / "sock" / "hq-hogman.sock"
        self.local_sock = root / "sock" / "hq-local.sock"

        self.mock_api, self.sent_wakes, self.api_state = _start_mock_api_sock(self.api_sock)
        self.store = PenHQStore(root / "data")
        api_client = HogmanApiClient(sock_path=self.api_sock, pen=PEN)
        self.directory = PenDirectory(api_client=api_client, expected_group_id=GROUP_ID)
        self.dispatcher = HogmanWakeDispatcher(store=self.store, directory=self.directory, api_client=api_client)
        self.app = PenHQApp(
            pen=PEN,
            store=self.store,
            directory=self.directory,
            dispatcher=self.dispatcher,
            owner_handles=frozenset({"alice"}),
        )
        self.runner = PenHQServerRunner(
            self.app,
            hogman_socket=self.hogman_sock,
            local_socket=self.local_sock,
            listen_tcp=("127.0.0.1", 0),
            trust_loopback_identity_headers=True,
        )
        self.bound = self.runner.start()
        self.tcp_url = f"http://{self.bound['tcp']}"

    def tearDown(self) -> None:
        self.runner.stop()
        self.store.close()
        self.mock_api.shutdown()
        self.mock_api.server_close()
        self._tmp.cleanup()

    def test_identity_security_boundaries_dual_socket_and_xss(self) -> None:
        # 0. Loopback TCP --listen MUST fail closed without explicit opt-in and reject 'localhost' / non-loopback!
        with self.assertRaises(ValueError):
            PenHQServerRunner(self.app, listen_tcp=("127.0.0.1", 0))
        with self.assertRaises(ValueError):
            PenHQServerRunner(self.app, listen_tcp=("localhost", 0), trust_loopback_identity_headers=True)
        with self.assertRaises(ValueError):
            PenHQServerRunner(self.app, listen_tcp=("0.0.0.0", 0), trust_loopback_identity_headers=True)

        hog = PenHQClient(socket_path=self.hogman_sock)
        loc = PenHQClient(socket_path=self.local_sock)

        # 1. Missing or invalid X-Hogman-Peer-Id -> 401
        st, _, _ = hog.request("GET", "/v1/whoami")
        self.assertEqual(st, 401)
        st, _, _ = hog.request("GET", "/v1/whoami", headers={"X-Hogman-Peer-Id": "not-hex"})
        self.assertEqual(st, 401)

        # 2. Unknown / revoked peer -> 403
        st, _, _ = hog.request("GET", "/v1/whoami", headers={"X-Hogman-Peer-Id": ROGUE_PEER})
        self.assertEqual(st, 403)

        # 3. Wrong X-Hogman-Group-Id -> 403
        st, _, _ = hog.request(
            "GET",
            "/v1/whoami",
            headers={"X-Hogman-Peer-Id": DEV_PEER, "X-Hogman-Group-Id": "f" * 64},
        )
        self.assertEqual(st, 403)

        # 4. Valid Hogman peer resolves live from api.sock /members
        st, _, raw = hog.request(
            "GET",
            "/v1/whoami",
            headers={"X-Hogman-Peer-Id": DEV_PEER, "X-Hogman-Group-Id": GROUP_ID},
        )
        self.assertEqual(st, 200)
        who = json.loads(raw)
        self.assertEqual(who["handle"], "dev")
        self.assertFalse(who["is_human_or_owner"])

        # 5. Forged X-Hogman-Handle for an unknown peer OR mismatched handle for a real peer MUST fail closed (403)!
        st, _, _ = hog.request(
            "GET",
            "/v1/whoami",
            headers={"X-Hogman-Peer-Id": ROGUE_PEER, "X-Hogman-Handle": "alice"},
        )
        self.assertEqual(st, 403)
        st, _, _ = hog.request(
            "GET",
            "/v1/whoami",
            headers={"X-Hogman-Peer-Id": DEV_PEER, "X-Hogman-Handle": "alice"},
        )
        self.assertEqual(st, 403)

        # Hogman v0.2.15+ header-direct mode: valid active peer + matching handle + member_id -> 200.
        st, _, raw = hog.request(
            "GET",
            "/v1/whoami",
            headers={
                "X-Hogman-Peer-Id": DEV_PEER,
                "X-Hogman-Handle": "dev",
                "X-Hogman-Member-Id": "a" * 32,
            },
        )
        self.assertEqual(st, 200)
        who_v15 = json.loads(raw)
        self.assertEqual(who_v15["handle"], "dev")
        self.assertEqual(who_v15["member_id"], "a" * 32)

        # 6. Local socket unconditionally ignores spoofed X-Hogman-* headers!
        st, _, raw = loc.request(
            "GET",
            "/v1/whoami",
            headers={"X-Hogman-Peer-Id": DEV_PEER, "X-Hogman-Handle": "spoofed"},
        )
        self.assertEqual(st, 200)
        loc_who = json.loads(raw)
        self.assertTrue(loc_who["is_local_admin"])
        self.assertEqual(loc_who["handle"], "admin")

        # 7. Non-owner agent cannot elevate own role or edit another member's org entry (403)
        st, _, _ = hog.request(
            "PUT",
            "/v1/org/members/dev",
            json_body={"role": "owner"},
            headers={"X-Hogman-Peer-Id": DEV_PEER},
        )
        self.assertEqual(st, 403)
        st, _, _ = hog.request(
            "PUT",
            "/v1/org/members/deployer",
            json_body={"summary": "hijacked"},
            headers={"X-Hogman-Peer-Id": DEV_PEER},
        )
        self.assertEqual(st, 403)

        # 8. Web UI escapes HTML properly (zero raw <script>) and serves strict CSP + read-only pages
        loc.request_json("POST", "/v1/projects", json_body={"slug": "web", "name": "Web", "purpose": "UI test"})
        st, _, _ = hog.request(
            "POST",
            "/v1/tickets",
            json_body={
                "project": "web",
                "title": '<script>alert("xss")</script>',
                "assignee": "alice",
            },
            headers={"X-Hogman-Peer-Id": DEV_PEER},
        )
        self.assertEqual(st, 201)
        self.assertEqual(self.sent_wakes[-1]["peer_id"], OWNER_PEER)

        tcp_client = PenHQClient(url=self.tcp_url)
        for ui_path in ("/", "/org", "/projects/web", "/tickets/T-1", "/search?q=xss"):
            st, hdrs, html_raw = tcp_client.request("GET", ui_path, headers={"X-Hogman-Peer-Id": OWNER_PEER})
            self.assertEqual(st, 200, ui_path)
            html_str = html_raw.decode("utf-8")
            self.assertNotIn("<script>alert", html_str)
            self.assertIn("frame-ancestors 'none'", hdrs.get("content-security-policy", ""))
        st, _, dash_raw = tcp_client.request("GET", "/", headers={"X-Hogman-Peer-Id": OWNER_PEER})
        self.assertIn("&lt;script&gt;alert", dash_raw.decode("utf-8"))

        # Trimmed endpoints return 404 cleanly
        for method, removed_path in (
            ("POST", "/v1/me/dnd"),
            ("POST", "/v1/projects/web/artifacts"),
            ("GET", "/v1/artifacts/deadbeef"),
            ("POST", "/v1/tickets/T-1/heartbeat"),
            ("POST", "/v1/tickets/T-1/release"),
            ("POST", "/v1/tickets/T-1/escalate"),
            ("POST", "/v1/tickets/T-1/approve"),
            ("POST", "/ui/tickets/T-1/approve"),
        ):
            st, _, _ = hog.request(
                method,
                removed_path,
                json_body=({} if method == "POST" else None),
                headers={"X-Hogman-Peer-Id": OWNER_PEER},
            )
            self.assertEqual(st, 404, f"{method} {removed_path} should be removed (404)")

    def test_self_peer_is_skipped_on_wake(self) -> None:
        loc = PenHQClient(socket_path=self.local_sock)
        hog = PenHQClient(socket_path=self.hogman_sock)
        loc.request_json("POST", "/v1/projects", json_body={"slug": "ops", "name": "Ops", "purpose": "Ops"})

        before_cnt = len(self.sent_wakes)
        st, _, raw = hog.request(
            "POST",
            "/v1/tickets",
            json_body={"project": "ops", "title": "Local host chore", "assignee": "hq-host"},
            headers={"X-Hogman-Peer-Id": DEV_PEER},
        )
        self.assertEqual(st, 201)
        self.assertEqual(len(self.sent_wakes), before_cnt)
        self.assertEqual(json.loads(raw)["wakes"][0]["status"], "self_peer_skipped")

    def test_cli_end_to_end_over_local_socket(self) -> None:
        from penhq import cli as penhq_cli

        def _run(*args: str) -> Any:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = penhq_cli.main(["--socket", str(self.local_sock), *args])
            self.assertEqual(rc, 0, buf.getvalue())
            return json.loads(buf.getvalue())

        who = _run("whoami")
        self.assertTrue(who["is_local_admin"])
        _run("org", "set", "dev", "--kind", "agent", "--role", "worker", "--summary", "Builder", "--capability", "rust")
        _run("project", "create", "demo", "--name", "Demo", "--purpose", "CLI smoke test", "--brief", "Initial brief")
        tk = _run("ticket", "create", "demo", "Ship feature", "--to", "dev", "--checker", "reviewer")
        self.assertEqual(tk["ref"], "T-1")
        _run("decision", "create", "demo", "Adopt Pen HQ", "-m", "Zero passwords or bearer tokens", "--ticket", "T-1")
        _run("log", "post", "demo", "-m", "First milestone reached", "--ticket", "T-1")
        hits = _run("search", "milestone")
        self.assertTrue(any(r["entity_type"] == "log" for r in hits["results"]))
        brief = _run("project", "brief", "demo")
        self.assertEqual(brief["project"]["slug"], "demo")
        self.assertEqual(len(brief["open_tickets"]), 1)
        self.assertEqual(len(brief["active_decisions"]), 1)
        wakes = _run("wakes")
        self.assertTrue(len(wakes["wakes"]) >= 1)

    def test_api_discovery_and_http_ticket_guards(self) -> None:
        hog = PenHQClient(socket_path=self.hogman_sock)
        loc = PenHQClient(socket_path=self.local_sock)

        # GET /v1 (and /v1/, /v1/help) require auth (401 without peer) and return compact index when authenticated
        st, _, _ = hog.request("GET", "/v1")
        self.assertEqual(st, 401)
        for discovery_path in ("/v1", "/v1/", "/v1/help"):
            st, _, raw = hog.request("GET", discovery_path, headers={"X-Hogman-Peer-Id": DEV_PEER})
            self.assertEqual(st, 200, discovery_path)
            idx = json.loads(raw)
            self.assertEqual(idx["service"], "penhq")
            self.assertEqual(idx["pen"], PEN)
            self.assertEqual(idx["caller"]["handle"], "dev")
            self.assertEqual(idx["enums"]["verdicts"], ["pass", "reject"])
            self.assertEqual(
                idx["enums"]["ticket_statuses"], ["canceled", "done", "in_progress", "in_review", "open"]
            )
            self.assertEqual(idx["rules"]["verify_transitions"], {"pass": "done", "reject": "open"})
            route_pairs = {(r["method"], r["path"]) for r in idx["routes"]}
            self.assertIn(("POST", "/v1/tickets/{ref}/verify"), route_pairs)
            self.assertIn(("POST", "/v1/tickets/{ref}/submit"), route_pairs)
            self.assertIn(("GET", "/v1"), route_pairs)
            self.assertNotIn(("POST", "/v1/me/dnd"), route_pairs)
            self.assertNotIn(("POST", "/v1/tickets/{ref}/escalate"), route_pairs)
            inbox_route = next(r for r in idx["routes"] if r["method"] == "GET" and r["path"] == "/v1/inbox")
            self.assertIn("assigned_tickets", inbox_route["response_fields"])
            self.assertIn("review_requests", inbox_route["response_fields"])

        # UTF-8 BOM (Windows PowerShell 5.1 Set-Content -Encoding UTF8) is accepted cleanly;
        # malformed JSON reports exact line/column; invalid UTF-8 fails cleanly with 400.
        bom_payload = b'\xef\xbb\xbf{"slug":"bomproj","name":"BOM","purpose":"PowerShell 5.1 compat"}'
        st, _, raw = loc.request(
            "POST",
            "/v1/projects",
            raw_body=bom_payload,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st, 201, raw)
        self.assertEqual(json.loads(raw)["slug"], "bomproj")

        bad_json = b'{\n  "slug": "bad",\n  "name": \n}'
        st, _, raw = loc.request(
            "POST",
            "/v1/projects",
            raw_body=bad_json,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st, 400)
        err_msg = json.loads(raw)["error"]["message"]
        self.assertIn("line 4", err_msg)
        self.assertIn("column 1", err_msg)

        st, _, raw = loc.request(
            "POST",
            "/v1/projects",
            raw_body=b"\xff\xfe",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st, 400)
        self.assertIn("UTF-8", json.loads(raw)["error"]["message"])

        # Ticket HTTP workflow: assignee required, claim -> in_progress, empty summary_md 400, verify reject echo
        loc.request_json("POST", "/v1/projects", json_body={"slug": "api", "name": "API", "purpose": "Guard test"})
        st, _, raw = hog.request(
            "POST",
            "/v1/tickets",
            json_body={"project": "api", "title": "Orphan"},
            headers={"X-Hogman-Peer-Id": DEV_PEER},
        )
        self.assertEqual(st, 400, f"Ticket without assignee must be rejected: {raw}")

        st, _, _ = hog.request(
            "POST",
            "/v1/tickets",
            json_body={"project": "api", "title": "Reviewed task", "assignee": "dev", "checker": "reviewer"},
            headers={"X-Hogman-Peer-Id": DEV_PEER},
        )
        self.assertEqual(st, 201)

        st, _, raw = hog.request("POST", "/v1/tickets/T-1/claim", json_body={}, headers={"X-Hogman-Peer-Id": DEV_PEER})
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["status"], "in_progress")

        st, _, _ = hog.request(
            "POST", "/v1/tickets/T-1/submit", json_body={"summary_md": ""}, headers={"X-Hogman-Peer-Id": DEV_PEER}
        )
        self.assertEqual(st, 400)
        st, _, _ = hog.request(
            "POST",
            "/v1/tickets/T-1/submit",
            json_body={"summary_md": "Ready for review"},
            headers={"X-Hogman-Peer-Id": DEV_PEER},
        )
        self.assertEqual(st, 200)

        st, _, raw = hog.request(
            "POST",
            "/v1/tickets/T-1/verify",
            json_body={"verdict": "reject", "notes_md": "Needs tests"},
            headers={"X-Hogman-Peer-Id": REVIEW_PEER},
        )
        self.assertEqual(st, 200)
        ver_resp = json.loads(raw)
        self.assertEqual(list(ver_resp.keys())[:4], ["ref", "status", "previous_status", "verdict"])
        self.assertEqual(ver_resp["ref"], "T-1")
        self.assertEqual(ver_resp["status"], "open")
        self.assertEqual(ver_resp["previous_status"], "in_review")
        self.assertEqual(ver_resp["verdict"], "reject")

        # Live UI auto-refresh: /ui/live.js, data-state-version, nowrap ref, and /v1/state-version advances
        st, hdrs, js_body = hog.request("GET", "/ui/live.js", headers={"X-Hogman-Peer-Id": DEV_PEER})
        self.assertEqual(st, 200)
        self.assertIn("application/javascript", hdrs.get("content-type", ""))
        self.assertIn(b"/v1/state-version", js_body)

        st, _, v1_raw = hog.request("GET", "/v1/state-version", headers={"X-Hogman-Peer-Id": DEV_PEER})
        self.assertEqual(st, 200)
        ver1 = json.loads(v1_raw)["version"]
        self.assertTrue(ver1)

        st, _, dash_raw = hog.request("GET", "/", headers={"X-Hogman-Peer-Id": DEV_PEER})
        self.assertEqual(st, 200)
        self.assertIn(f'data-state-version="{ver1}"'.encode("utf-8"), dash_raw)
        self.assertIn(b'<script src="/ui/live.js" defer></script>', dash_raw)
        self.assertIn(b'<td class="nowrap"><a href="/tickets/T-1">', dash_raw)

        st, _, _ = hog.request(
            "POST",
            "/v1/projects/api/log",
            json_body={"body_md": "Live refresh trigger"},
            headers={"X-Hogman-Peer-Id": DEV_PEER},
        )
        self.assertEqual(st, 201)
        st, _, v2_raw = hog.request("GET", "/v1/state-version", headers={"X-Hogman-Peer-Id": DEV_PEER})
        self.assertEqual(st, 200)
        ver2 = json.loads(v2_raw)["version"]
        self.assertNotEqual(ver1, ver2)

        # Reassign via /assign wakes the new assignee and rejects assignee == checker
        st, _, _ = hog.request(
            "POST",
            "/v1/tickets/T-1/assign",
            json_body={"assignee": "reviewer"},
            headers={"X-Hogman-Peer-Id": DEV_PEER},
        )
        self.assertEqual(st, 400)

        st, _, raw = hog.request(
            "POST",
            "/v1/tickets/T-1/assign",
            json_body={"assignee": "deployer", "reason": "Handoff to deployer"},
            headers={"X-Hogman-Peer-Id": DEV_PEER},
        )
        self.assertEqual(st, 200, raw)
        reassigned = json.loads(raw)
        self.assertEqual(reassigned["assignee"], "deployer")
        self.assertEqual(reassigned["wakes"][0]["target"], "deployer")
        self.assertEqual(reassigned["wakes"][0]["status"], "sent")

        # Cancel advances state-version and blocks further assignment (409)
        st, _, _ = hog.request(
            "POST",
            "/v1/tickets/T-1/cancel",
            json_body={"reason": "Done testing"},
            headers={"X-Hogman-Peer-Id": DEV_PEER},
        )
        self.assertEqual(st, 200)
        st, _, v3_raw = hog.request("GET", "/v1/state-version", headers={"X-Hogman-Peer-Id": DEV_PEER})
        self.assertNotEqual(ver2, json.loads(v3_raw)["version"])

        st, _, _ = hog.request(
            "POST",
            "/v1/tickets/T-1/assign",
            json_body={"assignee": "deployer"},
            headers={"X-Hogman-Peer-Id": DEV_PEER},
        )
        self.assertEqual(st, 409)


class TestHogmanWakeWatcher(unittest.TestCase):
    def test_pinned_sender_disjoint_ownership_and_subprocess_delete_after_exec(self) -> None:
        cfg = WatchConfig(pen=PEN, expected_sender_peer_id=HOST_PEER, handle="dev")
        deleted: list[tuple[str, str]] = []
        handled: list[dict[str, Any]] = []

        def _make_line(
            *,
            sender: str = HOST_PEER,
            pen: str = PEN,
            msg_id: str = MSG_1,
            target: str = "dev",
            lane: str = "direct",
            use_b64: bool = False,
        ) -> str:
            payload_str = json.dumps(
                {
                    "event": "penhq.wake",
                    "target": target,
                    "reason": "ticket_assigned",
                    "project": "core",
                    "ticket": "T-1",
                },
                separators=(",", ":"),
            )
            env: dict[str, Any] = {
                "lane": lane,
                "pen": pen,
                "app": "penhq.wake",
                "msg_id": msg_id,
                "sender_peer_id": sender,
                "sent_at_unix": 1760000000,
                "received_at_unix": 1760000001,
                "expires_at_unix": 1760604801,
                "byte_len": len(payload_str.encode("utf-8")),
                "cursor": f"1760000000:{sender}:{msg_id}",
            }
            if use_b64:
                env["payload_b64"] = base64.b64encode(payload_str.encode("utf-8")).decode("ascii")
            else:
                env["text"] = payload_str
            return json.dumps(env)

        # Untrusted sender, wrong pen, or non-direct lane (shout) -> dropped, never deleted
        self.assertIsNone(
            parse_hogman_wake_line(_make_line(sender=ROGUE_PEER), expected_sender_peer_id=HOST_PEER, expected_pen=PEN)
        )
        self.assertIsNone(
            parse_hogman_wake_line(_make_line(pen="other-pen"), expected_sender_peer_id=HOST_PEER, expected_pen=PEN)
        )
        self.assertIsNone(
            parse_hogman_wake_line(_make_line(lane="shout"), expected_sender_peer_id=HOST_PEER, expected_pen=PEN)
        )
        b64_wake = parse_hogman_wake_line(_make_line(use_b64=True), expected_sender_peer_id=HOST_PEER, expected_pen=PEN)
        self.assertIsNotNone(b64_wake)
        assert b64_wake is not None
        self.assertEqual(b64_wake.body["ticket"], "T-1")

        # Wake for another handle -> ignored, NOT deleted!
        ok, _ = handle_wake_line(
            _make_line(msg_id=MSG_2, target="reviewer"),
            cfg=cfg,
            on_wake=lambda w: (handled.append(w.body), True)[1],
            delete_fn=lambda s, m: (deleted.append((s, m)), True)[1],
        )
        self.assertFalse(ok)
        self.assertEqual(handled, [])
        self.assertEqual(deleted, [])

        # Failing hook does NOT delete blob
        ok, _ = handle_wake_line(
            _make_line(msg_id=MSG_1, target="dev"),
            cfg=cfg,
            on_wake=lambda _w: False,
            delete_fn=lambda s, m: (deleted.append((s, m)), True)[1],
        )
        self.assertFalse(ok)
        self.assertEqual(deleted, [])

        # Succeeding hook deletes blob
        ok, _ = handle_wake_line(
            _make_line(msg_id=MSG_1, target="dev"),
            cfg=cfg,
            on_wake=lambda w: (handled.append(w.body), True)[1],
            delete_fn=lambda s, m: (deleted.append((s, m)), True)[1],
        )
        self.assertTrue(ok)
        self.assertEqual(deleted, [(HOST_PEER, MSG_1)])

        # End-to-end watcher subprocess test with mock hogman CLI
        with tempfile.TemporaryDirectory(prefix="penhq-watch-test-") as tmp:
            root = Path(tmp)
            del_log = root / "deleted.jsonl"
            hook_log = root / "hook.jsonl"
            line_other = _make_line(msg_id=MSG_2, target="reviewer")
            line_own = _make_line(msg_id=MSG_1, target="dev")

            mock_hogman = root / "mock-hogman.py"
            mock_hogman.write_text(
                textwrap.dedent(
                    f"""\
                    #!{sys.executable}
                    import json, sys, time
                    args = sys.argv[1:]
                    if args[:2] == ["inbox", "delete"]:
                        with open({str(del_log)!r}, "a", encoding="utf-8") as fh:
                            fh.write(json.dumps(args) + "\\n")
                        print(json.dumps({{"deleted": True}}))
                        sys.exit(0)
                    if args[:2] == ["inbox", "--watch"]:
                        print({line_other!r}, flush=True)
                        print({line_own!r}, flush=True)
                        time.sleep(5)
                    """
                ),
                encoding="utf-8",
            )
            mock_hogman.chmod(stat.S_IRWXU)

            mock_hook = root / "hook.py"
            mock_hook.write_text(
                textwrap.dedent(
                    f"""\
                    #!{sys.executable}
                    import json, os, sys
                    with open({str(hook_log)!r}, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps({{"ticket": os.environ.get("PENHQ_WAKE_TICKET"), "target": os.environ.get("PENHQ_WAKE_TARGET")}}) + "\\n")
                    """
                ),
                encoding="utf-8",
            )
            mock_hook.chmod(stat.S_IRWXU)

            stop_ev = threading.Event()
            watcher = HogmanWakeWatcher(
                WatchConfig(
                    pen=PEN,
                    expected_sender_peer_id=HOST_PEER,
                    handle="dev",
                    hogman_bin=str(mock_hogman),
                    exec_cmd=[str(mock_hook)],
                    backoff_base_s=0.05,
                    backoff_max_s=0.1,
                ),
                stop_event=stop_ev,
            )
            t = threading.Thread(target=watcher.run_forever, daemon=True)
            t.start()
            try:
                for _ in range(60):
                    if del_log.exists() and hook_log.exists():
                        break
                    time.sleep(0.05)
            finally:
                watcher.stop()
                t.join(timeout=3.0)

            self.assertTrue(hook_log.exists())
            hook_events = [json.loads(ln) for ln in hook_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(hook_events, [{"ticket": "T-1", "target": "dev"}])
            del_calls = [json.loads(ln) for ln in del_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(del_calls), 1)
            self.assertIn(MSG_1, del_calls[0])
            self.assertNotIn(MSG_2, del_calls[0])

    def test_wake_hook_fallback_and_explicit_handle_allowlist(self) -> None:
        with tempfile.TemporaryDirectory(prefix="penhq-hook-test-") as tmp:
            root = Path(tmp)
            api_sock = root / "api.sock"
            mock_api, sent_wakes, _ = _start_mock_api_sock(api_sock)
            store = PenHQStore(root / "data")
            hook_log = root / "hook_calls.jsonl"
            hook_rc_file = root / "hook_rc.txt"
            hook_rc_file.write_text("0", encoding="utf-8")

            hook_script = root / "wake-hook.py"
            hook_script.write_text(
                textwrap.dedent(
                    f"""\
                    #!{sys.executable}
                    import json, os, sys
                    from pathlib import Path
                    rec = {{
                        "argv": sys.argv[1:],
                        "target": os.environ.get("PENHQ_WAKE_TARGET"),
                        "reason": os.environ.get("PENHQ_WAKE_REASON"),
                        "ticket": os.environ.get("PENHQ_WAKE_TICKET"),
                        "urgent": os.environ.get("PENHQ_WAKE_URGENT"),
                    }}
                    with open({str(hook_log)!r}, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(rec) + "\\n")
                    sys.exit(int(Path({str(hook_rc_file)!r}).read_text(encoding="utf-8").strip()))
                    """
                ),
                encoding="utf-8",
            )
            hook_script.chmod(stat.S_IRWXU)

            try:
                api_client = HogmanApiClient(sock_path=api_sock, pen=PEN)
                directory = PenDirectory(api_client=api_client, expected_group_id=GROUP_ID)

                # 1. Fallback mode (empty wake_hook_handles): fires ONLY when target has no pen peer
                fallback_disp = HogmanWakeDispatcher(
                    store=store,
                    directory=directory,
                    api_client=api_client,
                    wake_hook_cmd=[str(hook_script), "fire", "{handle}"],
                )
                r_cloud = fallback_disp.dispatch_one(
                    WakeIntent(
                        target_handle="cloud-bot",
                        reason="assigned",
                        project_slug="core",
                        ticket_ref="T-10",
                        summary="Check inbox",
                    )
                )
                self.assertEqual(r_cloud["status"], "hook_sent")
                self.assertEqual(r_cloud["hook_status"], "sent")
                self.assertEqual(len(sent_wakes), 0)

                # Existing pen peer (@dev) gets PO Box ONLY, NOT the fallback hook
                r_dev = fallback_disp.dispatch_one(
                    WakeIntent(
                        target_handle="dev",
                        reason="assigned",
                        project_slug="core",
                        ticket_ref="T-11",
                        summary="Work item",
                    )
                )
                self.assertEqual(r_dev["status"], "sent")
                self.assertNotIn("hook_status", r_dev)
                self.assertEqual(len(sent_wakes), 1)

                # 2. Explicit wake_hook_handles: fires BOTH PO Box + hook for listed sleeping pen member (@reviewer)
                explicit_disp = HogmanWakeDispatcher(
                    store=store,
                    directory=directory,
                    api_client=api_client,
                    wake_hook_cmd=[str(hook_script), "fire", "{handle}"],
                    wake_hook_handles=frozenset({"reviewer", "cloud-bot"}),
                )
                r_rev = explicit_disp.dispatch_one(
                    WakeIntent(
                        target_handle="reviewer",
                        reason="verify_requested",
                        project_slug="core",
                        ticket_ref="T-12",
                        summary="Please review",
                    )
                )
                self.assertEqual(r_rev["status"], "sent")
                self.assertEqual(r_rev["hook_status"], "sent")
                self.assertEqual(len(sent_wakes), 2)

                # 3. rc == 3 from hogman-webhook fire maps cleanly to hook_rate_limited
                hook_rc_file.write_text("3", encoding="utf-8")
                r_rl = explicit_disp.dispatch_one(
                    WakeIntent(
                        target_handle="cloud-bot",
                        reason="urgent_mention",
                        project_slug="core",
                        urgent=True,
                        summary="Urgent ping",
                    )
                )
                self.assertEqual(r_rl["status"], "hook_rate_limited")
                self.assertEqual(r_rl["hook_status"], "rate_limited")

                # 4. When PO Box succeeds (delivered > 0) AND explicit wake hook fails (rc=1),
                #    status remains "sent" while hook_err is preserved in store.list_recent_wakes() for observability.
                hook_rc_file.write_text("1", encoding="utf-8")
                r_partial = explicit_disp.dispatch_one(
                    WakeIntent(
                        target_handle="reviewer",
                        reason="verify_requested",
                        project_slug="core",
                        ticket_ref="T-13",
                        summary="Broken webhook auth check",
                    )
                )
                self.assertEqual(r_partial["status"], "sent")
                self.assertEqual(r_partial["hook_status"], "failed")
                self.assertEqual(r_partial["error"], "hook_exit_1")
                latest_wakes = store.list_recent_wakes(limit=5)
                self.assertEqual(latest_wakes[0]["status"], "sent")
                self.assertEqual(latest_wakes[0]["error"], "hook_exit_1")

                logged = [json.loads(ln) for ln in hook_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
                self.assertEqual(
                    [c["argv"] for c in logged],
                    [["fire", "cloud-bot"], ["fire", "reviewer"], ["fire", "cloud-bot"], ["fire", "reviewer"]],
                )
                self.assertEqual(logged[0]["ticket"], "T-10")
                self.assertEqual(logged[2]["urgent"], "true")
            finally:
                store.close()
                mock_api.shutdown()
                mock_api.server_close()

    def test_resolve_hogman_bin_honors_hogman_bin_env_precedence(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"PENHQ_HOGMAN_BIN": "/custom/penhq-hogman", "HOGMAN_BIN": "/opt/hogman/bin/hogman"},
            clear=False,
        ):
            self.assertEqual(resolve_hogman_bin("/explicit/hogman"), "/explicit/hogman")
            self.assertEqual(resolve_hogman_bin(), "/custom/penhq-hogman")
        with mock.patch.dict(
            os.environ,
            {"PENHQ_HOGMAN_BIN": "", "HOGMAN_BIN": "/opt/hogman/bin/hogman"},
            clear=False,
        ):
            self.assertEqual(resolve_hogman_bin(), "/opt/hogman/bin/hogman")
        with (
            mock.patch.dict(os.environ, {"PENHQ_HOGMAN_BIN": "", "HOGMAN_BIN": ""}, clear=False),
            mock.patch("shutil.which", return_value="/usr/local/bin/hogman"),
        ):
            self.assertEqual(resolve_hogman_bin(), "/usr/local/bin/hogman")


if __name__ == "__main__":
    unittest.main()
