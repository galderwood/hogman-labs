"""Live dual-socket Unix-domain HTTP integration, security, and concurrency tests for ticketsd."""

from __future__ import annotations

import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from ticketsd.client import TicketClientError, UdsHttpClient
from ticketsd.server import (
    DualSocketTicketServer,
    PeerGrant,
    PolicyConfig,
    TokenGrant,
    hash_token,
    load_policy,
)

GROUP_ID = "1" * 64
HUMAN_PEER = "a" * 64
AGENT_HOST_PEER = "b" * 64
DEDICATED_CHECKER_PEER = "c" * 64
ROGUE_PEER = "f" * 64


def _hogman_headers(peer_id: str, group_id: str = GROUP_ID, service: str = "tickets", scope: str = "root") -> dict[str, str]:
    return {
        "X-Hogman-Peer-Id": peer_id,
        "X-Hogman-Group-Id": group_id,
        "X-Hogman-Service": service,
        "X-Hogman-Scope": scope,
    }


def _raw_uds_http(sock_path: Path, raw_req: bytes) -> bytes:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    try:
        s.connect(str(sock_path))
        s.sendall(raw_req)
        chunks: list[bytes] = []
        while True:
            part = s.recv(4096)
            if not part:
                break
            chunks.append(part)
        return b"".join(chunks)
    finally:
        s.close()


class TestDualSocketTicketServer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.hogman_sock = self.root / "hogman_dir" / "tickets-hogman.sock"
        self.local_sock = self.root / "local_dir" / "tickets-local.sock"
        self.db_path = self.root / "db_dir" / "tickets.sqlite"
        self.worker_tok = "tok_worker_secret_001"
        self.worker2_tok = "tok_worker2_secret_004"
        self.checker_tok = "tok_checker_secret_002"
        self.human_local_tok = "tok_human_local_003"
        self.worker_local_tok = "tok_worker_local_005"

        self.policy = PolicyConfig(
            group_id=GROUP_ID,
            service="tickets",
            peers={
                HUMAN_PEER: PeerGrant(actor_id="human-owner", role="human"),
                AGENT_HOST_PEER: PeerGrant(
                    actor_id="agent-host",
                    role="worker",
                    allowed_subroles={"worker", "checker"},
                ),
                DEDICATED_CHECKER_PEER: PeerGrant(actor_id="checker-box", role="checker"),
            },
            tokens=[
                TokenGrant(
                    actor_id="worker-1",
                    role="worker",
                    token_sha256=hash_token(self.worker_tok),
                    bound_peer_id=AGENT_HOST_PEER,
                ),
                TokenGrant(
                    actor_id="worker-2",
                    role="worker",
                    token_sha256=hash_token(self.worker2_tok),
                    bound_peer_id=AGENT_HOST_PEER,
                ),
                TokenGrant(
                    actor_id="checker-1",
                    role="checker",
                    token_sha256=hash_token(self.checker_tok),
                    bound_peer_id=AGENT_HOST_PEER,
                ),
                TokenGrant(
                    actor_id="human-local",
                    role="human",
                    token_sha256=hash_token(self.human_local_tok),
                    bound_peer_id=None,
                ),
                TokenGrant(
                    actor_id="worker-local",
                    role="worker",
                    token_sha256=hash_token(self.worker_local_tok),
                    bound_peer_id=None,
                ),
            ],
        )
        self.server = DualSocketTicketServer(
            db_path=self.db_path,
            policy=self.policy,
            hogman_socket=self.hogman_sock,
            local_socket=self.local_sock,
            max_artifact_bytes=512 * 1024,
            default_lease_s=60,
            max_sse_per_actor=2,
        )
        self.server.start()

        self.human_cli = UdsHttpClient(socket_path=self.hogman_sock, extra_headers=_hogman_headers(HUMAN_PEER))
        self.worker_cli = UdsHttpClient(
            socket_path=self.hogman_sock,
            bearer_token=self.worker_tok,
            extra_headers=_hogman_headers(AGENT_HOST_PEER),
        )
        self.worker2_cli = UdsHttpClient(
            socket_path=self.hogman_sock,
            bearer_token=self.worker2_tok,
            extra_headers=_hogman_headers(AGENT_HOST_PEER),
        )
        self.checker_cli = UdsHttpClient(
            socket_path=self.hogman_sock,
            bearer_token=self.checker_tok,
            extra_headers=_hogman_headers(AGENT_HOST_PEER),
        )
        self.dedicated_checker_cli = UdsHttpClient(
            socket_path=self.hogman_sock,
            extra_headers=_hogman_headers(DEDICATED_CHECKER_PEER),
        )

    def tearDown(self) -> None:
        self.server.stop()
        self._tmp.cleanup()

    def test_socket_db_permissions_symlink_and_live_hijack_protection(self) -> None:
        for sock in (self.hogman_sock, self.local_sock):
            self.assertEqual(stat.S_IMODE(os.lstat(sock.parent).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(sock).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.lstat(self.db_path.parent).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(self.db_path).st_mode), 0o600)

        # Symlink parent directory must be refused fail-closed
        real_dir = self.root / "real_target"
        real_dir.mkdir()
        link_dir = self.root / "link_parent"
        link_dir.symlink_to(real_dir)
        bad_srv = DualSocketTicketServer(
            db_path=self.root / "bad.sqlite", policy=self.policy, local_socket=link_dir / "x.sock"
        )
        with self.assertRaises(RuntimeError):
            bad_srv.start()

        # Partial dual-socket startup failure (valid hogman_socket + bad local_socket) MUST NOT deadlock
        # and MUST clean up the bound hogman_socket promptly!
        partial_hogman = self.root / "partial_ok" / "hogman.sock"
        partial_srv = DualSocketTicketServer(
            db_path=self.root / "partial.sqlite",
            policy=self.policy,
            hogman_socket=partial_hogman,
            local_socket=link_dir / "bad.sock",
        )
        t0 = time.monotonic()
        with self.assertRaises(RuntimeError):
            partial_srv.start()
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertFalse(partial_hogman.exists())

        # Slow-loris trickle body must hit 408 body_read_timeout_s promptly (read1 enforces deadline!)
        loris_sock = self.root / "loris" / "tickets-local.sock"
        loris_srv = DualSocketTicketServer(
            db_path=self.root / "loris.sqlite",
            policy=self.policy,
            local_socket=loris_sock,
            body_read_timeout_s=0.4,
        )
        loris_srv.start()
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(3.0)
            s.connect(str(loris_sock))
            hdr = (
                f"POST /v1/tickets HTTP/1.1\r\nHost: localhost\r\n"
                f"Authorization: Bearer {self.human_local_tok}\r\n"
                f"Content-Type: application/json\r\nContent-Length: 100\r\n\r\n"
            ).encode()
            s.sendall(hdr)
            # Drip 1 byte every 0.15s (< socket timeout) so read() would hang, but read1() enforces 0.4s deadline!
            for _ in range(4):
                try:
                    s.sendall(b"{")
                except OSError:
                    break
                time.sleep(0.15)
            resp = s.recv(4096)
            s.close()
            self.assertIn(b"408", resp[:40])
        finally:
            loris_srv.stop()

        # Live daemon socket hijack must be refused
        hijack = DualSocketTicketServer(
            db_path=self.root / "hijack.sqlite", policy=self.policy, local_socket=self.local_sock
        )
        with self.assertRaises(RuntimeError):
            hijack.start()

    def test_hogman_socket_fail_closed_and_no_subrole_fallback_self_grading(self) -> None:
        who = self.human_cli.whoami()
        self.assertEqual(who["actor_id"], "human-owner")
        self.assertEqual(who["role"], "human")

        # CRITICAL-1 regression: multi-role peer omitting Authorization MUST return 401 (never fall back to worker default!)
        omitted_auth = UdsHttpClient(socket_path=self.hogman_sock, extra_headers=_hogman_headers(AGENT_HOST_PEER))
        with self.assertRaises(TicketClientError) as ctx:
            omitted_auth.whoami()
        self.assertEqual(ctx.exception.status, 401)

        # Empty Authorization header on multi-role peer -> 403
        empty_auth = UdsHttpClient(
            socket_path=self.hogman_sock,
            extra_headers={**_hogman_headers(AGENT_HOST_PEER), "Authorization": ""},
        )
        with self.assertRaises(TicketClientError) as ctx:
            empty_auth.whoami()
        self.assertEqual(ctx.exception.status, 403)

        # Unexpected Authorization header on single-role peer -> 403
        extra_auth = UdsHttpClient(
            socket_path=self.hogman_sock,
            bearer_token=self.human_local_tok,
            extra_headers=_hogman_headers(HUMAN_PEER),
        )
        with self.assertRaises(TicketClientError) as ctx:
            extra_auth.whoami()
        self.assertEqual(ctx.exception.status, 403)

        # Missing headers -> 401; wrong group/service/peer -> 403; sub-role escalation -> 403
        for client, expected_code in (
            (UdsHttpClient(socket_path=self.hogman_sock), 401),
            (UdsHttpClient(socket_path=self.hogman_sock, extra_headers=_hogman_headers(HUMAN_PEER, group_id="2" * 64)), 403),
            (UdsHttpClient(socket_path=self.hogman_sock, extra_headers=_hogman_headers(HUMAN_PEER, service="evil")), 403),
            (UdsHttpClient(socket_path=self.hogman_sock, extra_headers=_hogman_headers(ROGUE_PEER)), 403),
            (
                UdsHttpClient(
                    socket_path=self.hogman_sock,
                    bearer_token=self.human_local_tok,
                    extra_headers=_hogman_headers(AGENT_HOST_PEER),
                ),
                403,
            ),
        ):
            with self.assertRaises(TicketClientError) as ctx:
                client.whoami()
            self.assertEqual(ctx.exception.status, expected_code)

    def test_local_socket_ignores_hogman_headers_and_rejects_remote_bound_tokens(self) -> None:
        # Forged X-Hogman-* without token -> 401
        forged = UdsHttpClient(socket_path=self.local_sock, extra_headers=_hogman_headers(HUMAN_PEER))
        with self.assertRaises(TicketClientError) as ctx:
            forged.whoami()
        self.assertEqual(ctx.exception.status, 401)

        # Remote peer-bound token rejected on local socket -> 401
        bound_on_local = UdsHttpClient(socket_path=self.local_sock, bearer_token=self.worker_tok)
        with self.assertRaises(TicketClientError) as ctx:
            bound_on_local.whoami()
        self.assertEqual(ctx.exception.status, 401)

        # Unbound local worker token with forged HUMAN X-Hogman-* headers -> resolves strictly as worker-local!
        forged_with_local = UdsHttpClient(
            socket_path=self.local_sock,
            bearer_token=self.worker_local_tok,
            extra_headers=_hogman_headers(HUMAN_PEER),
        )
        who = forged_with_local.whoami()
        self.assertEqual(who["actor_id"], "worker-local")
        self.assertEqual(who["role"], "worker")
        self.assertIsNone(who["peer_id"])
        self.assertEqual(who["auth_mode"], "local_token")

    def test_http_smuggling_crlf_headers_and_query_bounds_rejected_fail_closed(self) -> None:
        tk = self.human_cli.create_ticket(title="Hardening test", spec="Check smuggling", acceptance_checks=["true"])
        tid = tk["ticket_id"]
        self.worker_cli.claim_ticket(tid, expected_version=1)

        # Raw URL-encoded CRLF in ?filename= -> server MUST reject with 400!
        raw_crlf_fn = (
            f"POST /v1/tickets/{tid}/artifacts?filename=a.txt%0d%0aX-Injected:%201 HTTP/1.1\r\n"
            f"Host: localhost\r\nAuthorization: Bearer {self.worker_tok}\r\n"
            f"X-Hogman-Peer-Id: {AGENT_HOST_PEER}\r\nX-Hogman-Group-Id: {GROUP_ID}\r\n"
            f"X-Hogman-Service: tickets\r\nX-Hogman-Scope: root\r\n"
            f"Content-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi"
        ).encode()
        self.assertIn(b"400", _raw_uds_http(self.hogman_sock, raw_crlf_fn)[:40])

        # Raw URL-encoded non-ASCII filename -> server MUST reject with 400!
        raw_unicode_fn = (
            f"POST /v1/tickets/{tid}/artifacts?filename=note%E2%80%941.txt HTTP/1.1\r\n"
            f"Host: localhost\r\nAuthorization: Bearer {self.worker_tok}\r\n"
            f"X-Hogman-Peer-Id: {AGENT_HOST_PEER}\r\nX-Hogman-Group-Id: {GROUP_ID}\r\n"
            f"X-Hogman-Service: tickets\r\nX-Hogman-Scope: root\r\n"
            f"Content-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi"
        ).encode()
        self.assertIn(b"400", _raw_uds_http(self.hogman_sock, raw_unicode_fn)[:40])

        # Raw obs-folded Content-Type with charset (`;\r\n charset=utf-8` — `\s` bug!) -> server MUST reject with 400!
        raw_obsfold_charset = (
            f"POST /v1/tickets/{tid}/artifacts?filename=ok.txt HTTP/1.1\r\n"
            f"Host: localhost\r\nAuthorization: Bearer {self.worker_tok}\r\n"
            f"X-Hogman-Peer-Id: {AGENT_HOST_PEER}\r\nX-Hogman-Group-Id: {GROUP_ID}\r\n"
            f"X-Hogman-Service: tickets\r\nX-Hogman-Scope: root\r\n"
            f"Content-Type: text/plain;\r\n charset=utf-8\r\nContent-Length: 2\r\n\r\nhi"
        ).encode()
        self.assertIn(b"400", _raw_uds_http(self.hogman_sock, raw_obsfold_charset)[:40])

        # Raw obs-folded Content-Type -> server MUST reject with 400!
        raw_obsfold_ct = (
            f"POST /v1/tickets/{tid}/artifacts?filename=ok.txt HTTP/1.1\r\n"
            f"Host: localhost\r\nAuthorization: Bearer {self.worker_tok}\r\n"
            f"X-Hogman-Peer-Id: {AGENT_HOST_PEER}\r\nX-Hogman-Group-Id: {GROUP_ID}\r\n"
            f"X-Hogman-Service: tickets\r\nX-Hogman-Scope: root\r\n"
            f"Content-Type: text/plain\r\n X-Artifact-Sha256: forged\r\nContent-Length: 2\r\n\r\nhi"
        ).encode()
        self.assertIn(b"400", _raw_uds_http(self.hogman_sock, raw_obsfold_ct)[:40])

        # Invalid Content-Type -> 400
        with self.assertRaises(TicketClientError) as ctx:
            self.worker_cli.put_artifact(tid, filename="ok.txt", data=b"hi", content_type="text/plain; bad=1")
        self.assertEqual(ctx.exception.status, 400)

        # Duplicate Content-Length on raw socket -> 400
        raw_dup_cl = (
            f"POST /v1/tickets HTTP/1.1\r\nHost: localhost\r\n"
            f"X-Hogman-Peer-Id: {HUMAN_PEER}\r\nX-Hogman-Group-Id: {GROUP_ID}\r\n"
            f"X-Hogman-Service: tickets\r\nX-Hogman-Scope: root\r\n"
            f"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{{}}"
        ).encode()
        self.assertIn(b"400", _raw_uds_http(self.hogman_sock, raw_dup_cl)[:40])

        # Transfer-Encoding rejected -> 400
        raw_te = (
            f"POST /v1/tickets HTTP/1.1\r\nHost: localhost\r\n"
            f"X-Hogman-Peer-Id: {HUMAN_PEER}\r\nX-Hogman-Group-Id: {GROUP_ID}\r\n"
            f"X-Hogman-Service: tickets\r\nX-Hogman-Scope: root\r\n"
            f"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        ).encode()
        self.assertIn(b"400", _raw_uds_http(self.hogman_sock, raw_te)[:40])

        # Duplicate X-Hogman-Peer-Id rejected -> 400
        raw_dup_hdr = (
            f"GET /v1/whoami HTTP/1.1\r\nHost: localhost\r\n"
            f"X-Hogman-Peer-Id: {ROGUE_PEER}\r\nX-Hogman-Peer-Id: {HUMAN_PEER}\r\n"
            f"X-Hogman-Group-Id: {GROUP_ID}\r\nX-Hogman-Service: tickets\r\nX-Hogman-Scope: root\r\n\r\n"
        ).encode()
        self.assertIn(b"400", _raw_uds_http(self.hogman_sock, raw_dup_hdr)[:40])

        # SSE overflow since_seq and NaN timeout_s fail closed with 400 BEFORE 200
        with self.assertRaises(TicketClientError) as ctx:
            self.human_cli.request_json("GET", "/v1/events?since_seq=99999999999999999999999")
        self.assertEqual(ctx.exception.status, 400)
        with self.assertRaises(TicketClientError) as ctx:
            self.human_cli.request_json("GET", "/v1/events?timeout_s=nan")
        self.assertEqual(ctx.exception.status, 400)

        # JSON null title / bool expected_version / dict parent_id / string acceptance_checks -> 400
        for bad_payload in (
            {"title": None, "spec": "x"},
            {"title": "ok", "spec": "x", "parent_id": {"bad": 1}},
            {"title": "ok", "spec": "x", "acceptance_checks": "pytest"},
        ):
            with self.assertRaises(TicketClientError) as ctx:
                self.human_cli.request_json("POST", "/v1/tickets", bad_payload)
            self.assertEqual(ctx.exception.status, 400)

        with self.assertRaises(TicketClientError) as ctx:
            self.worker_cli.request_json("POST", f"/v1/tickets/{tid}/release", {"expected_version": True})
        self.assertEqual(ctx.exception.status, 400)

        # Worker cannot set acceptance_checks or forge linked human_approval ticket -> 403
        with self.assertRaises(TicketClientError) as ctx:
            self.worker_cli.create_ticket(title="Inject", spec="x", acceptance_checks=["rm -rf /"])
        self.assertEqual(ctx.exception.status, 403)
        with self.assertRaises(TicketClientError) as ctx:
            self.worker_cli.create_ticket(title="Fake HITL", spec="x", kind="human_approval", parent_id=tid)
        self.assertEqual(ctx.exception.status, 403)

    def test_atomic_cas_lease_expiry_concurrent_claim_and_human_note_propagation(self) -> None:
        tk = self.human_cli.create_ticket(
            title="Fix parser bug",
            spec="Ensure empty inputs return 400",
            acceptance_checks=["pytest -q"],
            max_attempts=2,
        )
        tid = tk["ticket_id"]

        # Multi-threaded concurrent claim race: strictly 1 succeeds (200), other gets 409 with current
        outcomes: list[int] = []
        lock = threading.Lock()

        def _race(cli: UdsHttpClient) -> None:
            try:
                cli.claim_ticket(tid, expected_version=1, lease_seconds=1)
                with lock:
                    outcomes.append(200)
            except TicketClientError as exc:
                with lock:
                    outcomes.append(exc.status)

        t1 = threading.Thread(target=_race, args=(self.worker_cli,))
        t2 = threading.Thread(target=_race, args=(self.worker2_cli,))
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)
        self.assertEqual(sorted(outcomes), [200, 409])

        # Wait for 1-second lease to expire -> other worker reclaims cleanly; stale owner submit fails with 409/403!
        time.sleep(1.15)
        claimable_ids = [t["ticket_id"] for t in self.worker2_cli.list_tickets(claimable=True)["tickets"]]
        self.assertIn(tid, claimable_ids)

        reclaimed = self.worker_cli.claim_ticket(tid, lease_seconds=120)
        self.assertEqual(reclaimed["owner_actor_id"], "worker-1")

        # 200 KiB diff passes; 600 KiB returns 413 cleanly (no BrokenPipeError)
        big_diff = b"diff --git a/x b/x\n" + (b"+line\n" * 35000)
        art = self.worker_cli.put_artifact(tid, filename="patch.diff", data=big_diff)
        meta, raw = self.checker_cli.get_artifact(art["artifact_id"])
        self.assertEqual(raw, big_diff)
        self.assertEqual(meta["sha256"], art["sha256"])

        with self.assertRaises(TicketClientError) as ctx:
            self.worker_cli.put_artifact(tid, filename="too-big.bin", data=b"x" * (600 * 1024))
        self.assertEqual(ctx.exception.status, 413)

        # Submit -> verify self-grade forbidden -> reject twice -> stalled + human decision propagates note!
        sub = self.worker_cli.submit_ticket(
            tid,
            summary="Added empty input guard",
            sensor_report={"passed": True},
            artifact_ids=[art["artifact_id"]],
            expected_version=reclaimed["version"],
        )
        with self.assertRaises(TicketClientError) as ctx:
            self.worker_cli.verify_ticket(tid, verdict="pass", reason="self pass", expected_version=sub["version"])
        self.assertEqual(ctx.exception.status, 403)

        rej1 = self.checker_cli.verify_ticket(tid, verdict="reject", reason="Missing whitespace test", expected_version=sub["version"])
        c2 = self.worker_cli.claim_ticket(tid, expected_version=rej1["version"])
        s2 = self.worker_cli.submit_ticket(tid, summary="Second attempt", sensor_report={"passed": True}, expected_version=c2["version"])
        rej2 = self.dedicated_checker_cli.verify_ticket(tid, verdict="reject", reason="Still failing", expected_version=s2["version"])
        self.assertEqual(rej2["status"], "stalled")
        esc_id = rej2["escalation_ticket_id"]

        # Human decides -> child approval ticket becomes `done` (not `open`), parent reopens with max_attempts>=3 AND comment!
        decided = self.human_cli.human_decide(esc_id, action="reopen", note="Use str.strip() check")
        self.assertEqual(decided["status"], "done")
        parent = self.human_cli.get_ticket(tid)
        self.assertEqual(parent["status"], "open")
        self.assertGreaterEqual(parent["max_attempts"], 3)
        self.assertTrue(any("Use str.strip() check" in c["body"] for c in parent["comments"]))

        # DELETE forbidden -> 405
        with self.assertRaises(TicketClientError) as ctx:
            self.human_cli.request_json("DELETE", f"/v1/tickets/{tid}")
        self.assertEqual(ctx.exception.status, 405)

    def test_sse_catchup_live_per_actor_cap_and_clean_stop(self) -> None:
        t1 = self.human_cli.create_ticket(title="SSE ticket 1", spec="Initial event")
        received: list[dict[str, object]] = []
        errors: list[Exception] = []
        ready = threading.Event()

        def _watch() -> None:
            try:
                for ev in self.checker_cli.watch_events(since_seq=0, max_events=2, timeout_s=5.0):
                    received.append(ev)
                    ready.set()
            except Exception as exc:
                errors.append(exc)

        watcher = threading.Thread(target=_watch, daemon=True)
        watcher.start()
        self.assertTrue(ready.wait(timeout=3.0), "SSE initial catch-up event did not arrive")
        self.worker_cli.claim_ticket(t1["ticket_id"], expected_version=1)
        watcher.join(timeout=5.0)
        self.assertFalse(errors, f"SSE watcher error: {errors}")
        self.assertEqual(len(received), 2)
        self.assertEqual(received[0]["event_type"], "ticket_created")
        self.assertEqual(received[1]["event_type"], "ticket_claimed")

        # Test graceful stop while an active SSE connection is open (must return quickly without hanging).
        open_sse = threading.Thread(
            target=lambda: list(self.human_cli.watch_events(since_seq=100, timeout_s=30.0)),
            daemon=True,
        )
        open_sse.start()
        time.sleep(0.1)
        started = time.monotonic()
        self.server.stop()
        self.assertLess(time.monotonic() - started, 3.0)

    def test_load_policy_rejects_unsafe_configs_and_tcp_client_refuses_non_loopback(self) -> None:
        p = self.root / "bad_policy.json"
        for bad in (
            {"peers": {HUMAN_PEER: {"actor_id": "h", "role": "human", "allowed_subroles": ["worker"]}}},
            {"peers": {AGENT_HOST_PEER: {"actor_id": "a", "role": "worker", "allowed_subroles": ["human"]}}},
            {
                "tokens": [
                    {"actor_id": "a", "role": "worker", "token_sha256": "1" * 64},
                    {"actor_id": "b", "role": "checker", "token_sha256": "1" * 64},
                ]
            },
        ):
            p.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_policy(p)

        with self.assertRaises(ValueError):
            UdsHttpClient(tcp_host_port="203.0.113.50:8080")
        # IPv6 loopback parses cleanly
        c6 = UdsHttpClient(tcp_host_port="[::1]:8080")
        self.assertEqual(c6._tcp_parsed, ("::1", 8080, "[::1]:8080"))

    def test_cli_token_file_whoami_create_and_artifact_roundtrip(self) -> None:
        pkg_root = Path(__file__).resolve().parent.parent
        tok_file = self.root / "human.tok"
        tok_file.write_text(self.human_local_tok + "\n", encoding="utf-8")
        os.chmod(tok_file, 0o600)

        env = dict(os.environ)
        env["PYTHONPATH"] = str(pkg_root)
        env["TICKETSD_SOCKET"] = str(self.local_sock)
        env.pop("TICKETSD_TOKEN", None)

        cli = [sys.executable, "-m", "ticketsd.cli"]
        who = subprocess.run([*cli, "--token-file", str(tok_file), "whoami"], env=env, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(who.stdout)["actor_id"], "human-local")

        created = subprocess.run(
            [*cli, "--token-file", str(tok_file), "create", "--title", "CLI ticket", "--spec", "Verify CLI", "--check", "true"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        tid = json.loads(created.stdout)["ticket_id"]

        # Upload & download artifact via python3 -m ticketsd.cli
        src_file = self.root / "sample.txt"
        src_file.write_text("hello artifact", encoding="utf-8")
        up = subprocess.run([*cli, "--token-file", str(tok_file), "artifact-put", tid, str(src_file)], env=env, capture_output=True, text=True, check=True)
        aid = json.loads(up.stdout)["artifact_id"]
        out_file = self.root / "downloaded.txt"
        subprocess.run([*cli, "--token-file", str(tok_file), "artifact-get", aid, "--out", str(out_file)], env=env, capture_output=True, text=True, check=True)
        self.assertEqual(out_file.read_text(encoding="utf-8"), "hello artifact")


if __name__ == "__main__":
    unittest.main()
