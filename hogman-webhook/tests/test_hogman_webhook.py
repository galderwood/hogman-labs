from __future__ import annotations

import base64
import json
import logging
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from hogman_webhook.cli import main as cli_main
from hogman_webhook.config import ConfigError, load_config, validate_webhook_url
from hogman_webhook.delivery import build_payload_bytes, deliver_webhook
from hogman_webhook.state import RateLimitStateStore
from hogman_webhook.supervisor import WebhookSupervisor, match_daemon_event, match_pobox_envelope, resolve_hogman_bin

SENDER_OK = "a" * 64
SENDER_BAD = "b" * 64
MSG_ID_1 = "1" * 32
MSG_ID_2 = "2" * 32
MSG_ID_3 = "3" * 32


class _CaptureLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(self.format(record))


class _WebhookStubServer:
    """Thread-safe local HTTP stub recording requests and returning scripted responses."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        self.scripted: list[tuple[int, dict[str, str], bytes]] = []
        self.default_response: tuple[int, dict[str, str], bytes] = (200, {}, b'{"ok":true}')
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length > 0 else b""
                with parent.lock:
                    parent.requests.append(
                        {
                            "method": self.command,
                            "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "body": body,
                        }
                    )
                    if parent.scripted:
                        code, hdrs, resp_body = parent.scripted.pop(0)
                    else:
                        code, hdrs, resp_body = parent.default_response
                self.send_response(code)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                if resp_body:
                    self.wfile.write(resp_body)

            def do_POST(self) -> None:  # noqa: N802
                self._handle()

            def do_PUT(self) -> None:  # noqa: N802
                self._handle()

            def do_GET(self) -> None:  # noqa: N802
                self._handle()

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._srv.server_address[1])
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thread.join(timeout=3.0)


def _write_private(path: Path, text: str, mode: int = 0o600) -> Path:
    path.write_text(text, encoding="utf-8")
    os.chmod(path, mode)
    return path


class TestHogmanWebhookConfig(unittest.TestCase):
    def test_permissions_symlinks_urls_and_schema_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgwh-cfg-") as tmp:
            root = Path(tmp)
            good_toml = (
                "[rules.bot]\n"
                'pen = "my-pen"\n'
                'event = "pobox_direct_received"\n'
                'app = "webhook.bot"\n'
                f'allow_senders = ["{SENDER_OK}"]\n'
                'url = "https://hooks.example.com/wake"\n'
            )

            # 1. Reject group/world-accessible webhooks.toml (0644)
            bad_mode = _write_private(root / "bad_mode.toml", good_toml, mode=0o644)
            with self.assertRaisesRegex(ConfigError, "group/world-accessible"):
                load_config(bad_mode)

            # 2. Reject symlink webhooks.toml
            good_file = _write_private(root / "good.toml", good_toml, mode=0o600)
            sym_cfg = root / "sym.toml"
            os.symlink(good_file, sym_cfg)
            with self.assertRaisesRegex(ConfigError, "symlink"):
                load_config(sym_cfg)

            # 3. Reject group/world-accessible auth_header_file
            bad_tok = _write_private(root / "tok.txt", "Bearer secret\n", mode=0o644)
            cfg_bad_tok = _write_private(
                root / "cfg_bad_tok.toml",
                good_toml + f'auth_header_file = "{bad_tok}"\n',
                mode=0o600,
            )
            with self.assertRaisesRegex(ConfigError, "group/world-accessible"):
                load_config(cfg_bad_tok)

            # 4. Reject missing / empty allow_senders on pobox_direct_received
            no_senders = _write_private(
                root / "no_senders.toml",
                '[rules.bot]\npen = "my-pen"\nevent = "pobox_direct_received"\nurl = "https://hooks.example.com/wake"\n',
                mode=0o600,
            )
            with self.assertRaisesRegex(ConfigError, "allow_senders"):
                load_config(no_senders)

            # 5. Reject unknown keys fail-closed
            unknown_key = _write_private(
                root / "unknown.toml",
                good_toml + 'allow_sender = "typo"\n',
                mode=0o600,
            )
            with self.assertRaisesRegex(ConfigError, "unknown key"):
                load_config(unknown_key)

            # 6. Reject both auth_header_env and auth_header_file
            good_tok = _write_private(root / "good_tok.txt", "Bearer secret\n", mode=0o600)
            both_auth = _write_private(
                root / "both_auth.toml",
                good_toml + f'auth_header_env = "FOO"\nauth_header_file = "{good_tok}"\n',
                mode=0o600,
            )
            with self.assertRaisesRegex(ConfigError, "at most one"):
                load_config(both_auth)

            # 7. URL validation rules
            self.assertEqual(
                validate_webhook_url("https://hooks.example.com/a/b"),
                ("https://hooks.example.com/a/b", "hooks.example.com"),
            )
            self.assertEqual(
                validate_webhook_url("http://127.0.0.1:8080/wake", allow_loopback_http=True),
                ("http://127.0.0.1:8080/wake", "127.0.0.1:8080"),
            )
            self.assertEqual(
                validate_webhook_url("http://[::1]:8080/wake", allow_loopback_http=True),
                ("http://[::1]:8080/wake", "[::1]:8080"),
            )
            for bad_url, allow_lb in (
                ("http://hooks.example.com/wake", False),
                ("http://127.0.0.1:8080/wake", False),
                ("http://localhost:8080/wake", True),
                ("http://0.0.0.0:8080/wake", True),
                ("http://10.0.0.5:8080/wake", True),
                ("https://user:pass@hooks.example.com/wake", False),
                ("https://hooks.example.com/wake#frag", False),
                ("ftp://hooks.example.com/wake", False),
                ("https://hooks.example.com/wake\r\nX-Inject: 1", False),
            ):
                with self.assertRaises(ConfigError, msg=f"Should reject {bad_url!r} (allow_lb={allow_lb})"):
                    validate_webhook_url(bad_url, allow_loopback_http=allow_lb)

            # 8. Valid config loads cleanly (including UTF-8 BOM tolerance)
            bom_cfg = root / "bom.toml"
            bom_cfg.write_bytes(b"\xef\xbb\xbf" + good_toml.encode("utf-8"))
            os.chmod(bom_cfg, 0o600)
            loaded = load_config(bom_cfg)
            self.assertIn("bot", loaded.rules)
            self.assertEqual(loaded.rules["bot"].payload_mode, "fixed")
            self.assertTrue(loaded.rules["bot"].delete_after_2xx)


class TestHogmanWebhookDeliveryAndState(unittest.TestCase):
    def setUp(self) -> None:
        self.stub = _WebhookStubServer()
        self.redirect_target = _WebhookStubServer()

    def tearDown(self) -> None:
        self.stub.close()
        self.redirect_target.close()

    def test_no_redirect_secret_hygiene_retries_fail_fast_and_rate_limits(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgwh-del-") as tmp:
            root = Path(tmp)
            secret_token = "Bearer SUPER_SECRET_TOKEN_987654"
            tok_file = _write_private(root / "auth.token", secret_token + "\n", mode=0o600)
            secret_path = "/secret-webhook-path-xyz123"
            state_path = root / "state.json"

            cfg_path = _write_private(
                root / "webhooks.toml",
                (
                    f'state_file = "{state_path}"\n'
                    "[rules.cloud]\n"
                    'pen = "my-pen"\n'
                    'event = "pobox_direct_received"\n'
                    f'allow_senders = ["{SENDER_OK}"]\n'
                    f'url = "{self.stub.base_url}{secret_path}"\n'
                    "allow_loopback_http = true\n"
                    f'auth_header_file = "{tok_file}"\n'
                    'payload_mode = "fixed"\n'
                    "fixed_body = '{\"wake\":true}'\n"
                    "min_interval_secs = 60\n"
                    "max_per_day = 2\n"
                    "max_retries = 3\n"
                    "timeout_secs = 5\n"
                ),
                mode=0o600,
            )
            cfg = load_config(cfg_path)
            rule = cfg.rules["cloud"]
            store = RateLimitStateStore(cfg.state_file)

            # Capture logs to assert zero auth token / URL path / response body leakage
            capture = _CaptureLogHandler()
            log = logging.getLogger("hogman_webhook")
            old_level = log.level
            log.setLevel(logging.DEBUG)
            log.addHandler(capture)
            try:
                now = [1_700_000_000.0]

                # 1. 3xx redirect MUST be blocked fail-closed (0 retries, target never hit)
                self.stub.scripted.append(
                    (302, {"Location": f"{self.redirect_target.base_url}/steal"}, b"REDIRECT_BODY_SECRET")
                )
                r_redir = deliver_webhook(
                    rule,
                    state_store=store,
                    now_fn=lambda: now[0],
                    sleep_fn=lambda _s: None,
                    backoff_base_s=0.0,
                )
                self.assertEqual(r_redir.outcome, "failed")
                self.assertEqual(r_redir.reason, "redirect_blocked")
                self.assertEqual(r_redir.status_code, 302)
                self.assertEqual(r_redir.attempts, 1)
                self.assertEqual(len(self.redirect_target.requests), 0)

                # 2. 401 fails fast (1 attempt, zero retries)
                self.stub.scripted.append((401, {}, b"UNAUTHORIZED_SECRET_BODY"))
                r_401 = deliver_webhook(
                    rule,
                    state_store=store,
                    now_fn=lambda: now[0],
                    sleep_fn=lambda _s: None,
                    backoff_base_s=0.0,
                )
                self.assertEqual(r_401.outcome, "failed")
                self.assertEqual(r_401.status_code, 401)
                self.assertEqual(r_401.attempts, 1)

                # 3. 503 -> 429 -> 200 retries with backoff and succeeds on attempt 3
                sleeps: list[float] = []
                self.stub.scripted.extend(
                    [
                        (503, {}, b"TEMP_ERR_SECRET_1"),
                        (429, {"Retry-After": "0"}, b"RATE_ERR_SECRET_2"),
                        (200, {}, b"RESPONSE_SECRET_BODY_OK"),
                    ]
                )
                r_ok = deliver_webhook(
                    rule,
                    state_store=store,
                    now_fn=lambda: now[0],
                    sleep_fn=lambda s: sleeps.append(s),
                    backoff_base_s=0.01,
                )
                self.assertTrue(r_ok.ok_2xx)
                self.assertEqual(r_ok.attempts, 3)
                self.assertEqual(r_ok.day_count, 1)
                self.assertEqual(len(sleeps), 2)
                self.assertEqual(self.stub.requests[-1]["headers"]["authorization"], secret_token)
                self.assertEqual(self.stub.requests[-1]["body"], b'{"wake":true}')
                # Verify 0600 on state file
                self.assertEqual(stat.S_IMODE(os.lstat(state_path).st_mode), 0o600)

                # 4. Cooldown blocks immediate second trigger
                now[0] += 10.0
                r_cool = deliver_webhook(rule, state_store=store, now_fn=lambda: now[0])
                self.assertEqual(r_cool.outcome, "rate_limited")
                self.assertEqual(r_cool.reason, "cooldown")
                self.assertGreater(r_cool.retry_after_s, 45.0)

                # 5. Advance past cooldown -> 2nd delivery succeeds (hits max_per_day = 2)
                now[0] += 60.0
                r_ok2 = deliver_webhook(rule, state_store=store, now_fn=lambda: now[0])
                self.assertTrue(r_ok2.ok_2xx)
                self.assertEqual(r_ok2.day_count, 2)

                # 6. Advance past cooldown again -> blocked by daily_cap
                now[0] += 120.0
                r_cap = deliver_webhook(rule, state_store=store, now_fn=lambda: now[0])
                self.assertEqual(r_cap.outcome, "rate_limited")
                self.assertEqual(r_cap.reason, "daily_cap")

                # 7. Next UTC day resets daily_cap; dry_run does not mutate count or send HTTP
                now[0] += 86_400.0
                req_before = len(self.stub.requests)
                r_dry = deliver_webhook(rule, state_store=store, dry_run=True, now_fn=lambda: now[0])
                self.assertEqual(r_dry.outcome, "dry_run")
                self.assertEqual(len(self.stub.requests), req_before)
                r_next_day = deliver_webhook(rule, state_store=store, now_fn=lambda: now[0])
                self.assertTrue(r_next_day.ok_2xx)
                self.assertEqual(r_next_day.day_count, 1)

                # Verify zero secret leakage in logs
                joined_logs = "\n".join(capture.records)
                for forbidden in (
                    "SUPER_SECRET_TOKEN_987654",
                    secret_path,
                    "REDIRECT_BODY_SECRET",
                    "UNAUTHORIZED_SECRET_BODY",
                    "RESPONSE_SECRET_BODY_OK",
                ):
                    self.assertNotIn(forbidden, joined_logs)
            finally:
                log.removeHandler(capture)
                log.setLevel(old_level)

    def test_payload_mode_fixed_vs_event_never_leaks_pobox_payload(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgwh-pay-") as tmp:
            root = Path(tmp)
            cfg_path = _write_private(
                root / "webhooks.toml",
                (
                    "[rules.fixed_rule]\n"
                    'pen = "my-pen"\n'
                    'event = "pobox_direct_received"\n'
                    f'allow_senders = ["{SENDER_OK}"]\n'
                    'url = "https://hooks.example.com/a"\n'
                    'payload_mode = "fixed"\n'
                    'fixed_body = \'{"static":"ok"}\'\n'
                    "\n"
                    "[rules.event_rule]\n"
                    'pen = "my-pen"\n'
                    'event = "pobox_direct_received"\n'
                    f'allow_senders = ["{SENDER_OK}"]\n'
                    'url = "https://hooks.example.com/b"\n'
                    'payload_mode = "event"\n'
                ),
                mode=0o600,
            )
            cfg = load_config(cfg_path)
            dirty_meta = {
                "pen": "my-pen",
                "app": "webhook.bot",
                "msg_id": MSG_ID_1,
                "sender_peer_id": SENDER_OK,
                "text": "UNTRUSTED_POBOX_PAYLOAD",
                "payload_b64": "VU5UUlVTVEVE",
            }
            fixed_b = build_payload_bytes(cfg.rules["fixed_rule"], event_meta=dirty_meta, now_unix=1000)
            self.assertEqual(fixed_b, b'{"static":"ok"}')

            event_b = build_payload_bytes(cfg.rules["event_rule"], event_meta=dirty_meta, now_unix=1000)
            parsed = json.loads(event_b.decode("utf-8"))
            self.assertEqual(parsed["rule"], "event_rule")
            self.assertEqual(parsed["meta"]["msg_id"], MSG_ID_1)
            self.assertNotIn("text", parsed["meta"])
            self.assertNotIn("payload_b64", parsed["meta"])
            self.assertNotIn(b"UNTRUSTED_POBOX_PAYLOAD", event_b)


class TestHogmanWebhookMatchingSupervisorAndCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.stub = _WebhookStubServer()

    def tearDown(self) -> None:
        self.stub.close()

    def test_pobox_and_daemon_event_matching_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgwh-match-") as tmp:
            root = Path(tmp)
            cfg_path = _write_private(
                root / "webhooks.toml",
                (
                    "[rules.cloud]\n"
                    'pen = "my-pen"\n'
                    'event = "pobox_direct_received"\n'
                    'app = "webhook.cloud"\n'
                    f'allow_senders = ["{SENDER_OK}"]\n'
                    'match_target = "cloud"\n'
                    'url = "https://hooks.example.com/cloud"\n'
                    "\n"
                    "[rules.joins]\n"
                    'pen = "my-pen"\n'
                    'event = "member_joined"\n'
                    'url = "https://hooks.example.com/joins"\n'
                    'payload_mode = "event"\n'
                ),
                mode=0o600,
            )
            cfg = load_config(cfg_path)
            r_cloud = cfg.rules["cloud"]
            r_joins = cfg.rules["joins"]

            def env_line(**overrides: Any) -> str:
                base: dict[str, Any] = {
                    "lane": "direct",
                    "pen": "my-pen",
                    "app": "webhook.cloud",
                    "msg_id": MSG_ID_1,
                    "sender_peer_id": SENDER_OK,
                    "sent_at_unix": 1_700_000_000,
                    "received_at_unix": 1_700_000_001,
                    "expires_at_unix": 1_700_086_400,
                    "byte_len": 20,
                    "text": json.dumps({"target": "cloud", "secret": "never-forwarded"}),
                    "cursor": f"1700000001:{SENDER_OK}:{MSG_ID_1}",
                }
                base.update(overrides)
                return json.dumps(base)

            # Valid direct envelope matches
            m = match_pobox_envelope(env_line(), r_cloud)
            self.assertIsNotNone(m)
            assert m is not None
            self.assertEqual(m.msg_id, MSG_ID_1)
            self.assertNotIn("text", m.meta)

            # payload_b64 body also matches match_target cleanly
            b64_payload = base64.b64encode(b'{"target":"cloud"}').decode("ascii")
            self.assertIsNotNone(match_pobox_envelope(env_line(text=None, payload_b64=b64_payload), r_cloud))

            # Reject shout lane, untrusted sender, wrong app, wrong pen, wrong target
            self.assertIsNone(match_pobox_envelope(env_line(lane="shout"), r_cloud))
            self.assertIsNone(match_pobox_envelope(env_line(sender_peer_id=SENDER_BAD), r_cloud))
            self.assertIsNone(match_pobox_envelope(env_line(app="other.app"), r_cloud))
            self.assertIsNone(match_pobox_envelope(env_line(pen="other-pen"), r_cloud))
            self.assertIsNone(match_pobox_envelope(env_line(text='{"target":"other"}'), r_cloud))

            # DaemonEvent matching
            ev_ok = json.dumps(
                {
                    "type": "member_joined",
                    "pen": "my-pen",
                    "group_id": "c" * 64,
                    "peer_id": SENDER_OK,
                    "handle": "alice",
                    "device_name": "laptop",
                }
            )
            ev_wrong_type = json.dumps({"type": "member_revoked", "pen": "my-pen", "peer_id": SENDER_OK})
            matched_ev = match_daemon_event(ev_ok, r_joins)
            self.assertIsNotNone(matched_ev)
            assert matched_ev is not None
            self.assertEqual(matched_ev["handle"], "alice")
            self.assertIsNone(match_daemon_event(ev_wrong_type, r_joins))

    def test_supervisor_delete_only_after_2xx_restart_replay_and_cli_fire(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgwh-sup-") as tmp:
            root = Path(tmp)
            mock_log = root / "mock_hogman_calls.jsonl"
            mock_state = root / "mock_run_count.txt"
            mock_hogman = root / "mock-hogman"

            # Mock hogman CLI supporting:
            # 1) `inbox --watch --json --pen my-pen --app webhook.cloud --from-start`
            #    - Run 1: emits MSG_ID_1 (stub returns 500 -> MUST NOT delete), then exits non-zero to test restart replay!
            #    - Run 2: replays MSG_ID_1 (stub returns 200 -> MUST delete!) and emits MSG_ID_2 (from untrusted sender -> ignored), then waits.
            # 2) `dev events --json --pen my-pen`
            #    - Emits one member_joined event, then waits.
            # 3) `inbox delete --pen ... --sender ... --json -- <msg_id>`
            #    - Records call in mock_log and exits 0.
            mock_hogman.write_text(
                f"""#!{sys.executable}
import json, sys, time
from pathlib import Path

log_path = Path({str(mock_log)!r})
count_path = Path({str(mock_state)!r})
args = sys.argv[1:]
with log_path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")

if args[:2] == ["inbox", "delete"]:
    print(json.dumps({{"deleted": True}}), flush=True)
    sys.exit(0)

if args[:1] == ["inbox"] and "--watch" in args:
    assert "--from-start" in args, "must pass --from-start for restart replay"
    run_no = int(count_path.read_text(encoding="utf-8")) + 1 if count_path.exists() else 1
    count_path.write_text(str(run_no), encoding="utf-8")
    env1 = {{
        "lane": "direct",
        "pen": "my-pen",
        "app": "webhook.cloud",
        "msg_id": {MSG_ID_1!r},
        "sender_peer_id": {SENDER_OK!r},
        "sent_at_unix": 1700000000,
        "received_at_unix": 1700000001,
        "expires_at_unix": 1700086400,
        "byte_len": 18,
        "text": '{{"target":"cloud"}}',
        "cursor": "c1",
    }}
    env_bad = dict(env1, msg_id={MSG_ID_2!r}, sender_peer_id={SENDER_BAD!r})
    print(json.dumps(env1), flush=True)
    if run_no == 1:
        time.sleep(0.15)
        sys.exit(1)
    print(json.dumps(env_bad), flush=True)
    time.sleep(30)
    sys.exit(0)

if args[:2] == ["dev", "events"]:
    ev = {{
        "type": "member_joined",
        "pen": "my-pen",
        "group_id": "d" * 64,
        "peer_id": {SENDER_OK!r},
        "handle": "bob",
        "device_name": "workstation",
    }}
    print(json.dumps(ev), flush=True)
    time.sleep(30)
    sys.exit(0)

sys.exit(2)
""",
                encoding="utf-8",
            )
            os.chmod(mock_hogman, 0o755)

            state_path = root / "state.json"
            cfg_path = _write_private(
                root / "webhooks.toml",
                (
                    f'state_file = "{state_path}"\n'
                    f'hogman_bin = "{mock_hogman}"\n'
                    "[rules.cloud]\n"
                    'pen = "my-pen"\n'
                    'event = "pobox_direct_received"\n'
                    'app = "webhook.cloud"\n'
                    f'allow_senders = ["{SENDER_OK}"]\n'
                    'match_target = "cloud"\n'
                    f'url = "{self.stub.base_url}/cloud"\n'
                    "allow_loopback_http = true\n"
                    'payload_mode = "fixed"\n'
                    'fixed_body = \'{"wake":"cloud"}\'\n'
                    "min_interval_secs = 0\n"
                    "max_per_day = 100\n"
                    "max_retries = 0\n"
                    "delete_after_2xx = true\n"
                    "\n"
                    "[rules.joins]\n"
                    'pen = "my-pen"\n'
                    'event = "member_joined"\n'
                    f'url = "{self.stub.base_url}/joins"\n'
                    "allow_loopback_http = true\n"
                    'payload_mode = "event"\n'
                    "min_interval_secs = 60\n"
                    "max_per_day = 100\n"
                    "max_retries = 0\n"
                ),
                mode=0o600,
            )

            # Script stub: first /cloud fails 500, subsequent succeed 200.
            # Since joins and cloud run concurrently in threads, handle deterministically via lock:
            # First run supervisor on a config where cloud fails first (500), restarts, replays, then succeeds (200).
            # To avoid ordering races with /joins, script /cloud failure via a dedicated handler flag?
            # Even simpler: verify handle_pobox_line failure (500 -> no delete) directly, then run live supervisor
            # with restart replay and 200 -> delete + events stream!
            cfg = load_config(cfg_path)
            results_seen: list[Any] = []
            sup = WebhookSupervisor(
                cfg,
                backoff_base_s=0.05,
                backoff_max_s=0.1,
                delivery_backoff_base_s=0.0,
                on_result=lambda r: results_seen.append(r),
            )

            # Step A: Direct check — 500 on handle_pobox_line MUST NOT invoke `hogman inbox delete`
            self.stub.scripted.append((500, {}, b"err"))
            line_500 = json.dumps(
                {
                    "lane": "direct",
                    "pen": "my-pen",
                    "app": "webhook.cloud",
                    "msg_id": MSG_ID_3,
                    "sender_peer_id": SENDER_OK,
                    "text": '{"target":"cloud"}',
                }
            )
            res_500 = sup.handle_pobox_line(line_500, [cfg.rules["cloud"]])
            self.assertEqual(len(res_500), 1)
            self.assertFalse(res_500[0].ok_2xx)
            self.assertFalse(mock_log.exists(), "Must NOT call hogman inbox delete on HTTP 500")

            # Step B: Run live supervisor with mock hogman CLI (tests --from-start restart replay + delete + events)
            sup.start()
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    calls = (
                        [json.loads(ln) for ln in mock_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
                        if mock_log.exists()
                        else []
                    )
                    del_calls = [c for c in calls if c[:2] == ["inbox", "delete"]]
                    watch_calls = [c for c in calls if c[:1] == ["inbox"] and "--watch" in c]
                    join_reqs = [r for r in self.stub.requests if r["path"] == "/joins"]
                    if len(del_calls) >= 2 and len(watch_calls) >= 2 and len(join_reqs) >= 1:
                        break
                    time.sleep(0.05)
            finally:
                sup.stop()

            calls = [json.loads(ln) for ln in mock_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
            watch_calls = [c for c in calls if c[:1] == ["inbox"] and "--watch" in c]
            events_calls = [c for c in calls if c[:2] == ["dev", "events"]]
            del_calls = [c for c in calls if c[:2] == ["inbox", "delete"]]
            self.assertGreaterEqual(
                len(watch_calls), 2, "Supervisor must restart exited inbox --watch with --from-start"
            )
            self.assertTrue(all("--from-start" in c for c in watch_calls))
            self.assertTrue(
                any(c == ["dev", "events", "--json", "--pen", "my-pen"] for c in events_calls),
                f"Expected exact 'dev events' call, got {calls}",
            )
            self.assertTrue(
                any(
                    c == ["inbox", "delete", "--pen", "my-pen", "--sender", SENDER_OK, "--json", "--", MSG_ID_1]
                    for c in del_calls
                ),
                f"Expected exact delete call for MSG_ID_1, got {del_calls}",
            )
            # Untrusted MSG_ID_2 must NEVER be deleted
            self.assertFalse(any(MSG_ID_2 in c for c in del_calls))

            join_reqs = [r for r in self.stub.requests if r["path"] == "/joins"]
            self.assertEqual(len(join_reqs), 1)
            join_payload = json.loads(join_reqs[0]["body"].decode("utf-8"))
            self.assertEqual(join_payload["event"], "member_joined")
            self.assertEqual(join_payload["meta"]["handle"], "bob")

            # Step C: CLI `validate` and `fire` share the exact same rate-limit state!
            self.assertEqual(cli_main(["validate", "--config", str(cfg_path), "--json"]), 0)
            self.assertEqual(cli_main(["fire", "cloud", "--config", str(cfg_path), "--json"]), 0)
            # `joins` already fired within 60s cooldown via supervisor -> `fire joins` MUST return rc=3 (rate_limited)!
            self.assertEqual(cli_main(["fire", "joins", "--config", str(cfg_path), "--json"]), 3)
            # Unknown rule -> rc=2
            self.assertEqual(cli_main(["fire", "nonexistent", "--config", str(cfg_path)]), 2)

            # Step D: Verify bash launcher wrapper (`bash -n` + validate + dry-run fire)
            wrapper = Path(__file__).resolve().parent.parent / "hogman-webhook"
            r_syn = subprocess.run(["bash", "-n", str(wrapper)], capture_output=True, text=True, check=False)
            self.assertEqual(r_syn.returncode, 0, r_syn.stderr)
            r_val = subprocess.run(
                [str(wrapper), "validate", "--config", str(cfg_path), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_val.returncode, 0, r_val.stderr)
            self.assertTrue(json.loads(r_val.stdout)["ok"])
            r_dry = subprocess.run(
                [str(wrapper), "fire", "cloud", "--config", str(cfg_path), "--dry-run", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_dry.returncode, 0, r_dry.stderr)
            self.assertEqual(json.loads(r_dry.stdout)["outcome"], "dry_run")

    def test_stderr_flood_no_deadlock_exponential_backoff_and_request_stop(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgwh-sup-fix-") as tmp:
            root = Path(tmp)
            # 1. Child floods >256 KiB to stderr before emitting one event -> must NOT deadlock on stderr pipe
            flood_bin = root / "mock-stderr-flood"
            flood_bin.write_text(
                f"""#!{sys.executable}
import json, sys, time
sys.stderr.write("W" * (256 * 1024) + "\\n")
sys.stderr.flush()
print(json.dumps({{
    "type": "member_joined",
    "pen": "my-pen",
    "group_id": "d" * 64,
    "peer_id": {SENDER_OK!r},
    "handle": "carol",
    "device_name": "box",
}}), flush=True)
time.sleep(30)
""",
                encoding="utf-8",
            )
            os.chmod(flood_bin, 0o755)

            cfg_flood = _write_private(
                root / "flood.toml",
                (
                    f'state_file = "{root / "flood-state.json"}"\n'
                    f'hogman_bin = "{flood_bin}"\n'
                    "[rules.joins]\n"
                    'pen = "my-pen"\n'
                    'event = "member_joined"\n'
                    f'url = "{self.stub.base_url}/flood"\n'
                    "allow_loopback_http = true\n"
                    'payload_mode = "event"\n'
                    "min_interval_secs = 0\n"
                ),
                mode=0o600,
            )
            sup_flood = WebhookSupervisor(load_config(cfg_flood), backoff_base_s=0.02, backoff_max_s=0.1)
            runner_t = threading.Thread(target=sup_flood.run_forever, daemon=True)
            runner_t.start()
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    if any(r["path"] == "/flood" for r in self.stub.requests):
                        break
                    time.sleep(0.05)
                self.assertTrue(
                    any(r["path"] == "/flood" for r in self.stub.requests),
                    "256 KiB stderr output must not deadlock supervisor child",
                )
            finally:
                # Exercise lock-free request_stop() driving run_forever() clean exit
                sup_flood.request_stop()
                runner_t.join(timeout=5.0)
                self.assertFalse(runner_t.is_alive(), "run_forever must exit cleanly on request_stop()")

            # 2. Immediate rc=1 exits MUST grow backoff exponentially (never reset on Popen)
            fail_bin = root / "mock-fail-fast"
            fail_bin.write_text(f"#!{sys.executable}\nimport sys\nsys.exit(1)\n", encoding="utf-8")
            os.chmod(fail_bin, 0o755)

            cfg_fail = _write_private(
                root / "fail.toml",
                (
                    f'state_file = "{root / "fail-state.json"}"\n'
                    f'hogman_bin = "{fail_bin}"\n'
                    "[rules.joins]\n"
                    'pen = "my-pen"\n'
                    'event = "member_joined"\n'
                    f'url = "{self.stub.base_url}/never"\n'
                    "allow_loopback_http = true\n"
                ),
                mode=0o600,
            )
            delays: list[float] = []
            done_ev = threading.Event()

            def _record_delay(_label: str, delay: float) -> None:
                delays.append(delay)
                if len(delays) >= 4:
                    done_ev.set()

            sup_fail = WebhookSupervisor(
                load_config(cfg_fail),
                backoff_base_s=0.02,
                backoff_max_s=0.10,
                healthy_uptime_s=30.0,
                on_restart_backoff=_record_delay,
            )
            sup_fail.start()
            try:
                self.assertTrue(done_ev.wait(timeout=5.0), f"Expected 4 backoff steps, got {delays}")
            finally:
                sup_fail.stop()

            self.assertEqual(delays[:4], [0.02, 0.04, 0.08, 0.10])

    def test_resolve_hogman_bin_honors_explicit_and_hogman_bin_env(self) -> None:
        from unittest import mock

        with mock.patch.dict(os.environ, {"HOGMAN_BIN": "/opt/hogman/bin/hogman"}, clear=False):
            self.assertEqual(resolve_hogman_bin("/custom/hogman"), "/custom/hogman")
            self.assertEqual(resolve_hogman_bin(), "/opt/hogman/bin/hogman")
        with (
            mock.patch.dict(os.environ, {"HOGMAN_BIN": "   "}, clear=False),
            mock.patch("shutil.which", return_value="/usr/local/bin/hogman"),
        ):
            self.assertEqual(resolve_hogman_bin(), "/usr/local/bin/hogman")

    def test_cli_fire_rule_env_and_fail_closed_validation(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = _write_private(
                root / "webhooks.toml",
                (
                    f'state_file = "{root / "state.json"}"\n'
                    "[rules.cloud-bot]\n"
                    'pen = "my-pen"\n'
                    'event = "member_joined"\n'
                    f'url = "{self.stub.base_url}/hook"\n'
                    "allow_loopback_http = true\n"
                ),
                mode=0o600,
            )

            # Neither rule nor --rule-env -> rc 2
            self.assertEqual(cli_main(["fire", "--config", str(cfg_path), "--dry-run"]), 2)
            # Both rule and --rule-env -> rc 2
            self.assertEqual(
                cli_main(["fire", "cloud-bot", "--rule-env", "PENHQ_WAKE_TARGET", "--config", str(cfg_path), "--dry-run"]),
                2,
            )
            # Invalid env var name -> rc 2
            self.assertEqual(
                cli_main(["fire", "--rule-env", "BAD-NAME", "--config", str(cfg_path), "--dry-run"]),
                2,
            )
            # Unset / empty env var -> rc 2
            with mock.patch.dict(os.environ, {"PENHQ_WAKE_TARGET": ""}, clear=False):
                self.assertEqual(
                    cli_main(["fire", "--rule-env", "PENHQ_WAKE_TARGET", "--config", str(cfg_path), "--dry-run"]),
                    2,
                )
            # Valid env var -> rc 0 (dry-run)
            with mock.patch.dict(os.environ, {"PENHQ_WAKE_TARGET": "cloud-bot"}, clear=False):
                self.assertEqual(
                    cli_main(["fire", "--rule-env", "PENHQ_WAKE_TARGET", "--config", str(cfg_path), "--dry-run"]),
                    0,
                )
            # Unknown rule in env var -> rc 2
            with mock.patch.dict(os.environ, {"PENHQ_WAKE_TARGET": "missing-bot"}, clear=False):
                self.assertEqual(
                    cli_main(["fire", "--rule-env", "PENHQ_WAKE_TARGET", "--config", str(cfg_path), "--dry-run"]),
                    2,
                )


if __name__ == "__main__":
    unittest.main()
