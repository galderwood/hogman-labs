"""Event stream supervisors for `hogman inbox --watch --json` and `hogman dev events --json`."""

from __future__ import annotations

import base64
import hmac
import json
import logging
import os
import shutil
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from hogman_webhook.config import (
    WebhookConfig,
    WebhookRule,
    is_valid_hex32,
    is_valid_hex64,
    is_valid_pen_slug,
)
from hogman_webhook.delivery import DeliveryResult, deliver_webhook
from hogman_webhook.state import RateLimitStateStore

logger = logging.getLogger("hogman_webhook.supervisor")

MAX_ENVELOPE_PARSE_BYTES = 65_536


def resolve_hogman_bin(explicit: str | None = None) -> str:
    for candidate in (
        (explicit or "").strip(),
        os.environ.get("HOGMAN_BIN", "").strip(),
        shutil.which("hogman") or "",
    ):
        if candidate:
            return candidate
    for fallback in (Path("/opt/homebrew/bin/hogman"), Path.home() / ".local" / "bin" / "hogman"):
        if fallback.exists():
            return str(fallback)
    return "hogman"


@dataclass(frozen=True, slots=True)
class MatchedPoboxEnvelope:
    pen: str
    app: str
    msg_id: str
    sender_peer_id: str
    meta: dict[str, Any]


def _extract_envelope_json_body(item: dict[str, Any]) -> dict[str, Any] | None:
    raw_text = item.get("text")
    if isinstance(raw_text, str):
        if len(raw_text.encode("utf-8")) > MAX_ENVELOPE_PARSE_BYTES:
            return None
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None

    if raw_text is None and isinstance(item.get("payload_b64"), str):
        try:
            raw_bytes = base64.b64decode(item["payload_b64"], validate=True)
        except Exception:
            return None
        if len(raw_bytes) > MAX_ENVELOPE_PARSE_BYTES:
            return None
        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def match_pobox_envelope(raw_line: str, rule: WebhookRule) -> MatchedPoboxEnvelope | None:
    """Authenticate and match one Wave 4C-2 EnvelopeView NDJSON line against a pobox_direct_received rule."""
    if rule.event != "pobox_direct_received":
        return None
    line = raw_line.strip()
    if not line:
        return None
    try:
        item = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(item, dict):
        return None

    # Strictly require direct lane so a #pen shout can never spoof a direct wake.
    if str(item.get("lane") or "").strip().lower() != "direct":
        return None

    pen = str(item.get("pen") or "").strip().lower()
    if pen != rule.pen:
        return None

    app = str(item.get("app") or "").strip()
    if rule.app is not None and app != rule.app:
        return None

    msg_id = str(item.get("msg_id") or "").strip().lower()
    sender_peer_id = str(item.get("sender_peer_id") or "").strip().lower()
    if not is_valid_hex32(msg_id) or not is_valid_hex64(sender_peer_id):
        return None

    # Fail-closed constant-time sender allowlist check.
    if not rule.allow_senders or not any(
        hmac.compare_digest(sender_peer_id, allowed) for allowed in rule.allow_senders
    ):
        logger.warning("rule=%s rejected pobox envelope from untrusted sender %s", rule.name, sender_peer_id[:12])
        return None

    if rule.match_target is not None:
        body = _extract_envelope_json_body(item)
        if body is None:
            return None
        target = str(body.get("target") or "").strip().lower()
        if not hmac.compare_digest(target, rule.match_target.lower()):
            return None

    meta: dict[str, Any] = {
        "pen": pen,
        "app": app,
        "msg_id": msg_id,
        "sender_peer_id": sender_peer_id,
    }
    for k in ("sender_handle", "sender_device_name", "sent_at_unix", "received_at_unix"):
        if k in item and isinstance(item[k], (str, int)):
            meta[k] = item[k]

    return MatchedPoboxEnvelope(
        pen=pen,
        app=app,
        msg_id=msg_id,
        sender_peer_id=sender_peer_id,
        meta=meta,
    )


def match_daemon_event(raw_line: str, rule: WebhookRule) -> dict[str, Any] | None:
    """Match one `hogman dev events --json` DaemonEvent NDJSON line against a non-PO-Box rule."""
    if rule.event == "pobox_direct_received":
        return None
    line = raw_line.strip()
    if not line:
        return None
    try:
        item = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(item, dict):
        return None

    ev_type = str(item.get("type") or "").strip().lower()
    if ev_type != rule.event:
        return None

    pen = str(item.get("pen") or "").strip().lower()
    if pen != rule.pen:
        return None

    if rule.event == "shout_received":
        if rule.app is not None and str(item.get("app") or "").strip() != rule.app:
            return None
        if rule.allow_senders:
            sender = str(item.get("sender_peer_id") or "").strip().lower()
            if not is_valid_hex64(sender) or not any(
                hmac.compare_digest(sender, allowed) for allowed in rule.allow_senders
            ):
                return None

    meta: dict[str, Any] = {}
    for k, v in item.items():
        if k != "type" and isinstance(v, (str, int, float, bool)):
            meta[k] = v
    return meta


def delete_pobox_envelope(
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


def build_pobox_watch_cmd(hogman_bin: str, *, pen: str, app: str | None) -> list[str]:
    cmd = [hogman_bin, "inbox", "--watch", "--json", "--pen", pen, "--from-start"]
    if app is not None:
        cmd.extend(["--app", app])
    return cmd


def build_events_cmd(hogman_bin: str, *, pen: str) -> list[str]:
    return [hogman_bin, "dev", "events", "--json", "--pen", pen]


class WebhookSupervisor:
    """Supervises Hogman event streams and dispatches matching webhook rules."""

    def __init__(
        self,
        config: WebhookConfig,
        *,
        state_store: RateLimitStateStore | None = None,
        backoff_base_s: float = 1.0,
        backoff_max_s: float = 30.0,
        healthy_uptime_s: float = 30.0,
        delivery_backoff_base_s: float = 1.0,
        on_result: Callable[[DeliveryResult], None] | None = None,
        on_restart_backoff: Callable[[str, float], None] | None = None,
    ) -> None:
        self.config = config
        self.hogman_bin = resolve_hogman_bin(config.hogman_bin)
        self.state_store = state_store or RateLimitStateStore(config.state_file)
        self.backoff_base_s = float(backoff_base_s)
        self.backoff_max_s = float(backoff_max_s)
        self.healthy_uptime_s = float(healthy_uptime_s)
        self.delivery_backoff_base_s = float(delivery_backoff_base_s)
        self.on_result = on_result
        self.on_restart_backoff = on_restart_backoff
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._procs_lock = threading.Lock()
        self._procs: set[subprocess.Popen[str]] = set()

    def handle_pobox_line(self, raw_line: str, rules: list[WebhookRule]) -> list[DeliveryResult]:
        results: list[DeliveryResult] = []
        delete_candidate: MatchedPoboxEnvelope | None = None
        wants_delete = False
        all_delete_rules_2xx = True

        for rule in rules:
            matched = match_pobox_envelope(raw_line, rule)
            if matched is None:
                continue
            res = deliver_webhook(
                rule,
                state_store=self.state_store,
                event_meta=matched.meta,
                trigger="pobox_direct_received",
                backoff_base_s=self.delivery_backoff_base_s,
            )
            results.append(res)
            if self.on_result is not None:
                self.on_result(res)
            if rule.delete_after_2xx:
                wants_delete = True
                delete_candidate = matched
                if not res.ok_2xx:
                    all_delete_rules_2xx = False

        if wants_delete and all_delete_rules_2xx and delete_candidate is not None:
            deleted = delete_pobox_envelope(
                hogman_bin=self.hogman_bin,
                pen=delete_candidate.pen,
                sender_peer_id=delete_candidate.sender_peer_id,
                msg_id=delete_candidate.msg_id,
            )
            if not deleted:
                logger.warning(
                    "failed to delete PO Box envelope pen=%s msg_id=%s after 2xx delivery",
                    delete_candidate.pen,
                    delete_candidate.msg_id,
                )
        return results

    def handle_event_line(self, raw_line: str, rules: list[WebhookRule]) -> list[DeliveryResult]:
        results: list[DeliveryResult] = []
        for rule in rules:
            meta = match_daemon_event(raw_line, rule)
            if meta is None:
                continue
            res = deliver_webhook(
                rule,
                state_store=self.state_store,
                event_meta=meta,
                trigger=rule.event,
                backoff_base_s=self.delivery_backoff_base_s,
            )
            results.append(res)
            if self.on_result is not None:
                self.on_result(res)
        return results

    def _run_stream_loop(
        self,
        *,
        label: str,
        cmd: list[str],
        line_handler: Callable[[str], None],
    ) -> None:
        delay = self.backoff_base_s
        while not self._stop.is_set():
            proc: subprocess.Popen[str] | None = None
            started_mono = time.monotonic()
            got_event = False
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                )
                with self._procs_lock:
                    self._procs.add(proc)
                assert proc.stdout is not None
                for line in proc.stdout:
                    if self._stop.is_set():
                        break
                    if line.strip():
                        got_event = True
                    line_handler(line)
                rc = proc.wait(timeout=5.0)
                if got_event or (time.monotonic() - started_mono) >= self.healthy_uptime_s:
                    delay = self.backoff_base_s
                if not self._stop.is_set():
                    logger.warning("stream=%s exited rc=%s; restarting in %.2fs", label, rc, delay)
            except Exception as exc:
                if not self._stop.is_set():
                    logger.warning("stream=%s error=%s; restarting in %.2fs", label, type(exc).__name__, delay)
            finally:
                if proc is not None:
                    with self._procs_lock:
                        self._procs.discard(proc)
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=3.0)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=2.0)
                    if proc.stdout is not None:
                        proc.stdout.close()
            if self._stop.is_set():
                break
            if self.on_restart_backoff is not None:
                self.on_restart_backoff(label, delay)
            if self._stop.wait(delay):
                break
            delay = min(delay * 2.0, self.backoff_max_s)

    def start(self) -> None:
        pobox_groups: dict[tuple[str, str | None], list[WebhookRule]] = {}
        event_groups: dict[str, list[WebhookRule]] = {}
        for rule in self.config.rules.values():
            if rule.event == "pobox_direct_received":
                pobox_groups.setdefault((rule.pen, rule.app), []).append(rule)
            else:
                event_groups.setdefault(rule.pen, []).append(rule)

        for (pen, app), rules in pobox_groups.items():
            cmd = build_pobox_watch_cmd(self.hogman_bin, pen=pen, app=app)
            label = f"pobox:{pen}:{app or '*'}"
            t = threading.Thread(
                target=self._run_stream_loop,
                kwargs={
                    "label": label,
                    "cmd": cmd,
                    "line_handler": lambda line, r=rules: self.handle_pobox_line(line, r),
                },
                name=f"wh-{label}",
                daemon=True,
            )
            t.start()
            self._threads.append(t)

        for pen, rules in event_groups.items():
            cmd = build_events_cmd(self.hogman_bin, pen=pen)
            label = f"events:{pen}"
            t = threading.Thread(
                target=self._run_stream_loop,
                kwargs={
                    "label": label,
                    "cmd": cmd,
                    "line_handler": lambda line, r=rules: self.handle_event_line(line, r),
                },
                name=f"wh-{label}",
                daemon=True,
            )
            t.start()
            self._threads.append(t)

    def request_stop(self) -> None:
        """Async-signal-safe stop request (sets stop event without acquiring locks or joining threads)."""
        self._stop.set()

    def stop(self) -> None:
        self._stop.set()
        with self._procs_lock:
            procs = list(self._procs)
        for p in procs:
            try:
                if p.poll() is None:
                    p.terminate()
            except Exception:
                pass
        for t in self._threads:
            t.join(timeout=5.0)
        self._threads.clear()

    def run_forever(self) -> None:
        self.start()
        try:
            while not self._stop.is_set():
                self._stop.wait(0.25)
        finally:
            self.stop()
