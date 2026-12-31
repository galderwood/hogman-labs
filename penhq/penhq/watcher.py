"""Agent-side Hogman PO Box wake watcher + slow-poll safety net (`penhq watch`)."""

from __future__ import annotations

import json
import logging
import os
import shlex
import subprocess
import threading
from collections.abc import Callable
from dataclasses import dataclass

from penhq.hogman import (
    DEFAULT_WAKE_APP,
    ReceivedWake,
    delete_hogman_result,
    is_valid_hex64,
    is_valid_pen_slug,
    parse_hogman_wake_line,
    resolve_hogman_bin,
)

logger = logging.getLogger("penhq.watcher")


@dataclass(frozen=True, slots=True)
class WatchConfig:
    pen: str
    expected_sender_peer_id: str
    handle: str | None = None
    app: str = DEFAULT_WAKE_APP
    hogman_bin: str = "hogman"
    exec_cmd: list[str] | None = None
    backoff_base_s: float = 1.0
    backoff_max_s: float = 30.0

    def validate(self) -> None:
        if not is_valid_pen_slug(self.pen):
            raise ValueError(f"Invalid pen slug: {self.pen!r}")
        if not is_valid_hex64(self.expected_sender_peer_id):
            raise ValueError("expected_sender_peer_id must be a 64-char lowercase hex peer_id")


def run_wake_exec(cmd: list[str], wake: ReceivedWake, *, timeout_s: float = 60.0) -> bool:
    """Invoke an external wake hook command safely (shell=False, metadata via env + stdin JSON)."""
    body = wake.body
    env = dict(os.environ)
    env["PENHQ_WAKE_PEN"] = wake.pen
    env["PENHQ_WAKE_MSG_ID"] = wake.msg_id
    env["PENHQ_WAKE_TARGET"] = str(body.get("target") or "")
    env["PENHQ_WAKE_REASON"] = str(body.get("reason") or "")
    env["PENHQ_WAKE_PROJECT"] = str(body.get("project") or "")
    env["PENHQ_WAKE_TICKET"] = str(body.get("ticket") or "")
    env["PENHQ_WAKE_URGENT"] = "true" if body.get("urgent") else "false"
    env["PENHQ_WAKE_SUMMARY"] = str(body.get("summary") or "")[:240]
    stdin_payload = json.dumps(body, separators=(",", ":")) + "\n"
    proc = subprocess.run(
        cmd,
        input=stdin_payload,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        logger.warning("Wake hook exited rc=%s for msg_id=%s", proc.returncode, wake.msg_id)
        return False
    return True


def handle_wake_line(
    raw_line: str,
    *,
    cfg: WatchConfig,
    on_wake: Callable[[ReceivedWake], bool],
    delete_fn: Callable[[str, str], bool] | None = None,
) -> tuple[bool, str | None]:
    """Process one `EnvelopeView` NDJSON line from `hogman inbox --watch --json`.

    Returns `(dispatched_ok, cursor)`. Deletes local PO Box envelope ONLY when owned by
    `cfg.handle` (if set) AND `on_wake` returns True.
    """
    wake = parse_hogman_wake_line(
        raw_line,
        expected_sender_peer_id=cfg.expected_sender_peer_id,
        expected_pen=cfg.pen,
        expected_app=cfg.app,
    )
    if wake is None:
        return False, None

    target = str(wake.body.get("target") or "").strip().lower()
    if cfg.handle and target != cfg.handle.strip().lower():
        # Belongs to another handle on a shared device — leave untouched!
        return False, wake.cursor or None

    ok = on_wake(wake)
    if ok and delete_fn is not None:
        delete_fn(wake.sender_peer_id, wake.msg_id)
    return ok, wake.cursor or None


class HogmanWakeWatcher:
    """Supervises `hogman inbox --watch --json` with fail-closed sender verification."""

    def __init__(
        self,
        cfg: WatchConfig,
        *,
        on_wake: Callable[[ReceivedWake], bool] | None = None,
        stop_event: threading.Event | None = None,
    ) -> None:
        cfg.validate()
        self.cfg = cfg
        self.stop_event = stop_event or threading.Event()
        self._proc_lock = threading.Lock()
        self._active_proc: subprocess.Popen[str] | None = None
        self._last_cursor: str | None = None
        if on_wake is not None:
            self._on_wake = on_wake
        elif cfg.exec_cmd:
            cmd = list(cfg.exec_cmd)
            self._on_wake = lambda w: run_wake_exec(cmd, w)
        else:

            def _print_json(w: ReceivedWake) -> bool:
                print(json.dumps(w.body, separators=(",", ":")), flush=True)
                return True

            self._on_wake = _print_json

    def stop(self) -> None:
        self.stop_event.set()
        with self._proc_lock:
            proc = self._active_proc
            self._active_proc = None
        if proc is not None:
            try:
                proc.terminate()
            except OSError:
                pass

    def _delete_blob(self, sender_peer_id: str, msg_id: str) -> bool:
        return delete_hogman_result(
            hogman_bin=self.cfg.hogman_bin,
            pen=self.cfg.pen,
            sender_peer_id=sender_peer_id,
            msg_id=msg_id,
        )

    def run_forever(self) -> int:
        attempt = 0
        while not self.stop_event.is_set():
            cmd = [
                self.cfg.hogman_bin,
                "inbox",
                "--watch",
                "--json",
                "--pen",
                self.cfg.pen,
                "--app",
                self.cfg.app,
            ]
            if self._last_cursor:
                cmd.extend(["--since", self._last_cursor])
            else:
                cmd.append("--from-start")

            saw_output = False
            proc: subprocess.Popen[str] | None = None
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                )
                with self._proc_lock:
                    if self.stop_event.is_set():
                        proc.terminate()
                        return 0
                    self._active_proc = proc

                assert proc.stdout is not None
                for raw_line in proc.stdout:
                    if self.stop_event.is_set():
                        break
                    if not raw_line.strip():
                        continue
                    saw_output = True
                    _ok, cursor = handle_wake_line(
                        raw_line,
                        cfg=self.cfg,
                        on_wake=self._on_wake,
                        delete_fn=self._delete_blob,
                    )
                    if cursor:
                        self._last_cursor = cursor

                proc.wait(timeout=5.0)
            except Exception as exc:
                if not self.stop_event.is_set():
                    logger.warning("Hogman wake watcher error: %s", exc)
            finally:
                with self._proc_lock:
                    if self._active_proc is proc:
                        self._active_proc = None
                if proc is not None:
                    if proc.poll() is None:
                        try:
                            proc.terminate()
                            proc.wait(timeout=2.0)
                        except Exception:
                            try:
                                proc.kill()
                                proc.wait(timeout=2.0)
                            except Exception:
                                pass
                    for pipe in (proc.stdout, proc.stderr):
                        if pipe is not None:
                            try:
                                pipe.close()
                            except OSError:
                                pass

            if self.stop_event.is_set():
                return 0
            attempt = 1 if saw_output else (attempt + 1)
            delay = min(self.cfg.backoff_max_s, self.cfg.backoff_base_s * (2 ** max(0, attempt - 1)))
            self.stop_event.wait(delay)
        return 0


def parse_exec_argv(raw: str | None) -> list[str] | None:
    if not raw or not raw.strip():
        return None
    parts = shlex.split(raw.strip())
    return parts or None


def build_watch_config(
    *,
    pen: str,
    sender_peer_id: str,
    handle: str | None = None,
    app: str = DEFAULT_WAKE_APP,
    hogman_bin: str | None = None,
    exec_str: str | None = None,
) -> WatchConfig:
    cfg = WatchConfig(
        pen=pen.strip().lower(),
        expected_sender_peer_id=sender_peer_id.strip().lower(),
        handle=handle.strip().lstrip("@").lower() if handle else None,
        app=app.strip() or DEFAULT_WAKE_APP,
        hogman_bin=resolve_hogman_bin(hogman_bin),
        exec_cmd=parse_exec_argv(exec_str),
    )
    cfg.validate()
    return cfg
