"""Cross-process locked 0600 JSON rate-limit & cooldown state store."""

from __future__ import annotations

import contextlib
import json
import os
import stat
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hogman_webhook.config import ConfigError, verify_private_file

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]


@dataclass(frozen=True, slots=True)
class RateLimitCheck:
    allowed: bool
    reason: str | None = None
    retry_after_s: float = 0.0
    day_count: int = 0


def _utc_day(now_unix: float) -> str:
    return datetime.fromtimestamp(now_unix, tz=UTC).strftime("%Y-%m-%d")


def _ensure_private_parent(path: Path) -> None:
    parent = path.parent
    if os.path.lexists(parent):
        st = os.lstat(parent)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise ConfigError(f"refusing symlink or non-directory state parent: {parent}")
    else:
        old_umask = os.umask(0o077)
        try:
            parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        finally:
            os.umask(old_umask)


class RateLimitStateStore:
    """Atomic, file-locked 0600 state store shared safely across `run` and `fire` processes."""

    def __init__(self, state_path: Path) -> None:
        self.state_path = Path(state_path).expanduser()
        self._lock_path = self.state_path.with_name(self.state_path.name + ".lock")

    @contextlib.contextmanager
    def rule_lock(self, rule_name: str) -> Iterator[None]:
        """Serialize delivery + rate-limit updates for a single rule across processes."""
        _ensure_private_parent(self.state_path)
        lock_file = self.state_path.with_name(f"{self.state_path.name}.{rule_name}.lock")
        if os.path.lexists(lock_file) and os.path.islink(lock_file):
            raise ConfigError(f"refusing symlink lock file: {lock_file}")
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(lock_file), flags, 0o600)
        try:
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    @contextlib.contextmanager
    def _state_lock(self) -> Iterator[None]:
        _ensure_private_parent(self.state_path)
        if os.path.lexists(self._lock_path) and os.path.islink(self._lock_path):
            raise ConfigError(f"refusing symlink state lock: {self._lock_path}")
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(self._lock_path), flags, 0o600)
        try:
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _read_locked(self) -> dict[str, Any]:
        if not os.path.lexists(self.state_path):
            return {"version": 1, "rules": {}}
        verify_private_file(self.state_path, label="state_file")
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigError(f"corrupt state_file ({self.state_path}): {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("rules"), dict):
            return {"version": 1, "rules": {}}
        return data

    def _write_locked(self, data: dict[str, Any]) -> None:
        _ensure_private_parent(self.state_path)
        if os.path.lexists(self.state_path) and os.path.islink(self.state_path):
            raise ConfigError(f"refusing symlink state_file: {self.state_path}")
        encoded = (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        old_umask = os.umask(0o077)
        tmp_path: str | None = None
        try:
            fd, tmp_path = tempfile.mkstemp(prefix=".wh-state-", dir=str(self.state_path.parent))
            try:
                if os.name == "posix":
                    os.fchmod(fd, 0o600)
                os.write(fd, encoded)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp_path, self.state_path)
            tmp_path = None
            if os.name == "posix":
                os.chmod(self.state_path, 0o600)
        finally:
            os.umask(old_umask)
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    def check_rate_limit(
        self,
        rule_name: str,
        *,
        min_interval_secs: float,
        max_per_day: int,
        now_unix: float | None = None,
    ) -> RateLimitCheck:
        now = time.time() if now_unix is None else float(now_unix)
        today = _utc_day(now)
        with self._state_lock():
            data = self._read_locked()
            entry = data["rules"].get(rule_name) or {}
            last_fired = float(entry.get("last_fired_unix", 0.0) or 0.0)
            entry_day = str(entry.get("day") or "")
            day_count = int(entry.get("day_count", 0) or 0) if entry_day == today else 0

            if day_count >= max_per_day:
                return RateLimitCheck(allowed=False, reason="daily_cap", retry_after_s=0.0, day_count=day_count)

            if min_interval_secs > 0 and last_fired > 0:
                elapsed = now - last_fired
                if elapsed < min_interval_secs:
                    return RateLimitCheck(
                        allowed=False,
                        reason="cooldown",
                        retry_after_s=round(min_interval_secs - elapsed, 3),
                        day_count=day_count,
                    )
            return RateLimitCheck(allowed=True, reason=None, retry_after_s=0.0, day_count=day_count)

    def record_success(self, rule_name: str, *, now_unix: float | None = None) -> int:
        now = time.time() if now_unix is None else float(now_unix)
        today = _utc_day(now)
        with self._state_lock():
            data = self._read_locked()
            rules = data.setdefault("rules", {})
            entry = rules.get(rule_name) or {}
            entry_day = str(entry.get("day") or "")
            day_count = (int(entry.get("day_count", 0) or 0) if entry_day == today else 0) + 1
            rules[rule_name] = {
                "last_fired_unix": now,
                "day": today,
                "day_count": day_count,
            }
            self._write_locked(data)
            return day_count
