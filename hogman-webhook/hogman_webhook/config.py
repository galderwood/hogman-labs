"""Strict 0600 TOML configuration loading and security validation for hogman-webhook."""

from __future__ import annotations

import os
import re
import stat
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_RULE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_PEN_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_APP_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,63}$")
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX_32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

VALID_EVENTS = frozenset(
    {
        "pobox_direct_received",
        "member_joined",
        "member_revoked",
        "directory_updated",
        "share_updated",
        "stream_share_updated",
        "shout_received",
        "pen_revoked",
        "dial_state_changed",
    }
)

VALID_PAYLOAD_MODES = frozenset({"fixed", "event"})
VALID_METHODS = frozenset({"POST", "PUT"})

_ALLOWED_TOP_KEYS = frozenset({"state_file", "hogman_bin", "rules"})
_ALLOWED_RULE_KEYS = frozenset(
    {
        "pen",
        "event",
        "app",
        "allow_senders",
        "match_target",
        "url",
        "allow_loopback_http",
        "auth_header_name",
        "auth_header_env",
        "auth_header_file",
        "method",
        "content_type",
        "payload_mode",
        "fixed_body",
        "min_interval_secs",
        "max_per_day",
        "delete_after_2xx",
        "timeout_secs",
        "max_retries",
    }
)

DEFAULT_FIXED_BODY = '{"event":"hogman.webhook"}'
MAX_FIXED_BODY_BYTES = 64 * 1024


class ConfigError(ValueError):
    """Raised when webhooks.toml or a secret file fails fail-closed validation."""


def is_valid_hex64(value: str) -> bool:
    return bool(_HEX_64_RE.fullmatch(value))


def is_valid_hex32(value: str) -> bool:
    return bool(_HEX_32_RE.fullmatch(value))


def is_valid_pen_slug(value: str) -> bool:
    return bool(_PEN_SLUG_RE.fullmatch(value))


def is_valid_rule_name(value: str) -> bool:
    return bool(_RULE_NAME_RE.fullmatch(value))


def is_valid_app_name(value: str) -> bool:
    return bool(_APP_NAME_RE.fullmatch(value))


def _contains_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def verify_private_file(path: Path, *, label: str = "file") -> None:
    """Fail closed if path is missing, a symlink, non-regular, wrong UID, or group/world-accessible."""
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise ConfigError(f"{label} does not exist: {path}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot stat {label} ({path}): {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise ConfigError(f"refusing symlink {label}: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"refusing non-regular {label}: {path}")
    if os.name == "posix":
        my_uid = os.getuid()
        if st.st_uid != my_uid:
            raise ConfigError(f"refusing {label} owned by uid {st.st_uid} (expected {my_uid}): {path}")
        if (st.st_mode & 0o077) != 0:
            mode = oct(st.st_mode & 0o777)
            raise ConfigError(f"refusing group/world-accessible {label} (mode {mode}, require 0600): {path}")


def validate_webhook_url(raw_url: str, *, allow_loopback_http: bool = False) -> tuple[str, str]:
    """Validate operator-configured webhook URL fail-closed and return (normalized_url, safe_host_label)."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ConfigError("url must be a non-empty string")
    url = raw_url.strip()
    if _contains_control_chars(url):
        raise ConfigError("url must not contain control characters")
    parsed = urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError("url must not embed credentials; use auth_header_env or auth_header_file")
    if parsed.fragment:
        raise ConfigError("url must not include a #fragment")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ConfigError("url must include a host")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ConfigError(f"url has invalid port: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError(f"url port out of range: {port}")

    if scheme == "https":
        pass
    elif scheme == "http":
        if not allow_loopback_http:
            raise ConfigError("non-https url rejected (set allow_loopback_http = true strictly for 127.0.0.1 / ::1)")
        if host not in ("127.0.0.1", "::1"):
            raise ConfigError(
                f"allow_loopback_http only permits literal 127.0.0.1 or ::1 (rejected host {host!r}; localhost is forbidden)"
            )
    else:
        raise ConfigError(f"unsupported url scheme {scheme!r} (only https:// or loopback http:// allowed)")

    host_label = f"[{host}]" if ":" in host else host
    if port is not None:
        host_label = f"{host_label}:{port}"
    return url, host_label


@dataclass(frozen=True, slots=True)
class WebhookRule:
    name: str
    pen: str
    event: str
    url: str
    host_label: str
    allow_loopback_http: bool = False
    app: str | None = None
    allow_senders: tuple[str, ...] = ()
    match_target: str | None = None
    auth_header_name: str = "Authorization"
    auth_header_env: str | None = None
    auth_header_file: Path | None = None
    method: str = "POST"
    content_type: str = "application/json"
    payload_mode: str = "fixed"
    fixed_body: str = DEFAULT_FIXED_BODY
    min_interval_secs: float = 60.0
    max_per_day: int = 200
    delete_after_2xx: bool = False
    timeout_secs: float = 15.0
    max_retries: int = 3


@dataclass(frozen=True, slots=True)
class WebhookConfig:
    config_path: Path
    state_file: Path
    hogman_bin: str | None
    rules: dict[str, WebhookRule]


def resolve_auth_header(rule: WebhookRule, *, env: dict[str, str] | None = None) -> tuple[str, str] | None:
    """Resolve optional auth header (name, value) fail-closed with zero secret logging."""
    if rule.auth_header_env is not None:
        environ = os.environ if env is None else env
        val = environ.get(rule.auth_header_env, "")
        val = val.strip()
        if not val:
            raise ConfigError(f"rule '{rule.name}': environment variable {rule.auth_header_env!r} is unset or empty")
        if _contains_control_chars(val):
            raise ConfigError(f"rule '{rule.name}': auth header from env contains control characters")
        return rule.auth_header_name, val

    if rule.auth_header_file is not None:
        verify_private_file(rule.auth_header_file, label=f"rule '{rule.name}' auth_header_file")
        try:
            raw = rule.auth_header_file.read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigError(f"rule '{rule.name}': cannot read auth_header_file: {exc}") from exc
        val = raw.rstrip("\r\n").strip()
        if not val:
            raise ConfigError(f"rule '{rule.name}': auth_header_file is empty")
        if _contains_control_chars(val):
            raise ConfigError(f"rule '{rule.name}': auth_header_file contains control characters")
        return rule.auth_header_name, val

    return None


def _parse_bool(raw: Any, *, field: str, rule_name: str) -> bool:
    if not isinstance(raw, bool):
        raise ConfigError(f"rule '{rule_name}': '{field}' must be a boolean")
    return raw


def _parse_number(raw: Any, *, field: str, rule_name: str) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ConfigError(f"rule '{rule_name}': '{field}' must be a number")
    return float(raw)


def _parse_int(raw: Any, *, field: str, rule_name: str) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ConfigError(f"rule '{rule_name}': '{field}' must be an integer")
    return int(raw)


def _parse_rule(name: str, raw: Any, *, config_dir: Path) -> WebhookRule:
    if not is_valid_rule_name(name):
        raise ConfigError(f"invalid rule name {name!r} (expected ^[a-z0-9][a-z0-9_-]{{0,63}}$)")
    if not isinstance(raw, dict):
        raise ConfigError(f"rule '{name}': must be a TOML table")

    unknown = sorted(set(raw.keys()) - _ALLOWED_RULE_KEYS)
    if unknown:
        raise ConfigError(f"rule '{name}': unknown key(s): {', '.join(unknown)}")

    pen = str(raw.get("pen") or "").strip().lower()
    if not is_valid_pen_slug(pen):
        raise ConfigError(f"rule '{name}': invalid or missing pen slug {pen!r}")

    event = str(raw.get("event") or "").strip().lower()
    if event not in VALID_EVENTS:
        raise ConfigError(f"rule '{name}': unsupported event {event!r} (valid: {', '.join(sorted(VALID_EVENTS))})")

    app_raw = raw.get("app")
    app: str | None = None
    if app_raw is not None:
        if event not in ("pobox_direct_received", "shout_received"):
            raise ConfigError(f"rule '{name}': 'app' is only valid for pobox_direct_received or shout_received")
        if not isinstance(app_raw, str) or not is_valid_app_name(app_raw.strip()):
            raise ConfigError(f"rule '{name}': invalid 'app' namespace {app_raw!r}")
        app = app_raw.strip()

    allow_senders_raw = raw.get("allow_senders")
    allow_senders: list[str] = []
    if allow_senders_raw is not None:
        if event not in ("pobox_direct_received", "shout_received"):
            raise ConfigError(
                f"rule '{name}': 'allow_senders' is only valid for pobox_direct_received or shout_received"
            )
        if not isinstance(allow_senders_raw, list):
            raise ConfigError(f"rule '{name}': 'allow_senders' must be a list of 64-hex peer IDs")
        for item in allow_senders_raw:
            if not isinstance(item, str) or not is_valid_hex64(item.strip().lower()):
                raise ConfigError(f"rule '{name}': invalid peer_id in allow_senders (expected 64 lowercase hex)")
            allow_senders.append(item.strip().lower())
    if event == "pobox_direct_received" and not allow_senders:
        raise ConfigError(f"rule '{name}': 'allow_senders' must be a non-empty list for pobox_direct_received rules")

    match_target_raw = raw.get("match_target")
    match_target: str | None = None
    if match_target_raw is not None:
        if event != "pobox_direct_received":
            raise ConfigError(f"rule '{name}': 'match_target' is only valid for pobox_direct_received")
        if not isinstance(match_target_raw, str) or not match_target_raw.strip():
            raise ConfigError(f"rule '{name}': 'match_target' must be a non-empty string")
        if _contains_control_chars(match_target_raw):
            raise ConfigError(f"rule '{name}': 'match_target' must not contain control characters")
        match_target = match_target_raw.strip()

    allow_loopback_http = _parse_bool(
        raw.get("allow_loopback_http", False), field="allow_loopback_http", rule_name=name
    )
    url, host_label = validate_webhook_url(raw.get("url"), allow_loopback_http=allow_loopback_http)

    auth_header_name = str(raw.get("auth_header_name", "Authorization")).strip()
    if not auth_header_name or not _HEADER_NAME_RE.fullmatch(auth_header_name):
        raise ConfigError(f"rule '{name}': invalid auth_header_name {auth_header_name!r}")

    auth_header_env_raw = raw.get("auth_header_env")
    auth_header_file_raw = raw.get("auth_header_file")
    if auth_header_env_raw is not None and auth_header_file_raw is not None:
        raise ConfigError(f"rule '{name}': set at most one of 'auth_header_env' or 'auth_header_file'")

    auth_header_env: str | None = None
    if auth_header_env_raw is not None:
        if not isinstance(auth_header_env_raw, str) or not _ENV_NAME_RE.fullmatch(auth_header_env_raw.strip()):
            raise ConfigError(f"rule '{name}': invalid auth_header_env name {auth_header_env_raw!r}")
        auth_header_env = auth_header_env_raw.strip()

    auth_header_file: Path | None = None
    if auth_header_file_raw is not None:
        if not isinstance(auth_header_file_raw, str) or not auth_header_file_raw.strip():
            raise ConfigError(f"rule '{name}': auth_header_file must be a non-empty path")
        if _contains_control_chars(auth_header_file_raw):
            raise ConfigError(f"rule '{name}': auth_header_file contains control characters")
        p = Path(auth_header_file_raw.strip()).expanduser()
        if not p.is_absolute():
            p = config_dir / p
        verify_private_file(p, label=f"rule '{name}' auth_header_file")
        auth_header_file = p

    method = str(raw.get("method", "POST")).strip().upper()
    if method not in VALID_METHODS:
        raise ConfigError(f"rule '{name}': unsupported method {method!r} (allowed: POST, PUT)")

    content_type = str(raw.get("content_type", "application/json")).strip()
    if not content_type or _contains_control_chars(content_type):
        raise ConfigError(f"rule '{name}': invalid content_type")

    payload_mode = str(raw.get("payload_mode", "fixed")).strip().lower()
    if payload_mode not in VALID_PAYLOAD_MODES:
        raise ConfigError(f"rule '{name}': payload_mode must be 'fixed' or 'event', got {payload_mode!r}")

    fixed_body_raw = raw.get("fixed_body", DEFAULT_FIXED_BODY)
    if not isinstance(fixed_body_raw, str):
        raise ConfigError(f"rule '{name}': fixed_body must be a string")
    if len(fixed_body_raw.encode("utf-8")) > MAX_FIXED_BODY_BYTES:
        raise ConfigError(f"rule '{name}': fixed_body exceeds {MAX_FIXED_BODY_BYTES} bytes")

    min_interval_secs = _parse_number(raw.get("min_interval_secs", 60), field="min_interval_secs", rule_name=name)
    if min_interval_secs < 0 or min_interval_secs > 86_400:
        raise ConfigError(f"rule '{name}': min_interval_secs must be in [0, 86400]")

    max_per_day = _parse_int(raw.get("max_per_day", 200), field="max_per_day", rule_name=name)
    if max_per_day < 1 or max_per_day > 100_000:
        raise ConfigError(f"rule '{name}': max_per_day must be in [1, 100000]")

    default_delete = event == "pobox_direct_received"
    if "delete_after_2xx" in raw:
        delete_after_2xx = _parse_bool(raw["delete_after_2xx"], field="delete_after_2xx", rule_name=name)
        if delete_after_2xx and event != "pobox_direct_received":
            raise ConfigError(f"rule '{name}': delete_after_2xx is only valid for pobox_direct_received rules")
    else:
        delete_after_2xx = default_delete

    timeout_secs = _parse_number(raw.get("timeout_secs", 15), field="timeout_secs", rule_name=name)
    if timeout_secs <= 0 or timeout_secs > 120:
        raise ConfigError(f"rule '{name}': timeout_secs must be in (0, 120]")

    max_retries = _parse_int(raw.get("max_retries", 3), field="max_retries", rule_name=name)
    if max_retries < 0 or max_retries > 5:
        raise ConfigError(f"rule '{name}': max_retries must be in [0, 5]")

    return WebhookRule(
        name=name,
        pen=pen,
        event=event,
        url=url,
        host_label=host_label,
        allow_loopback_http=allow_loopback_http,
        app=app,
        allow_senders=tuple(allow_senders),
        match_target=match_target,
        auth_header_name=auth_header_name,
        auth_header_env=auth_header_env,
        auth_header_file=auth_header_file,
        method=method,
        content_type=content_type,
        payload_mode=payload_mode,
        fixed_body=fixed_body_raw,
        min_interval_secs=min_interval_secs,
        max_per_day=max_per_day,
        delete_after_2xx=delete_after_2xx,
        timeout_secs=timeout_secs,
        max_retries=max_retries,
    )


def load_config(
    config_path: str | Path,
    *,
    state_file_override: str | Path | None = None,
    hogman_bin_override: str | None = None,
) -> WebhookConfig:
    """Load and validate a 0600 webhooks.toml file fail-closed."""
    path = Path(config_path).expanduser()
    verify_private_file(path, label="webhooks.toml")
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read webhooks.toml ({path}): {exc}") from exc

    # Strip optional UTF-8 BOM cleanly; fail closed on invalid UTF-8 / TOML.
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raw_bytes = raw_bytes[3:]
    try:
        data = tomllib.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"invalid TOML in {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError("webhooks.toml root must be a table")
    unknown_top = sorted(set(data.keys()) - _ALLOWED_TOP_KEYS)
    if unknown_top:
        raise ConfigError(f"unknown top-level key(s) in webhooks.toml: {', '.join(unknown_top)}")

    raw_rules = data.get("rules")
    if not isinstance(raw_rules, dict) or not raw_rules:
        raise ConfigError("webhooks.toml must define at least one [rules.<name>] table")

    config_dir = path.resolve().parent
    rules: dict[str, WebhookRule] = {}
    for rule_name, rule_table in raw_rules.items():
        rule = _parse_rule(rule_name, rule_table, config_dir=config_dir)
        rules[rule.name] = rule

    if state_file_override is not None:
        state_file = Path(state_file_override).expanduser()
    elif "state_file" in data:
        sf_raw = data["state_file"]
        if not isinstance(sf_raw, str) or not sf_raw.strip():
            raise ConfigError("state_file must be a non-empty path string")
        sf_p = Path(sf_raw.strip()).expanduser()
        state_file = sf_p if sf_p.is_absolute() else (config_dir / sf_p)
    else:
        state_file = config_dir / ".hogman-webhook-state.json"

    hogman_bin: str | None = None
    if hogman_bin_override is not None and hogman_bin_override.strip():
        hogman_bin = hogman_bin_override.strip()
    elif "hogman_bin" in data:
        hb_raw = data["hogman_bin"]
        if not isinstance(hb_raw, str) or not hb_raw.strip():
            raise ConfigError("hogman_bin must be a non-empty string")
        hogman_bin = hb_raw.strip()

    return WebhookConfig(
        config_path=path,
        state_file=state_file,
        hogman_bin=hogman_bin,
        rules=rules,
    )
