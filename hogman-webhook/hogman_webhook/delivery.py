"""Hardened outbound HTTP(S) webhook delivery (no redirects, no secret/body logging, retries)."""

from __future__ import annotations

import json
import logging
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from hogman_webhook.config import ConfigError, WebhookRule, resolve_auth_header
from hogman_webhook.state import RateLimitStateStore

logger = logging.getLogger("hogman_webhook.delivery")

MAX_RESPONSE_DISCARD_BYTES = 4096
MAX_BACKOFF_SECS = 30.0

# Explicit allowlist of metadata-only keys allowed in payload_mode = "event" (NEVER raw PO Box payloads).
_SAFE_EVENT_META_KEYS = frozenset(
    {
        "pen",
        "group_id",
        "app",
        "msg_id",
        "sender_peer_id",
        "sender_handle",
        "sender_device_name",
        "peer_id",
        "handle",
        "device_name",
        "owner_epoch",
        "gmk_epoch",
        "dir_seq",
        "directory_etag",
        "share_slug",
        "fqdn",
        "slug",
        "host_peer_id",
        "action",
        "name",
        "service",
        "state",
        "reason",
        "sent_at_unix",
        "received_at_unix",
    }
)


class RedirectBlockedError(urllib.error.URLError):
    """Raised unconditionally whenever a webhook endpoint returns any 3xx redirect."""

    def __init__(self, code: int) -> None:
        self.code = code
        super().__init__(f"HTTP {code} redirect blocked fail-closed")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise RedirectBlockedError(code)


@dataclass(frozen=True, slots=True)
class DeliveryResult:
    rule: str
    outcome: str  # "delivered" | "dry_run" | "rate_limited" | "failed"
    status_code: int | None = None
    attempts: int = 0
    latency_ms: int = 0
    reason: str | None = None
    day_count: int | None = None
    retry_after_s: float = 0.0

    @property
    def ok_2xx(self) -> bool:
        return self.outcome == "delivered" and self.status_code is not None and 200 <= self.status_code < 300


def build_payload_bytes(
    rule: WebhookRule,
    *,
    event_meta: dict[str, Any] | None = None,
    trigger: str = "event",
    now_unix: float | None = None,
) -> bytes:
    """Build outbound request body strictly honoring payload_mode ('fixed' vs metadata-only 'event')."""
    if rule.payload_mode == "fixed":
        return rule.fixed_body.encode("utf-8")

    ts = int(time.time() if now_unix is None else now_unix)
    body: dict[str, Any] = {
        "rule": rule.name,
        "pen": rule.pen,
        "event": rule.event,
        "trigger": trigger,
        "triggered_at_unix": ts,
    }
    if event_meta:
        safe_meta: dict[str, Any] = {}
        for k, v in event_meta.items():
            if k in _SAFE_EVENT_META_KEYS and isinstance(v, (str, int, float, bool)):
                safe_meta[k] = v
        if safe_meta:
            body["meta"] = safe_meta
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _parse_retry_after(headers: Any) -> float | None:
    if headers is None:
        return None
    raw = headers.get("Retry-After")
    if not raw:
        return None
    try:
        val = float(str(raw).strip())
        if val >= 0:
            return min(val, MAX_BACKOFF_SECS)
    except ValueError:
        return None
    return None


def _build_opener() -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    # Explicitly disable env proxies so HTTP_PROXY/HTTPS_PROXY cannot silently divert auth headers.
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
        _NoRedirectHandler(),
    )


def deliver_webhook(
    rule: WebhookRule,
    *,
    state_store: RateLimitStateStore,
    event_meta: dict[str, Any] | None = None,
    trigger: str = "event",
    dry_run: bool = False,
    now_fn: Callable[[], float] = time.time,
    sleep_fn: Callable[[float], None] = time.sleep,
    backoff_base_s: float = 1.0,
    env: dict[str, str] | None = None,
) -> DeliveryResult:
    """Deliver one webhook under per-rule lock with rate limiting, retries, and zero secret logging."""
    try:
        auth_pair = resolve_auth_header(rule, env=env)
    except ConfigError as exc:
        logger.error("rule=%s host=%s outcome=config_error detail=%s", rule.name, rule.host_label, exc)
        return DeliveryResult(rule=rule.name, outcome="failed", reason=str(exc))

    payload_bytes = build_payload_bytes(rule, event_meta=event_meta, trigger=trigger, now_unix=now_fn())

    with state_store.rule_lock(rule.name):
        now = now_fn()
        rl = state_store.check_rate_limit(
            rule.name,
            min_interval_secs=rule.min_interval_secs,
            max_per_day=rule.max_per_day,
            now_unix=now,
        )
        if not rl.allowed:
            logger.info(
                "rule=%s host=%s outcome=rate_limited reason=%s retry_after_s=%s day_count=%s",
                rule.name,
                rule.host_label,
                rl.reason,
                rl.retry_after_s,
                rl.day_count,
            )
            return DeliveryResult(
                rule=rule.name,
                outcome="rate_limited",
                reason=rl.reason,
                day_count=rl.day_count,
                retry_after_s=rl.retry_after_s,
            )

        if dry_run:
            logger.info(
                "rule=%s host=%s outcome=dry_run bytes=%d mode=%s",
                rule.name,
                rule.host_label,
                len(payload_bytes),
                rule.payload_mode,
            )
            return DeliveryResult(
                rule=rule.name,
                outcome="dry_run",
                status_code=None,
                attempts=0,
                day_count=rl.day_count,
            )

        opener = _build_opener()
        headers = {
            "Content-Type": rule.content_type,
            "User-Agent": "hogman-webhook/0.1",
        }
        if auth_pair is not None:
            headers[auth_pair[0]] = auth_pair[1]

        total_attempts = rule.max_retries + 1
        attempts_made = 0
        last_status: int | None = None
        last_reason: str = "delivery_failed"
        start_mono = time.monotonic()

        for attempt in range(1, total_attempts + 1):
            attempts_made = attempt
            req = urllib.request.Request(
                url=rule.url,
                data=payload_bytes,
                headers=headers,
                method=rule.method,
            )
            try:
                with opener.open(req, timeout=rule.timeout_secs) as resp:
                    status = int(getattr(resp, "status", resp.getcode()))
                    # Read bounded bytes and discard immediately; never log response bodies.
                    resp.read(MAX_RESPONSE_DISCARD_BYTES)
                latency_ms = int((time.monotonic() - start_mono) * 1000)
                if 200 <= status < 300:
                    new_count = state_store.record_success(rule.name, now_unix=now_fn())
                    logger.info(
                        "rule=%s host=%s outcome=delivered status=%d attempts=%d latency_ms=%d day_count=%d",
                        rule.name,
                        rule.host_label,
                        status,
                        attempt,
                        latency_ms,
                        new_count,
                    )
                    return DeliveryResult(
                        rule=rule.name,
                        outcome="delivered",
                        status_code=status,
                        attempts=attempt,
                        latency_ms=latency_ms,
                        day_count=new_count,
                    )
                last_status = status
                last_reason = f"http_{status}"
                break
            except RedirectBlockedError as exc:
                latency_ms = int((time.monotonic() - start_mono) * 1000)
                logger.warning(
                    "rule=%s host=%s outcome=failed status=%d attempts=%d latency_ms=%d reason=redirect_blocked",
                    rule.name,
                    rule.host_label,
                    exc.code,
                    attempt,
                    latency_ms,
                )
                return DeliveryResult(
                    rule=rule.name,
                    outcome="failed",
                    status_code=exc.code,
                    attempts=attempt,
                    latency_ms=latency_ms,
                    reason="redirect_blocked",
                )
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                try:
                    exc.read(MAX_RESPONSE_DISCARD_BYTES)
                except Exception:
                    pass
                retry_after = _parse_retry_after(exc.headers)
                try:
                    exc.close()
                except Exception:
                    pass
                last_status = status
                last_reason = f"http_{status}"
                retryable = status == 429 or (500 <= status < 600)
                if not retryable or attempt >= total_attempts:
                    break
                delay = (
                    retry_after
                    if retry_after is not None
                    else min(backoff_base_s * (2 ** (attempt - 1)), MAX_BACKOFF_SECS)
                )
                logger.warning(
                    "rule=%s host=%s status=%d attempt=%d/%d retrying_in_s=%.2f",
                    rule.name,
                    rule.host_label,
                    status,
                    attempt,
                    total_attempts,
                    delay,
                )
                sleep_fn(delay)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_status = None
                last_reason = f"network_error:{type(exc).__name__}"
                if attempt >= total_attempts:
                    break
                delay = min(backoff_base_s * (2 ** (attempt - 1)), MAX_BACKOFF_SECS)
                logger.warning(
                    "rule=%s host=%s outcome=retryable_error err=%s attempt=%d/%d retrying_in_s=%.2f",
                    rule.name,
                    rule.host_label,
                    type(exc).__name__,
                    attempt,
                    total_attempts,
                    delay,
                )
                sleep_fn(delay)

        latency_ms = int((time.monotonic() - start_mono) * 1000)
        logger.error(
            "rule=%s host=%s outcome=failed status=%s attempts=%d latency_ms=%d reason=%s",
            rule.name,
            rule.host_label,
            last_status,
            attempts_made,
            latency_ms,
            last_reason,
        )
        return DeliveryResult(
            rule=rule.name,
            outcome="failed",
            status_code=last_status,
            attempts=attempts_made,
            latency_ms=latency_ms,
            reason=last_reason,
        )
