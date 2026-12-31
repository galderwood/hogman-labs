"""CLI entrypoint for hogman-webhook (`run`, `fire`, `validate`)."""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import signal
import sys
from typing import Any

from hogman_webhook import __version__
from hogman_webhook.config import ConfigError, load_config
from hogman_webhook.delivery import deliver_webhook
from hogman_webhook.state import RateLimitStateStore
from hogman_webhook.supervisor import WebhookSupervisor

_ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _cmd_validate(args: argparse.Namespace) -> int:
    cfg = load_config(
        args.config,
        state_file_override=args.state_file,
        hogman_bin_override=args.hogman_bin,
    )
    out = {
        "ok": True,
        "version": __version__,
        "config": str(cfg.config_path),
        "state_file": str(cfg.state_file),
        "rules": sorted(cfg.rules.keys()),
    }
    if args.json:
        print(json.dumps(out))
    else:
        print(f"OK: {len(cfg.rules)} rule(s) validated ({', '.join(out['rules'])})")
    return 0


def _resolve_fire_rule(args: argparse.Namespace) -> str | None:
    has_pos = bool(args.rule)
    has_env = args.rule_env is not None
    if has_pos == has_env:
        print(
            "hogman-webhook: fire requires exactly one of <rule> or --rule-env <ENV_VAR>",
            file=sys.stderr,
        )
        return None
    if has_env:
        env_name = str(args.rule_env).strip()
        if not _ENV_VAR_RE.match(env_name):
            print(f"hogman-webhook: invalid --rule-env name {args.rule_env!r}", file=sys.stderr)
            return None
        val = os.environ.get(env_name, "").strip()
        if not val:
            print(f"hogman-webhook: env var {env_name!r} is unset or empty", file=sys.stderr)
            return None
        return val
    return str(args.rule)


def _cmd_fire(args: argparse.Namespace) -> int:
    rule_name = _resolve_fire_rule(args)
    if rule_name is None:
        return 2
    cfg = load_config(
        args.config,
        state_file_override=args.state_file,
        hogman_bin_override=args.hogman_bin,
    )
    rule = cfg.rules.get(rule_name)
    if rule is None:
        print(f"hogman-webhook: unknown rule {rule_name!r}", file=sys.stderr)
        return 2

    store = RateLimitStateStore(cfg.state_file)
    res = deliver_webhook(
        rule,
        state_store=store,
        trigger="manual_fire",
        dry_run=bool(args.dry_run),
    )
    payload: dict[str, Any] = {
        "rule": res.rule,
        "outcome": res.outcome,
        "status_code": res.status_code,
        "attempts": res.attempts,
        "latency_ms": res.latency_ms,
        "reason": res.reason,
        "day_count": res.day_count,
        "retry_after_s": res.retry_after_s,
    }
    if args.json:
        print(json.dumps(payload))
    else:
        print(
            f"rule={res.rule} outcome={res.outcome} status={res.status_code} "
            f"attempts={res.attempts} latency_ms={res.latency_ms} reason={res.reason or '-'}"
        )

    if res.outcome in ("delivered", "dry_run"):
        return 0
    if res.outcome == "rate_limited":
        return 3
    return 1


def _cmd_run(args: argparse.Namespace) -> int:
    cfg = load_config(
        args.config,
        state_file_override=args.state_file,
        hogman_bin_override=args.hogman_bin,
    )
    sup = WebhookSupervisor(cfg)

    def _on_signal(_sig: int, _frame: Any) -> None:
        sup.request_stop()

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    logging.getLogger("hogman_webhook").info("hogman-webhook v%s supervising %d rule(s)", __version__, len(cfg.rules))
    sup.run_forever()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hogman-webhook",
        description="User-space Hogman event to outbound HTTP(S) webhook adapter.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    for name, help_text in (
        ("run", "Supervise Hogman PO Box / daemon events and fire matching webhooks."),
        ("fire", "Directly trigger (or --dry-run) one configured webhook rule."),
        ("validate", "Validate webhooks.toml permissions, URLs, and schema."),
    ):
        p = sub.add_parser(name, help=help_text)
        if name == "fire":
            p.add_argument(
                "rule",
                nargs="?",
                default=None,
                help="Rule name from [rules.<name>] in webhooks.toml (mutually exclusive with --rule-env).",
            )
            p.add_argument(
                "--rule-env",
                default=None,
                help="Read the rule name from an environment variable (e.g. PENHQ_WAKE_TARGET).",
            )
            p.add_argument("--dry-run", action="store_true", help="Validate auth & rate limits without sending HTTP.")
            p.add_argument("--json", action="store_true", help="Emit JSON result.")
        if name == "validate":
            p.add_argument("--json", action="store_true", help="Emit JSON summary.")
        p.add_argument("--config", "-c", required=True, help="Path to 0600 webhooks.toml.")
        p.add_argument("--state-file", default=None, help="Override path to 0600 rate-limit state JSON.")
        p.add_argument("--hogman-bin", default=None, help="Override path to hogman binary.")

    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [hogman-webhook] %(levelname)s %(message)s",
        stream=sys.stderr,
    )
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "validate":
            return _cmd_validate(args)
        if args.command == "fire":
            return _cmd_fire(args)
        if args.command == "run":
            return _cmd_run(args)
    except ConfigError as exc:
        print(f"hogman-webhook: config error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
