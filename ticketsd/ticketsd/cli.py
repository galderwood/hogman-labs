"""Thin CLI (`python3 -m ticketsd.cli`) for humans and operators."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .client import TicketClientError, UdsHttpClient


def _load_token(args: argparse.Namespace) -> str | None:
    token_file = args.token_file or os.environ.get("TICKETSD_TOKEN_FILE")
    if token_file:
        return Path(token_file).read_text(encoding="utf-8").strip()
    return os.environ.get("TICKETSD_TOKEN")


def _build_client(args: argparse.Namespace) -> UdsHttpClient:
    sock = args.socket or os.environ.get("TICKETSD_SOCKET")
    tcp = args.tcp or os.environ.get("TICKETSD_TCP")
    token = _load_token(args)
    if not sock and not tcp:
        sock = "/run/tickets/local/tickets-local.sock"
    return UdsHttpClient(socket_path=sock if not tcp else None, tcp_host_port=tcp, bearer_token=token)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tk", description="CLI for user-space Hogman ticketsd.")
    parser.add_argument("--socket", default=None, help="Unix socket path (default: $TICKETSD_SOCKET)")
    parser.add_argument("--tcp", default=None, help="Loopback TCP host:port (e.g., from hogman dial --bind 127.0.0.1:0 --http)")
    parser.add_argument("--token-file", default=None, help="Path to 0400 file containing Bearer token (preferred over $TICKETSD_TOKEN)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("whoami")

    p_create = sub.add_parser("create")
    p_create.add_argument("--title", required=True)
    p_create.add_argument("--spec", required=True)
    p_create.add_argument("--kind", default="work", choices=["work", "human_approval"])
    p_create.add_argument("--parent-id", default=None)
    p_create.add_argument("--check", action="append", default=[], dest="checks")
    p_create.add_argument("--priority", type=int, default=2)
    p_create.add_argument("--max-attempts", type=int, default=3)

    p_list = sub.add_parser("list")
    p_list.add_argument("--status", default=None)
    p_list.add_argument("--kind", default=None)
    p_list.add_argument("--owner", default=None)
    p_list.add_argument("--claimable", action="store_true")

    p_show = sub.add_parser("show")
    p_show.add_argument("ticket_id")

    p_claim = sub.add_parser("claim")
    p_claim.add_argument("ticket_id")
    p_claim.add_argument("--expected-version", type=int, default=None)
    p_claim.add_argument("--lease-seconds", type=int, default=None)

    p_release = sub.add_parser("release")
    p_release.add_argument("ticket_id")
    p_release.add_argument("--reason", default="released")
    p_release.add_argument("--expected-version", type=int, default=None)

    p_submit = sub.add_parser("submit")
    p_submit.add_argument("ticket_id")
    p_submit.add_argument("--summary", required=True)
    p_submit.add_argument("--artifact-id", action="append", default=[], dest="artifact_ids")
    p_submit.add_argument("--workspace-artifact-id", default=None)
    p_submit.add_argument("--expected-version", type=int, default=None)

    p_verify = sub.add_parser("verify")
    p_verify.add_argument("ticket_id")
    p_verify.add_argument("--verdict", required=True, choices=["pass", "reject"])
    p_verify.add_argument("--reason", required=True)
    p_verify.add_argument("--expected-version", type=int, default=None)

    p_esc = sub.add_parser("escalate")
    p_esc.add_argument("ticket_id")
    p_esc.add_argument("--reason", required=True)
    p_esc.add_argument("--question", required=True)
    p_esc.add_argument("--expected-version", type=int, default=None)

    p_decide = sub.add_parser("decide")
    p_decide.add_argument("ticket_id")
    p_decide.add_argument("--action", required=True, choices=["approve", "reopen", "cancel"])
    p_decide.add_argument("--note", required=True)
    p_decide.add_argument("--extra-attempts", type=int, default=0)

    p_cmt = sub.add_parser("comment")
    p_cmt.add_argument("ticket_id")
    p_cmt.add_argument("--body", required=True)

    p_art_put = sub.add_parser("artifact-put")
    p_art_put.add_argument("ticket_id")
    p_art_put.add_argument("file", type=Path)

    p_art_get = sub.add_parser("artifact-get")
    p_art_get.add_argument("artifact_id")
    p_art_get.add_argument("--out", type=Path, required=True)

    p_watch = sub.add_parser("watch")
    p_watch.add_argument("--since-seq", type=int, default=0)
    p_watch.add_argument("--ticket-id", default=None)
    p_watch.add_argument("--max-events", type=int, default=0)
    p_watch.add_argument("--timeout-s", type=float, default=60.0)

    args = parser.parse_args(argv)
    client = _build_client(args)
    try:
        out: Any
        if args.cmd == "whoami":
            out = client.whoami()
        elif args.cmd == "create":
            out = client.create_ticket(
                title=args.title,
                spec=args.spec,
                kind=args.kind,
                parent_id=args.parent_id,
                acceptance_checks=args.checks,
                priority=args.priority,
                max_attempts=args.max_attempts,
            )
        elif args.cmd == "list":
            out = client.list_tickets(status=args.status, kind=args.kind, owner=args.owner, claimable=args.claimable)
        elif args.cmd == "show":
            out = client.get_ticket(args.ticket_id)
        elif args.cmd == "claim":
            out = client.claim_ticket(
                args.ticket_id, expected_version=args.expected_version, lease_seconds=args.lease_seconds
            )
        elif args.cmd == "release":
            out = client.release_ticket(args.ticket_id, reason=args.reason, expected_version=args.expected_version)
        elif args.cmd == "submit":
            out = client.submit_ticket(
                args.ticket_id,
                summary=args.summary,
                sensor_report={"passed": True, "source": "cli"},
                artifact_ids=args.artifact_ids,
                workspace_artifact_id=args.workspace_artifact_id,
                expected_version=args.expected_version,
            )
        elif args.cmd == "verify":
            out = client.verify_ticket(
                args.ticket_id, verdict=args.verdict, reason=args.reason, expected_version=args.expected_version
            )
        elif args.cmd == "escalate":
            out = client.escalate_ticket(
                args.ticket_id, reason=args.reason, question=args.question, expected_version=args.expected_version
            )
        elif args.cmd == "decide":
            out = client.human_decide(
                args.ticket_id, action=args.action, note=args.note, extra_attempts=args.extra_attempts
            )
        elif args.cmd == "comment":
            out = client.add_comment(args.ticket_id, body=args.body)
        elif args.cmd == "artifact-put":
            out = client.put_artifact(args.ticket_id, filename=args.file.name, data=args.file.read_bytes())
        elif args.cmd == "artifact-get":
            meta, raw = client.get_artifact(args.artifact_id)
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_bytes(raw)
            out = {"saved_to": str(args.out), **meta, "size_bytes": len(raw)}
        elif args.cmd == "watch":
            for ev in client.watch_events(
                since_seq=args.since_seq,
                ticket_id=args.ticket_id,
                max_events=args.max_events,
                timeout_s=args.timeout_s,
            ):
                print(json.dumps(ev), flush=True)
            return 0
        else:
            raise ValueError(f"Unknown command {args.cmd}")
        print(json.dumps(out, indent=2))
        return 0
    except TicketClientError as exc:
        print(json.dumps({"error": str(exc), "status": exc.status, "body": exc.body}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
