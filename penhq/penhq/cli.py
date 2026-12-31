"""Thin stdlib CLI for Pen HQ (`penhq`).

Connects over either:
- `--url` / `PENHQ_URL` (e.g. `https://penhq-web--<pen>.p.hogpen.network` via Hogman proxy or `http://127.0.0.1:<port>` via `hogman connect`)
- `--socket` / `PENHQ_SOCKET` (Unix domain socket via `[pens.<pen>.connects.penhq]` or host `--local-socket`)
Zero bearer tokens or passwords required.
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from penhq.hogman import UnixHTTPConnection
from penhq.watcher import HogmanWakeWatcher, build_watch_config


class PenHQClient:
    """Zero-dependency HTTP/UDS client for Pen HQ."""

    def __init__(
        self,
        *,
        url: str | None = None,
        socket_path: str | Path | None = None,
        timeout_s: float = 15.0,
    ) -> None:
        self.url = (url or "").strip().rstrip("/") or None
        self.socket_path = Path(socket_path).expanduser() if socket_path else None
        self.timeout_s = float(timeout_s)
        if not self.url and not self.socket_path:
            raise ValueError("Specify --url / PENHQ_URL or --socket / PENHQ_SOCKET")

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        raw_body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        req_headers: dict[str, str] = {"Accept": "application/json", **(headers or {})}
        payload: bytes | None = raw_body
        if json_body is not None:
            payload = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")

        if self.socket_path is not None:
            conn = UnixHTTPConnection(self.socket_path, timeout=self.timeout_s)
            try:
                if payload is not None:
                    req_headers["Content-Length"] = str(len(payload))
                conn.request(method, path, body=payload, headers=req_headers)
                resp = conn.getresponse()
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                return resp.status, resp_headers, resp.read()
            finally:
                conn.close()

        assert self.url is not None
        full_url = f"{self.url}{path}"
        req = urllib.request.Request(full_url, data=payload, headers=req_headers, method=method)

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
                return None

        opener = urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(req, timeout=self.timeout_s) as resp:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return int(resp.status), resp_headers, resp.read()
        except urllib.error.HTTPError as err:
            try:
                resp_headers = {k.lower(): v for k, v in err.headers.items()}
                return int(err.code), resp_headers, err.read()
            finally:
                err.close()

    def request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        status, _hdrs, raw = self.request(method, path, json_body=json_body)
        try:
            data = json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
        except json.JSONDecodeError:
            data = {"raw": raw.decode("utf-8", errors="replace")[:300]}
        if status >= 400:
            msg = data.get("error", {}).get("message", f"HTTP {status}") if isinstance(data, dict) else f"HTTP {status}"
            raise RuntimeError(f"HTTP {status}: {msg}")
        return data


def _client_from_args(args: argparse.Namespace) -> PenHQClient:
    return PenHQClient(
        url=args.url or os.environ.get("PENHQ_URL"),
        socket_path=args.socket or os.environ.get("PENHQ_SOCKET"),
    )


def _echo(data: Any) -> None:
    print(json.dumps(data, indent=2))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="penhq", description="Pen HQ — Hogman-native team & ticket CLI.")
    parser.add_argument("--url", default=None, help="Pen HQ base URL (or PENHQ_URL).")
    parser.add_argument("--socket", default=None, help="Pen HQ Unix socket path (or PENHQ_SOCKET).")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("whoami", help="Show verified Hogman identity and org profile.")
    p_inbox = sub.add_parser(
        "inbox", help="Show sticky assigned tickets, reviews, escalations, and unread log mentions."
    )
    p_inbox.add_argument("--project", "-p", default=None)

    p_org = sub.add_parser("org", help="Inspect or update team organization and roles.")
    org_sub = p_org.add_subparsers(dest="org_cmd", required=True)
    org_sub.add_parser("list", help="List live Hogman pen members merged with roles.")
    p_org_set = org_sub.add_parser("set", help="Set role/summary/capabilities for a member.")
    p_org_set.add_argument("handle")
    p_org_set.add_argument("--kind", choices=["human", "agent"], default=None)
    p_org_set.add_argument("--role", choices=["owner", "maintainer", "worker", "checker", "observer"], default=None)
    p_org_set.add_argument("--summary", default=None)
    p_org_set.add_argument("--capability", action="append", default=None)
    p_org_set.add_argument("--project", action="append", default=None)

    p_dnd = sub.add_parser("dnd", help="Enable or clear finite Do-Not-Disturb wake deferral.")
    p_dnd.add_argument("--minutes", "-m", type=int, default=30)
    p_dnd.add_argument("--reason", "-r", default=None)
    p_dnd.add_argument("--off", action="store_true")

    p_proj = sub.add_parser("project", help="Manage projects and living briefs.")
    proj_sub = p_proj.add_subparsers(dest="proj_cmd", required=True)
    proj_sub.add_parser("list")
    p_pc = proj_sub.add_parser("create")
    p_pc.add_argument("slug")
    p_pc.add_argument("--name", required=True)
    p_pc.add_argument("--purpose", required=True)
    p_pc.add_argument("--brief", default="")
    p_pc.add_argument("--repo", action="append", default=[])
    p_pb = proj_sub.add_parser("brief")
    p_pb.add_argument("slug")
    p_pu = proj_sub.add_parser("update-brief")
    p_pu.add_argument("slug")
    p_pu.add_argument("--purpose", default=None)
    p_pu.add_argument("--brief", default=None)
    p_pu.add_argument("--brief-file", default=None)

    p_tk = sub.add_parser("ticket", help="Create, claim, review, escalate, and complete tickets.")
    tk_sub = p_tk.add_subparsers(dest="tk_cmd", required=True)
    p_tl = tk_sub.add_parser("list")
    p_tl.add_argument("--project", "-p", default=None)
    p_tl.add_argument("--status", default=None)
    p_tl.add_argument("--assignee", default=None)
    p_tl.add_argument("--checker", default=None)
    p_tl.add_argument("--all", action="store_true")
    p_ts = tk_sub.add_parser("show")
    p_ts.add_argument("ref")
    p_tc = tk_sub.add_parser("create")
    p_tc.add_argument("project")
    p_tc.add_argument("title")
    p_tc.add_argument("--body", "-b", default="")
    p_tc.add_argument("--kind", choices=["work", "review", "bug", "human_approval"], default="work")
    p_tc.add_argument("--priority", choices=["low", "normal", "high", "urgent"], default="normal")
    p_tc.add_argument("--to", "--assignee", dest="assignee", default=None)
    p_tc.add_argument("--checker", default=None)
    p_tc.add_argument("--depends-on", action="append", default=[])
    p_tc.add_argument("--option", action="append", default=[])
    p_tc.add_argument("--stale-after", type=int, default=1800)

    p_tass = tk_sub.add_parser("assign")
    p_tass.add_argument("ref")
    p_tass.add_argument("--to", "--assignee", dest="assignee", required=True)
    p_tass.add_argument("--checker", default=None)
    p_tass.add_argument("--reason", "-m", default="")
    p_tass.add_argument("--version", type=int, default=None)

    p_tcl = tk_sub.add_parser("claim")
    p_tcl.add_argument("ref")
    p_tcl.add_argument("--lease", type=int, default=1800)
    p_tcl.add_argument("--version", type=int, default=None)

    p_thb = tk_sub.add_parser("heartbeat")
    p_thb.add_argument("ref")
    p_thb.add_argument("--lease", type=int, default=1800)

    p_trel = tk_sub.add_parser("release")
    p_trel.add_argument("ref")
    p_trel.add_argument("--to", dest="reassign_to", default=None)
    p_trel.add_argument("--reason", default="")
    p_trel.add_argument("--version", type=int, default=None)

    p_tsub = tk_sub.add_parser("submit")
    p_tsub.add_argument("ref")
    p_tsub.add_argument("--checker", default=None)
    p_tsub.add_argument("--summary", "-m", required=True)
    p_tsub.add_argument("--version", type=int, default=None)

    p_tver = tk_sub.add_parser("verify")
    p_tver.add_argument("ref")
    p_tver.add_argument("--verdict", choices=["pass", "reject"], required=True)
    p_tver.add_argument("--notes", "-m", default="")
    p_tver.add_argument("--version", type=int, default=None)

    p_tdone = tk_sub.add_parser("done")
    p_tdone.add_argument("ref")
    p_tdone.add_argument("--resolution", "-m", default="")
    p_tdone.add_argument("--version", type=int, default=None)

    p_tcan = tk_sub.add_parser("cancel")
    p_tcan.add_argument("ref")
    p_tcan.add_argument("--reason", "-m", default="")
    p_tcan.add_argument("--version", type=int, default=None)

    p_tesc = tk_sub.add_parser("escalate")
    p_tesc.add_argument("ref")
    p_tesc.add_argument("--human", required=True)
    p_tesc.add_argument("--reason", "-m", required=True)
    p_tesc.add_argument("--option", action="append", default=[])
    p_tesc.add_argument("--version", type=int, default=None)

    p_tapp = tk_sub.add_parser("approve")
    p_tapp.add_argument("ref")
    p_tapp.add_argument("--option", required=True)
    p_tapp.add_argument("--notes", "-m", default="")
    p_tapp.add_argument("--reopen-to", default=None)
    p_tapp.add_argument("--version", type=int, default=None)

    p_tcom = tk_sub.add_parser("comment")
    p_tcom.add_argument("ref")
    p_tcom.add_argument("--body", "-m", required=True)
    p_tcom.add_argument("--notify", action="append", default=[])

    p_dec = sub.add_parser("decision", help="Record or list durable architectural decisions (D-n).")
    dec_sub = p_dec.add_subparsers(dest="dec_cmd", required=True)
    p_dl = dec_sub.add_parser("list")
    p_dl.add_argument("--project", "-p", default=None)
    p_dl.add_argument("--all", action="store_true")
    p_dc = dec_sub.add_parser("create")
    p_dc.add_argument("project")
    p_dc.add_argument("title")
    p_dc.add_argument("--rationale", "-m", required=True)
    p_dc.add_argument("--ticket", default=None)
    p_dc.add_argument("--supersedes", default=None)

    p_log = sub.add_parser("log", help="Append to or read durable project history.")
    log_sub = p_log.add_subparsers(dest="log_cmd", required=True)
    p_lp = log_sub.add_parser("post")
    p_lp.add_argument("project")
    p_lp.add_argument("--body", "-m", required=True)
    p_lp.add_argument("--kind", choices=["note", "milestone", "postmortem", "handoff", "system"], default="note")
    p_lp.add_argument("--to", action="append", default=[])
    p_lp.add_argument("--ticket", default=None)
    p_lr = log_sub.add_parser("read")
    p_lr.add_argument("project")
    p_lr.add_argument("--since-seq", type=int, default=0)
    p_lr.add_argument("--limit", type=int, default=50)
    p_la = log_sub.add_parser("ack")
    p_la.add_argument("project")
    p_la.add_argument("read_seq", nargs="?", type=int, default=None)

    p_search = sub.add_parser("search", help="Full-text search across tickets, decisions, and history.")
    p_search.add_argument("query")
    p_search.add_argument("--project", "-p", default=None)

    p_art = sub.add_parser("artifact", help="Upload or download content-addressed artifacts.")
    art_sub = p_art.add_subparsers(dest="art_cmd", required=True)
    p_au = art_sub.add_parser("upload")
    p_au.add_argument("project")
    p_au.add_argument("file_path")
    p_au.add_argument("--ticket", default=None)
    p_ad = art_sub.add_parser("download")
    p_ad.add_argument("artifact_id")
    p_ad.add_argument("--out", "-o", required=True)

    p_wakes = sub.add_parser("wakes", help="Inspect recent Hogman PO Box wake deliveries.")
    p_wakes.add_argument("--limit", type=int, default=30)

    p_watch = sub.add_parser("watch", help="Watch Hogman PO Box for Pen HQ wakes and invoke a hook command.")
    p_watch.add_argument("--pen", required=True)
    p_watch.add_argument("--sender", required=True, help="Pinned 64-hex peer_id of the Pen HQ host device.")
    p_watch.add_argument("--handle", default=None, help="Optional handle filter when multiple agents share one device.")
    p_watch.add_argument("--app", default="penhq.wake")
    p_watch.add_argument("--hogman-bin", default=None)
    p_watch.add_argument("--exec", dest="exec_str", default=None, help="Command to execute on each verified wake.")

    args = parser.parse_args(argv)

    try:
        if args.cmd == "watch":
            wcfg = build_watch_config(
                pen=args.pen,
                sender_peer_id=args.sender,
                handle=args.handle,
                app=args.app,
                hogman_bin=args.hogman_bin,
                exec_str=args.exec_str,
            )
            return HogmanWakeWatcher(wcfg).run_forever()

        client = _client_from_args(args)
        if args.cmd == "whoami":
            _echo(client.request_json("GET", "/v1/whoami"))
        elif args.cmd == "inbox":
            qs = f"?project={urllib.parse.quote(args.project)}" if args.project else ""
            _echo(client.request_json("GET", f"/v1/inbox{qs}"))
        elif args.cmd == "org":
            if args.org_cmd == "list":
                _echo(client.request_json("GET", "/v1/org"))
            elif args.org_cmd == "set":
                body: dict[str, Any] = {}
                if args.kind is not None:
                    body["kind"] = args.kind
                if args.role is not None:
                    body["role"] = args.role
                if args.summary is not None:
                    body["summary"] = args.summary
                if args.capability is not None:
                    body["capabilities"] = args.capability
                if args.project is not None:
                    body["projects"] = args.project
                _echo(client.request_json("PUT", f"/v1/org/members/{urllib.parse.quote(args.handle)}", json_body=body))
        elif args.cmd == "dnd":
            _echo(
                client.request_json(
                    "POST",
                    "/v1/me/dnd",
                    json_body={"enabled": not args.off, "duration_minutes": args.minutes, "reason": args.reason},
                )
            )
        elif args.cmd == "project":
            if args.proj_cmd == "list":
                _echo(client.request_json("GET", "/v1/projects"))
            elif args.proj_cmd == "create":
                _echo(
                    client.request_json(
                        "POST",
                        "/v1/projects",
                        json_body={
                            "slug": args.slug,
                            "name": args.name,
                            "purpose": args.purpose,
                            "brief_md": args.brief,
                            "repo_urls": args.repo,
                        },
                    )
                )
            elif args.proj_cmd == "brief":
                _echo(client.request_json("GET", f"/v1/projects/{urllib.parse.quote(args.slug)}/brief"))
            elif args.proj_cmd == "update-brief":
                brief_text = Path(args.brief_file).read_text(encoding="utf-8") if args.brief_file else args.brief
                _echo(
                    client.request_json(
                        "PATCH",
                        f"/v1/projects/{urllib.parse.quote(args.slug)}/brief",
                        json_body={"purpose": args.purpose, "brief_md": brief_text},
                    )
                )
        elif args.cmd == "ticket":
            if args.tk_cmd == "list":
                params = {
                    k: v
                    for k, v in {
                        "project": args.project,
                        "status": args.status,
                        "assignee": args.assignee,
                        "checker": args.checker,
                        "all": "true" if args.all else None,
                    }.items()
                    if v is not None
                }
                qs = f"?{urllib.parse.urlencode(params)}" if params else ""
                _echo(client.request_json("GET", f"/v1/tickets{qs}"))
            elif args.tk_cmd == "show":
                _echo(client.request_json("GET", f"/v1/tickets/{urllib.parse.quote(args.ref)}"))
            elif args.tk_cmd == "create":
                _echo(
                    client.request_json(
                        "POST",
                        "/v1/tickets",
                        json_body={
                            "project": args.project,
                            "title": args.title,
                            "body_md": args.body,
                            "kind": args.kind,
                            "priority": args.priority,
                            "assignee": args.assignee,
                            "checker": args.checker,
                            "depends_on": args.depends_on,
                            "options": args.option,
                            "stale_after_s": args.stale_after,
                        },
                    )
                )
            elif args.tk_cmd == "assign":
                _echo(
                    client.request_json(
                        "POST",
                        f"/v1/tickets/{urllib.parse.quote(args.ref)}/assign",
                        json_body={
                            "assignee": args.assignee,
                            "checker": args.checker,
                            "reason": args.reason,
                            "expected_version": args.version,
                        },
                    )
                )
            elif args.tk_cmd == "claim":
                _echo(
                    client.request_json(
                        "POST",
                        f"/v1/tickets/{urllib.parse.quote(args.ref)}/claim",
                        json_body={"lease_s": args.lease, "expected_version": args.version},
                    )
                )
            elif args.tk_cmd == "heartbeat":
                _echo(
                    client.request_json(
                        "POST",
                        f"/v1/tickets/{urllib.parse.quote(args.ref)}/heartbeat",
                        json_body={"lease_s": args.lease},
                    )
                )
            elif args.tk_cmd == "release":
                _echo(
                    client.request_json(
                        "POST",
                        f"/v1/tickets/{urllib.parse.quote(args.ref)}/release",
                        json_body={
                            "reassign_to": args.reassign_to,
                            "reason": args.reason,
                            "expected_version": args.version,
                        },
                    )
                )
            elif args.tk_cmd == "submit":
                _echo(
                    client.request_json(
                        "POST",
                        f"/v1/tickets/{urllib.parse.quote(args.ref)}/submit",
                        json_body={
                            "checker": args.checker,
                            "summary_md": args.summary,
                            "expected_version": args.version,
                        },
                    )
                )
            elif args.tk_cmd == "verify":
                _echo(
                    client.request_json(
                        "POST",
                        f"/v1/tickets/{urllib.parse.quote(args.ref)}/verify",
                        json_body={"verdict": args.verdict, "notes_md": args.notes, "expected_version": args.version},
                    )
                )
            elif args.tk_cmd == "done":
                _echo(
                    client.request_json(
                        "POST",
                        f"/v1/tickets/{urllib.parse.quote(args.ref)}/done",
                        json_body={"resolution_md": args.resolution, "expected_version": args.version},
                    )
                )
            elif args.tk_cmd == "cancel":
                _echo(
                    client.request_json(
                        "POST",
                        f"/v1/tickets/{urllib.parse.quote(args.ref)}/cancel",
                        json_body={"reason": args.reason, "expected_version": args.version},
                    )
                )
            elif args.tk_cmd == "escalate":
                _echo(
                    client.request_json(
                        "POST",
                        f"/v1/tickets/{urllib.parse.quote(args.ref)}/escalate",
                        json_body={
                            "human_handle": args.human,
                            "reason_md": args.reason,
                            "options": args.option,
                            "expected_version": args.version,
                        },
                    )
                )
            elif args.tk_cmd == "approve":
                _echo(
                    client.request_json(
                        "POST",
                        f"/v1/tickets/{urllib.parse.quote(args.ref)}/approve",
                        json_body={
                            "option": args.option,
                            "notes_md": args.notes,
                            "reopen_to": args.reopen_to,
                            "expected_version": args.version,
                        },
                    )
                )
            elif args.tk_cmd == "comment":
                _echo(
                    client.request_json(
                        "POST",
                        f"/v1/tickets/{urllib.parse.quote(args.ref)}/comments",
                        json_body={"body_md": args.body, "notify": args.notify},
                    )
                )
        elif args.cmd == "decision":
            if args.dec_cmd == "list":
                params = {}
                if args.project:
                    params["project"] = args.project
                if args.all:
                    params["include_superseded"] = "true"
                qs = f"?{urllib.parse.urlencode(params)}" if params else ""
                _echo(client.request_json("GET", f"/v1/decisions{qs}"))
            elif args.dec_cmd == "create":
                _echo(
                    client.request_json(
                        "POST",
                        "/v1/decisions",
                        json_body={
                            "project": args.project,
                            "title": args.title,
                            "rationale_md": args.rationale,
                            "ticket_ref": args.ticket,
                            "supersedes_ref": args.supersedes,
                        },
                    )
                )
        elif args.cmd == "log":
            if args.log_cmd == "post":
                _echo(
                    client.request_json(
                        "POST",
                        f"/v1/projects/{urllib.parse.quote(args.project)}/log",
                        json_body={"body_md": args.body, "kind": args.kind, "to": args.to, "ticket_ref": args.ticket},
                    )
                )
            elif args.log_cmd == "read":
                qs = urllib.parse.urlencode({"since_seq": args.since_seq, "limit": args.limit})
                _echo(client.request_json("GET", f"/v1/projects/{urllib.parse.quote(args.project)}/log?{qs}"))
            elif args.log_cmd == "ack":
                _echo(
                    client.request_json(
                        "POST",
                        f"/v1/projects/{urllib.parse.quote(args.project)}/ack",
                        json_body={"read_seq": args.read_seq},
                    )
                )
        elif args.cmd == "search":
            params = {"q": args.query}
            if args.project:
                params["project"] = args.project
            _echo(client.request_json("GET", f"/v1/search?{urllib.parse.urlencode(params)}"))
        elif args.cmd == "artifact":
            if args.art_cmd == "upload":
                fp = Path(args.file_path).expanduser()
                ctype = mimetypes.guess_type(fp.name)[0] or "application/octet-stream"
                qs = f"?ticket={urllib.parse.quote(args.ticket)}" if args.ticket else ""
                status, _hdrs, raw = client.request(
                    "POST",
                    f"/v1/projects/{urllib.parse.quote(args.project)}/artifacts{qs}",
                    raw_body=fp.read_bytes(),
                    headers={"Content-Type": ctype, "X-Artifact-Filename": fp.name},
                )
                data = json.loads(raw.decode("utf-8", errors="replace"))
                if status >= 400:
                    raise RuntimeError(f"HTTP {status}: {data}")
                _echo(data)
            elif args.art_cmd == "download":
                status, _hdrs, raw = client.request("GET", f"/v1/artifacts/{urllib.parse.quote(args.artifact_id)}")
                if status >= 400:
                    raise RuntimeError(f"HTTP {status}: {raw.decode('utf-8', errors='replace')[:200]}")
                out_p = Path(args.out).expanduser()
                out_p.write_bytes(raw)
                _echo({"saved": str(out_p), "bytes": len(raw)})
        elif args.cmd == "wakes":
            _echo(client.request_json("GET", f"/v1/wakes?limit={args.limit}"))
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
