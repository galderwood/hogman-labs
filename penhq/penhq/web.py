"""Zero-login HTML Web UI for Pen HQ (authenticated by Hogman identity headers)."""

from __future__ import annotations

from html import escape
from typing import Any

from penhq.hogman import CallerIdentity

_CSS = """
:root {
  --bg: #0f1117; --panel: #171b24; --border: #262c3a; --text: #e6eaf2;
  --muted: #9aa3b2; --accent: #f97316; --ok: #22c55e; --warn: #eab308;
  --danger: #ef4444; --info: #38bdf8;
}
* { box-sizing: border-box; }
body {
  margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg); color: var(--text); line-height: 1.5;
}
header {
  display: flex; align-items: center; justify-content: space-between; gap: 16px;
  padding: 14px 24px; background: var(--panel); border-bottom: 1px solid var(--border);
  flex-wrap: wrap;
}
header nav { display: flex; gap: 16px; align-items: center; }
a { color: var(--info); text-decoration: none; }
a:hover { text-decoration: underline; }
.brand { font-weight: 700; color: var(--accent); font-size: 1.1rem; letter-spacing: 0.02em; }
.who { font-size: 0.85rem; color: var(--muted); }
main { max-width: 1120px; margin: 24px auto; padding: 0 20px 48px; }
h1, h2, h3 { margin: 0 0 12px; font-weight: 600; }
h2 { font-size: 1.15rem; margin-top: 28px; border-bottom: 1px solid var(--border); padding-bottom: 6px; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 14px; }
.card {
  background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
  padding: 14px 16px; margin-bottom: 12px;
}
.card.human { border-color: var(--accent); }
.badge {
  display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem;
  font-weight: 600; background: #262c3a; color: var(--text); margin-right: 6px;
}
.b-open { background: #1e3a5f; color: #7dd3fc; }
.b-claimed { background: #14532d; color: #86efac; }
.b-in_review { background: #422006; color: #fde047; }
.b-blocked_human { background: #7c2d12; color: #fdba74; }
.b-done { background: #1f2937; color: #9ca3af; }
.b-urgent { background: #7f1d1d; color: #fca5a5; }
.b-high { background: #78350f; color: #fcd34d; }
.meta { font-size: 0.85rem; color: var(--muted); }
.nowrap { white-space: nowrap; }
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 600; }
pre {
  background: #0b0d12; border: 1px solid var(--border); border-radius: 6px;
  padding: 12px; overflow-x: auto; white-space: pre-wrap; font-size: 0.88rem;
}
form.inline { display: inline-flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 8px; }
input[type="text"], textarea {
  background: #0b0d12; color: var(--text); border: 1px solid var(--border);
  border-radius: 6px; padding: 6px 10px; font: inherit;
}
button {
  background: var(--accent); color: #111; border: none; border-radius: 6px;
  padding: 6px 12px; font-weight: 600; cursor: pointer;
}
button.secondary { background: #2d3548; color: var(--text); }
"""


LIVE_JS = b"""(function () {
  var POLL_MS = 5000;
  var busy = false;

  function mainEl() {
    return document.querySelector("main");
  }

  function hasActiveInput(root) {
    if (!root) return false;
    var active = document.activeElement;
    if (active && root.contains(active)) {
      var tag = active.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
        return true;
      }
    }
    var fields = root.querySelectorAll("input, textarea, select");
    for (var i = 0; i < fields.length; i++) {
      var f = fields[i];
      if (f.type === "hidden" || f.type === "submit" || f.type === "button") continue;
      if (f.value !== f.defaultValue) return true;
    }
    return false;
  }

  async function checkAndRefresh() {
    var cur = mainEl();
    if (!cur || busy || document.hidden || hasActiveInput(cur)) return;
    var curVer = cur.dataset.stateVersion || "";
    busy = true;
    try {
      var resp = await fetch("/v1/state-version", { cache: "no-store", credentials: "same-origin" });
      if (!resp.ok) return;
      var data = await resp.json();
      var nextVer = (data && typeof data.version === "string") ? data.version : "";
      if (!nextVer || nextVer === curVer) return;

      var pageResp = await fetch(window.location.href, { cache: "no-store", credentials: "same-origin" });
      if (!pageResp.ok) return;
      var html = await pageResp.text();
      var doc = new DOMParser().parseFromString(html, "text/html");
      var fresh = doc.querySelector("main");
      var liveMain = mainEl();
      if (!fresh || !liveMain || hasActiveInput(liveMain)) return;
      liveMain.replaceChildren.apply(liveMain, Array.from(fresh.childNodes));
      liveMain.dataset.stateVersion = fresh.dataset.stateVersion || nextVer;
    } catch (_err) {
      // Transient offline / laptop-sleep hiccup; retry on next poll tick.
    } finally {
      busy = false;
    }
  }

  window.setInterval(checkAndRefresh, POLL_MS);
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden) checkAndRefresh();
  });
})();
"""


def _page(title: str, caller: CallerIdentity, pen: str, body_html: str, *, state_version: str = "") -> bytes:
    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} — Pen HQ</title>
<style>{_CSS}</style>
<script src="/ui/live.js" defer></script>
</head>
<body>
<header>
  <nav>
    <a class="brand" href="/">Pen HQ ({escape(pen)})</a>
    <a href="/">Dashboard</a>
    <a href="/org">Team &amp; Org</a>
    <a href="/search">Search</a>
  </nav>
  <div class="who">Signed in via Hogman as <strong>@{escape(caller.handle)}</strong> ({escape(caller.device_name)})</div>
</header>
<main data-state-version="{escape(state_version)}">{body_html}</main>
</body>
</html>"""
    return html.encode("utf-8")


def _status_badge(status: str) -> str:
    return f'<span class="badge b-{escape(status)}">{escape(status)}</span>'


def _prio_badge(priority: str) -> str:
    if priority in ("urgent", "high"):
        return f'<span class="badge b-{escape(priority)}">{escape(priority)}</span>'
    return ""


def _fmt_handle(handle: str | None) -> str:
    if not handle:
        return '<span class="meta">unassigned</span>'
    return f"@{escape(handle)}"


def _render_approval_form(ticket: dict[str, Any]) -> str:
    ref = escape(ticket["ref"])
    opts = ticket.get("options") or ["approve", "reject"]
    btns = "".join(f'<button type="submit" name="option" value="{escape(opt)}">{escape(opt)}</button>' for opt in opts)
    return (
        f'<form class="inline" method="post" action="/ui/tickets/{ref}/approve">'
        f'<input type="text" name="notes_md" placeholder="Optional note..." size="32">'
        f"{btns}</form>"
    )


def render_dashboard(
    *,
    caller: CallerIdentity,
    caller_is_human: bool,
    pen: str,
    projects: list[dict[str, Any]],
    open_tickets: list[dict[str, Any]],
    recent_wakes: list[dict[str, Any]],
    state_version: str = "",
) -> bytes:
    human_tickets = [t for t in open_tickets if t["status"] == "blocked_human"]
    parts: list[str] = ["<h1>Pen HQ Dashboard</h1>"]

    if human_tickets:
        parts.append("<h2>Waiting on Human Decision</h2>")
        for t in human_tickets:
            form_html = _render_approval_form(t) if caller_is_human else '<div class="meta">Awaiting human owner.</div>'
            parts.append(
                f'<div class="card human">'
                f"<div>{_status_badge(t['status'])}{_prio_badge(t['priority'])}"
                f'<a href="/tickets/{escape(t["ref"])}"><strong>{escape(t["ref"])}</strong>: {escape(t["title"])}</a></div>'
                f'<div class="meta">Project: <a href="/projects/{escape(t["project"])}">{escape(t["project"])}</a> '
                f"· Requested by @{escape(t['requester'])} · Assigned to {_fmt_handle(t['assignee'])}</div>"
                f"{form_html}</div>"
            )

    parts.append("<h2>Active Tickets &amp; Handoffs</h2>")
    if not open_tickets:
        parts.append('<div class="card meta">No open tickets.</div>')
    else:
        rows: list[str] = []
        for t in open_tickets:
            blocked = ", ".join(t["blocked_by"]) if t["blocked_by"] else "-"
            rows.append(
                "<tr>"
                f'<td class="nowrap"><a href="/tickets/{escape(t["ref"])}"><strong>{escape(t["ref"])}</strong></a></td>'
                f'<td><a href="/projects/{escape(t["project"])}">{escape(t["project"])}</a></td>'
                f"<td>{_status_badge(t['status'])}{_prio_badge(t['priority'])}</td>"
                f"<td>{escape(t['title'])}</td>"
                f"<td>@{escape(t['requester'])} &rarr; {_fmt_handle(t['assignee'])}</td>"
                f"<td>{escape('@' + t['checker'] if t['checker'] else '-')}</td>"
                f"<td>{escape(blocked)}</td>"
                "</tr>"
            )
        parts.append(
            "<table><thead><tr><th>Ref</th><th>Project</th><th>Status</th><th>Title</th>"
            "<th>Handoff</th><th>Checker</th><th>Blocked By</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
        )

    parts.append("<h2>Projects</h2>")
    if not projects:
        parts.append('<div class="card meta">No projects created yet. Run <code>penhq project create ...</code>.</div>')
    else:
        cards = []
        for p in projects:
            counts = p.get("open_ticket_counts") or {}
            total_open = sum(counts.values())
            cards.append(
                f'<div class="card">'
                f'<h3><a href="/projects/{escape(p["slug"])}">{escape(p["name"])}</a> '
                f'<span class="meta">({escape(p["slug"])})</span></h3>'
                f"<p>{escape(p['purpose'])}</p>"
                f'<div class="meta">Open tickets: {total_open} · Brief v{p["brief_version"]} · Log #{p["latest_log_seq"]}</div>'
                f"</div>"
            )
        parts.append(f'<div class="grid">{"".join(cards)}</div>')

    parts.append("<h2>Recent Hogman PO Box Wakes</h2>")
    if not recent_wakes:
        parts.append('<div class="card meta">No wakes sent yet.</div>')
    else:
        wrows = []
        for w in recent_wakes[:15]:
            wrows.append(
                "<tr>"
                f"<td>{escape(w['created_at'])}</td>"
                f"<td>@{escape(w['target_handle'])}</td>"
                f"<td>{escape(w['reason'])}</td>"
                f"<td>{escape(w['ticket_ref'] or '-')}</td>"
                f"<td>{escape(w['status'])} ({w['delivered_peers']})</td>"
                "</tr>"
            )
        parts.append(
            "<table><thead><tr><th>Time</th><th>Target</th><th>Reason</th><th>Ticket</th><th>Delivery</th></tr></thead>"
            f"<tbody>{''.join(wrows)}</tbody></table>"
        )

    return _page("Dashboard", caller, pen, "\n".join(parts), state_version=state_version)


def render_org(
    *, caller: CallerIdentity, pen: str, members: list[dict[str, Any]], state_version: str = ""
) -> bytes:
    rows = []
    for m in members:
        devs = (
            ", ".join(f"{d['device_name']} [{d['fingerprint'] or d['peer_id'][:8]}]" for d in m["devices"])
            or "(offline/overlay only)"
        )
        caps = ", ".join(m["capabilities"]) or "-"
        dnd_txt = f"DND until {m['dnd']['until']}" if m["dnd"]["active"] else "ready"
        rows.append(
            "<tr>"
            f"<td><strong>@{escape(m['handle'])}</strong></td>"
            f"<td>{escape(m['kind'])} / {escape(m['role'])}</td>"
            f"<td>{escape(m['summary'] or '-')}</td>"
            f"<td>{escape(caps)}</td>"
            f"<td>{escape(devs)}</td>"
            f"<td>{escape(dnd_txt)}</td>"
            "</tr>"
        )
    body = (
        "<h1>Team &amp; Pen Directory</h1>"
        '<p class="meta">Live Hogman pen members merged with Pen HQ roles and capabilities.</p>'
        "<table><thead><tr><th>Handle</th><th>Kind / Role</th><th>Summary</th>"
        "<th>Capabilities</th><th>Hogman Devices</th><th>Status</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )
    return _page("Team & Org", caller, pen, body, state_version=state_version)


def render_project(
    *, caller: CallerIdentity, pen: str, brief: dict[str, Any], state_version: str = ""
) -> bytes:
    p = brief["project"]
    parts = [
        f'<h1>{escape(p["name"])} <span class="meta">({escape(p["slug"])}, brief v{p["brief_version"]})</span></h1>',
        f"<p>{escape(p['purpose'])}</p>",
    ]
    if p["brief_md"]:
        parts.append(f"<h2>Living Brief</h2><pre>{escape(p['brief_md'])}</pre>")

    parts.append("<h2>Open Tickets</h2>")
    if not brief["open_tickets"]:
        parts.append('<div class="card meta">No open tickets.</div>')
    else:
        for t in brief["open_tickets"]:
            parts.append(
                f'<div class="card">{_status_badge(t["status"])}{_prio_badge(t["priority"])}'
                f'<a href="/tickets/{escape(t["ref"])}"><strong>{escape(t["ref"])}</strong>: {escape(t["title"])}</a>'
                f'<div class="meta">@{escape(t["requester"])} &rarr; {_fmt_handle(t["assignee"])}</div></div>'
            )

    parts.append("<h2>Active Decisions</h2>")
    if not brief["active_decisions"]:
        parts.append('<div class="card meta">No active decisions recorded.</div>')
    else:
        for d in brief["active_decisions"]:
            parts.append(
                f'<div class="card"><strong>{escape(d["ref"])}</strong>: {escape(d["title"])}'
                f'<div class="meta">Decided by @{escape(d["decided_by"])} at {escape(d["created_at"])}</div>'
                f"<pre>{escape(d['rationale_md'])}</pre></div>"
            )

    parts.append("<h2>Recent History</h2>")
    if not brief["recent_history"]:
        parts.append('<div class="card meta">No history entries yet.</div>')
    else:
        for e in brief["recent_history"]:
            t_link = (
                f' · <a href="/tickets/{escape(e["ticket_ref"])}">{escape(e["ticket_ref"])}</a>'
                if e["ticket_ref"]
                else ""
            )
            parts.append(
                f'<div class="card"><div class="meta">#{e["seq"]} [{escape(e["kind"])}] by @{escape(e["author"])} '
                f"at {escape(e['created_at'])}{t_link}</div><pre>{escape(e['body_md'])}</pre></div>"
            )
    return _page(p["name"], caller, pen, "\n".join(parts), state_version=state_version)


def render_ticket(
    *,
    caller: CallerIdentity,
    caller_is_human: bool,
    pen: str,
    ticket: dict[str, Any],
    state_version: str = "",
) -> bytes:
    parts = [
        f"<h1>{escape(ticket['ref'])}: {escape(ticket['title'])}</h1>",
        f"<div>{_status_badge(ticket['status'])}{_prio_badge(ticket['priority'])}"
        f'<span class="badge">{escape(ticket["kind"])}</span>'
        f'<span class="meta">Project: <a href="/projects/{escape(ticket["project"])}">{escape(ticket["project"])}</a> '
        f"· v{ticket['version']}</span></div>",
        f'<p class="meta">Requester: @{escape(ticket["requester"])} · Assignee: {_fmt_handle(ticket["assignee"])} '
        f"· Checker: {escape('@' + ticket['checker'] if ticket['checker'] else 'none')}</p>",
    ]
    if ticket["depends_on"]:
        parts.append(
            f'<p class="meta">Depends on: {escape(", ".join(ticket["depends_on"]))} '
            f"(unmet: {escape(', '.join(ticket['blocked_by']) or 'none')})</p>"
        )
    if ticket["body_md"]:
        parts.append(f"<pre>{escape(ticket['body_md'])}</pre>")
    if ticket["status"] == "blocked_human" and caller_is_human:
        parts.append(f'<div class="card human"><h3>Human Decision Required</h3>{_render_approval_form(ticket)}</div>')
    if ticket.get("artifacts"):
        items = "".join(
            f'<li><a href="/v1/artifacts/{escape(a["id"])}">{escape(a["filename"])}</a> '
            f"({a['byte_len']} B, sha256={escape(a['sha256'][:12])})</li>"
            for a in ticket["artifacts"]
        )
        parts.append(f"<h2>Artifacts</h2><ul>{items}</ul>")

    parts.append("<h2>Timeline</h2>")
    for ev in ticket.get("events") or []:
        body = f"<pre>{escape(ev['body_md'])}</pre>" if ev["body_md"] else ""
        parts.append(
            f'<div class="card"><div class="meta">#{ev["seq"]} <strong>{escape(ev["event_type"])}</strong> '
            f"by @{escape(ev['actor'])} at {escape(ev['created_at'])}</div>{body}</div>"
        )
    return _page(ticket["ref"], caller, pen, "\n".join(parts), state_version=state_version)


def render_search(
    *,
    caller: CallerIdentity,
    pen: str,
    query: str,
    results: list[dict[str, Any]],
    state_version: str = "",
) -> bytes:
    parts = [
        "<h1>Search Pen HQ</h1>",
        f'<form class="inline" method="get" action="/search">'
        f'<input type="text" name="q" value="{escape(query)}" placeholder="Search tickets, decisions, history..." size="44">'
        f'<button type="submit">Search</button></form>',
    ]
    if query:
        if not results:
            parts.append('<div class="card meta">No matching records.</div>')
        else:
            for r in results:
                href = (
                    f"/tickets/{escape(r['ref'])}"
                    if r["entity_type"] == "ticket"
                    else f"/projects/{escape(r['project_slug'])}"
                )
                parts.append(
                    f'<div class="card"><span class="badge">{escape(r["entity_type"])}</span>'
                    f'<a href="{href}"><strong>{escape(r["ref"])}</strong> — {escape(r["title"])}</a>'
                    f'<div class="meta">Project: {escape(r["project_slug"])}</div>'
                    f'<div class="meta">{escape(r.get("snippet") or "")}</div></div>'
                )
    return _page("Search", caller, pen, "\n".join(parts), state_version=state_version)
