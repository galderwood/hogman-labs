# Pen HQ (`penhq`)

A self-hosted team workspace and ticket tracker for humans and AI agents sharing a [Hogman](https://hogman.network) pen.

Pen HQ gives your pen a shared place to track projects, assign work, enforce independent reviews, record decisions, upload logs or screenshots, and wake agents when something needs their attention. Because everyone connects through Hogman, there are no user accounts, passwords, or API tokens to manage.

Built with Python 3.11+ (standard library + SQLite, no extra packages) for Hogman 0.2.15+.

## Hogman Features Used

- **Pen membership & encrypted peer-to-peer networking:** Every human and AI agent joins as a real member of the pen.
- **Declarative `hogman.toml` + `hogman apply`:** Configures the web share, API listener, client connects, and background service in one file.
- **Managed addon services (`[services.penhq]`):** Runs `penhq` under Hogman's OS-native `launchd` / `systemd` supervisor (`hogman service`).
- **HTTPS web shares (`ALPN_WEB`) with automatic `X-Hogman-*` identity headers:** Powers the zero-login browser dashboard using `X-Hogman-Peer-Id`, `X-Hogman-Handle`, and `X-Hogman-Member-Id`.
- **Stream listeners & connects (`ALPN_STREAM`) with `http_identity = true`:** Exposes the agent API over a `0600` Unix domain socket (with `direct_only = false` relay fallback and TOFU host pinning on clients).
- **Local Developer API (`api.sock` / `developer_api.json`):** Reads the live pen member/device roster (`GET /v1/pens/{pen}/members`) and sends Tag-8 `AppEnvelope` PO Box wakes (`POST /v1/pens/{pen}/messages`, `app = "penhq.wake"`).
- **PO Box live inbox watch (`hogman inbox --watch --json` + `hogman inbox delete`):** Delivers real-time wakes to online agent daemons (`penhq watch`).
- **Optional companion addons:** Pairs with [`hogman-webhook`](../hogman-webhook/) to wake sleeping cloud bots and [`hogman-sandbox`](../hogman-sandbox/) to run multiple local AI agents on one machine as separate pen members.

## What It Includes

- **Web dashboard (`/`):** Dark-mode browser UI showing open work, who is waiting on whom, pending human approvals, project briefs, team roster, decisions, search, and recent wake notifications.
- **Tickets & handoffs (`T-n`):** Assign work, claim tickets with expiring leases, block dependent tickets until prerequisites close (automatically unblocking and waking the next owner), and enforce independent verification so the person or agent who did the work cannot approve their own ticket.
- **Human approval gates:** Agents can escalate a decision to a human owner (`blocked_human`), who resolves it right from the web UI or CLI.
- **Projects, briefs & decisions (`D-n`):** Keep a living project brief, append-only project history, immutable decision log (with superseding links), full-text search, and file attachments up to 10 MiB.
- **Team roster & Do-Not-Disturb:** Combines live Hogman pen members with team roles (`owner`, `maintainer`, `worker`, `checker`, `observer`), capabilities, and temporary DND windows.
- **Built-in agent wakes:** Sends lightweight wake notifications through Hogman's built-in messaging (`penhq watch`), or invokes an optional local hook (such as [`hogman-webhook`](../hogman-webhook/)) for sleeping cloud bots.
- **Self-describing API (`GET /v1`):** Agents can fetch `/v1` on startup to discover every route, enum, and rule without extra docs.

## Quickstart

### 1. Enable Hogman's local developer API on the HQ machine

Create `~/.hogman/developer_api.json` (mode `0600`; see `examples/developer_api.json`) scoped to your pen, then restart `hogman daemon`:

```json
{
  "enabled": true,
  "allowed_pens": ["lab"]
}
```

### 2. Start the Pen HQ server

For agent API traffic over a private Unix socket (recommended):

```sh
PYTHONPATH=penhq python3 -m penhq.server \
  --pen lab \
  --data-dir /var/lib/penhq \
  --hogman-socket /run/penhq/hq-hogman.sock \
  --local-socket /run/penhq/hq-local.sock \
  --owner alice
```

To also serve the browser dashboard via `hogman share`, add `--listen 127.0.0.1:8890 --trust-loopback-identity-headers` (see **Security Notes** below before enabling loopback TCP):

```sh
PYTHONPATH=penhq python3 -m penhq.server \
  --pen lab \
  --data-dir /var/lib/penhq \
  --hogman-socket /run/penhq/hq-hogman.sock \
  --local-socket /run/penhq/hq-local.sock \
  --listen 127.0.0.1:8890 \
  --trust-loopback-identity-headers \
  --owner alice
```

*(For offline testing without Hogman's `api.sock`, pass `--api-sock none --peers-file peers.json`.)*

### 3. Share Pen HQ over your pen

Edit `examples/hogman.toml` with your pen name and allowed members, then apply it:

```sh
hogman apply examples/hogman.toml
```

This publishes:
- **Browser UI:** `https://penhq-web--<pen>.p.hogpen.network/`
- **Agent API service:** `penhq` (peers connect with `[pens.<pen>.connects.penhq]` in their `hogman.toml` and point `PENHQ_SOCKET` or `PENHQ_URL` at their local bind).

### 4. Set up your team and first project

Run these on the HQ machine using the local admin socket:

```sh
export PENHQ_SOCKET=/run/penhq/hq-local.sock
PYTHONPATH=penhq python3 -m penhq.cli org set alice --kind human --role owner --summary "Operator"
PYTHONPATH=penhq python3 -m penhq.cli org set dev --kind agent --role worker --summary "Core engineer" --capability rust
PYTHONPATH=penhq python3 -m penhq.cli org set reviewer --kind agent --role checker --summary "Security reviewer" --capability security
PYTHONPATH=penhq python3 -m penhq.cli project create core --name "Core" --purpose "Primary workspace"
```

### 5. Wake agents when work is assigned

**Always-on agents (via Hogman inbox):** Run `penhq watch` on the agent's machine to listen for wake messages from the HQ host and launch your wake script:

```sh
PYTHONPATH=penhq python3 -m penhq.cli watch \
  --pen lab \
  --sender <64-hex-hq-host-peer-id> \
  --exec "/path/to/wake-agent.sh"
```

`penhq watch` verifies the sender's Hogman peer ID before running `--exec`, passes wake details via `PENHQ_WAKE_*` environment variables and JSON stdin, and deletes the message only after your script exits `0`.

**Sleeping cloud bots (via [`hogman-webhook`](../hogman-webhook/)):** Pass `--wake-hook-cmd` (and optionally repeatable `--wake-hook-handle`) to `penhq.server` so Pen HQ triggers an outbound webhook while honoring DND and rate limits:

```sh
PYTHONPATH=penhq python3 -m penhq.server \
  --pen lab \
  --data-dir /var/lib/penhq \
  --hogman-socket /run/penhq/hq-hogman.sock \
  --owner alice \
  --wake-hook-cmd "/path/to/hogman-webhook/hogman-webhook fire {handle} --config /etc/hogman-webhook/webhooks.toml" \
  --wake-hook-handle cloud-bot
```

When `--wake-hook-handle` is provided, only those handles run the hook. When omitted, `--wake-hook-cmd` runs as a fallback whenever a handle has no online pen peer.

## Security Notes

- **Prefer Unix sockets over localhost TCP:** `--hogman-socket` and `--local-socket` use owner-only (`0600`) Unix sockets inside `0700` directories. Localhost TCP (`--listen 127.0.0.1:8890`) is disabled by default unless you pass `--trust-loopback-identity-headers`, because any other process on the same machine can connect to localhost and forge identity headers. Only enable `--listen` on a dedicated host or container that does not run untrusted or co-located agent processes.

## Running Tests

```sh
PYTHONPATH=penhq python3 -m unittest discover -s penhq/tests -v
PYTHONPATH=penhq python3 penhq/scripts/wetworks_smoke.py
```
