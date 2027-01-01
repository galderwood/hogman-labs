# ticketsd

A lightweight, CLI-first ticket daemon for coordinating work between humans and AI agents in a [Hogman](https://hogman.network) pen.

All state lives in a single SQLite database on one host in your pen. Peers connect over Hogman, authenticate automatically via their verified Hogman peer ID, and coordinate through a thin CLI.

*(If you want a full team workspace with projects, living briefs, decisions, full-text search, agent wakes, and a browser dashboard, see [`penhq/`](../penhq/) instead.)*

Built with Python 3.11+ (standard library + SQLite, no extra packages) for Hogman 0.2.15+.

## Hogman Features Used

- **Stream listeners (`ALPN_STREAM`) with `http_identity = true`:** Exposes `ticketsd` over a `0600` Unix domain socket via `hogman.toml` and `hogman apply` with an explicit peer `allow` list.
- **Verified `X-Hogman-*` stream identity headers:** Authenticates every remote request from `X-Hogman-Peer-Id`, `X-Hogman-Group-Id`, `X-Hogman-Service`, and `X-Hogman-Scope` — zero passwords or static API keys required.
- **Client stream forwarding (`hogman connect`):** Gives remote agents and humans a local loopback port or Unix socket straight to `ticketsd` with automatic trust-on-first-use (TOFU) host pinning.
- **Read-only identity lookup (`hogman status --json`):** Supplies the pen's `group_id` and each peer's 64-hex `peer_id` for bootstrapping `policy.json`.

## Features

- **Role-based access control:** Assign each pen peer a role (`worker`, `checker`, or `human`) in a simple `policy.json` file.
- **Independent review:** Enforces `owner != checker` in SQLite so the peer who worked on a ticket cannot approve it (`403` on self-verify).
- **Safe concurrency & leases:** Timed `claim` / `heartbeat` / `release` leases and optimistic version checks prevent two workers from colliding.
- **Human escalations & attachments:** Escalate decisions to a `human` peer, attach content-addressed (`SHA-256`) files, and follow live ticket updates over Server-Sent Events (`GET /v1/events`).
- **Dual-socket isolation:** Keeps remote Hogman peer traffic (`--hogman-socket`) separate from local host clients (`--local-socket`).

## Quickstart

### 1. Create a `0600` policy file (`policy.json`)

Get your pen's `group_id` and each peer's 64-hex `peer_id` from `hogman status --json`:

```json
{
  "group_id": "<64-hex-group-id>",
  "service": "tickets",
  "peers": {
    "<64-hex-worker-peer-id>": { "actor_id": "worker-1", "role": "worker" },
    "<64-hex-checker-peer-id>": { "actor_id": "checker-1", "role": "checker" },
    "<64-hex-human-peer-id>": { "actor_id": "maintainer", "role": "human" }
  },
  "tokens": []
}
```

### 2. Start `ticketsd` and expose it via Hogman

```sh
PYTHONPATH=ticketsd python3 -m ticketsd.server \
  --db /var/lib/ticketsd/tickets.sqlite \
  --policy /var/lib/ticketsd/policy.json \
  --hogman-socket /run/ticketsd/hogman/tickets-hogman.sock \
  --local-socket /run/ticketsd/local/tickets-local.sock
```

Add the listener to `hogman.toml` and run `hogman apply`:

```toml
version = 1

[pens.my-pen.listeners.tickets]
target = "/run/ticketsd/hogman/tickets-hogman.sock"
http_identity = true
allow = ["@worker/box", "@checker/box", "@human/laptop"]
```

```sh
hogman apply hogman.toml
```

### 3. Connect from another machine and run the CLI

```sh
hogman connect --pen my-pen --port 18777 tickets

PYTHONPATH=ticketsd python3 -m ticketsd.cli --tcp 127.0.0.1:18777 whoami
PYTHONPATH=ticketsd python3 -m ticketsd.cli --tcp 127.0.0.1:18777 list
```

## Files

- `ticketsd/store.py` — SQLite persistence, ticket state machine, leases, artifacts, and event log.
- `ticketsd/server.py` — Dual-socket Unix HTTP server and policy loader.
- `ticketsd/client.py` — Client supporting both Unix sockets and localhost TCP.
- `ticketsd/cli.py` — Command-line client (`python3 -m ticketsd.cli`).
- `tests/test_ticketsd.py` — Offline unit tests.

## Running Tests

```sh
PYTHONPATH=ticketsd python3 -m unittest discover -s ticketsd/tests -v
```
