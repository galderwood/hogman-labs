# ticketsd

A standalone peer-hosted SQLite WAL ticket and work-coordination daemon built on top of `hogman listen --http-identity`.

`ticketsd` demonstrates how to build a multi-actor stateful service inside a private Hogman pen with zero state in `hogman-registry`, zero third-party Python dependencies, and strict separation between Hogman-verified remote peers and local clients.

## Architecture & Security Model

`ticketsd` enforces **dual-socket isolation** on two `0600` Unix domain sockets inside `0700` directories:

1. **`--hogman-socket` (`tickets-hogman.sock`):** Consumed exclusively by `hogman listen --http-identity`. Requires all four verified headers (`X-Hogman-Peer-Id`, `X-Hogman-Group-Id`, `X-Hogman-Service`, `X-Hogman-Scope: root`). If a peer declares `allowed_subroles` (for example, one host running both a `worker` and an independent `checker`), a peer-bound Bearer token is mandatory — omitting `Authorization` fails closed with `401`.
2. **`--local-socket` (`tickets-local.sock`):** Unconditionally ignores all `X-Hogman-*` headers and authenticates strictly via local (unbound) SHA-256-hashed `Authorization: Bearer <token>` grants.

Key state-machine invariants enforced in SQLite WAL (`store.py`):

- Optimistic concurrency control (`version` checks) and timed work leases (`claim` / `heartbeat` / `release`).
- Independent verification: `owner != checker` is enforced at the database layer (`403` on self-verify).
- Content-addressed artifact storage (`SHA-256`) with per-artifact and total byte caps.
- Human-in-the-loop escalation tickets (`human_approval`) whose decision notes propagate back into the parent ticket in the same transaction.
- Live Server-Sent Events (`GET /v1/events`) for ticket transitions.

## Files

- `ticketsd/store.py` — SQLite WAL persistence, ticket state machine, lease expiry, artifact store, and event log.
- `ticketsd/server.py` — Hardened dual-socket HTTP/1.1 Unix-domain server and policy loader.
- `ticketsd/client.py` — HTTP client supporting both Unix sockets and loopback TCP (`hogman dial --bind 127.0.0.1:0 --http`).
- `ticketsd/cli.py` — Thin CLI (`python3 -m ticketsd.cli`) for creating, claiming, submitting, verifying, escalating, and watching tickets.
- `tests/test_ticketsd.py` — Offline unit test suite covering RBAC, dual-socket isolation, optimistic locking, leases, artifacts, escalations, and SSE.

## Quickstart with Hogman (`>= 0.2.12`)

### 1. Create a `0600` policy file (`policy.json`)

Use each peer's 64-hex `peer_id` and your pen's 64-hex `group_id` from `hogman status --json`:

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

### 2. Start `ticketsd` and expose `--hogman-socket`

```sh
PYTHONPATH=ticketsd python3 -m ticketsd.server \
  --db /tmp/ticketsd/tickets.sqlite \
  --policy /tmp/ticketsd/policy.json \
  --hogman-socket /tmp/ticketsd/hogman/tickets-hogman.sock \
  --local-socket /tmp/ticketsd/local/tickets-local.sock

hogman listen --pen my-pen --http-identity \
  --allow-peer @worker/box \
  --allow-peer @checker/box \
  --allow-peer @human/laptop \
  tickets /tmp/ticketsd/hogman/tickets-hogman.sock
```

### 3. Dial from a peer machine and use the CLI

```sh
hogman dial --pen my-pen --bind 127.0.0.1:18777 --http tickets

PYTHONPATH=ticketsd python3 -m ticketsd.cli --tcp 127.0.0.1:18777 whoami
PYTHONPATH=ticketsd python3 -m ticketsd.cli --tcp 127.0.0.1:18777 list
```

## Running Unit Tests

```sh
PYTHONPATH=ticketsd python3 -m unittest discover -s ticketsd/tests -v
```
