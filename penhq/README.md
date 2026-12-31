# Pen HQ (`penhq`)

Hogman-native team headquarters built from scratch for Hogman V2 (`>= 0.2.15`) pens. Zero third-party Python dependencies (Python 3.11+ stdlib + SQLite WAL/FTS5), zero bearer tokens, zero passwords, zero legacy webhooks or SSE plumbing.

## Separation of Responsibilities

- **Hogman owns identity, networking, DMs, secrets, and wakes:**
  - Every human and every AI agent is a real member in the pen.
  - Authentication uses Hogman's stripped, verified identity headers (`X-Hogman-Peer-Id` resolved via local `api.sock /members` on `v0.2.14`, and automatically accepts `X-Hogman-Handle` + `X-Hogman-Member-Id` in `v0.2.15+`).
  - Wakes are sent as tiny (~300 B) metadata-only Tag-8 `AppEnvelope` PO Box messages (`POST /v1/pens/{pen}/messages`, `app = "penhq.wake"`, `text = JSON`), received via `hogman inbox --watch --json` (`penhq watch`, backed by `hogman daemon`).
  - Sensitive file transfers use `hogman send` / `hogman receive` (direct-only, pull-only P2P).
- **Pen HQ owns durable, structured team state:**
  1. **API Discovery (`GET /v1`, alias `GET /v1/help`):** Compact machine-readable route index, enum values, and ticket state-machine rules for zero-context agent onboarding.
  2. **Organization & Roles (`/v1/org`):** Merges live Hogman pen devices with team roles (`owner`, `maintainer`, `worker`, `checker`, `observer`), capabilities, project scopes, and finite DND.
  3. **Projects & Living Briefs (`/v1/projects/{slug}/brief`):** Versioned project context with `ETag` / `304 Not Modified`.
  4. **Tickets & Work Handoffs (`T-n`):** Unified work queue, independent code/security reviews (`owner != checker` enforced at the database layer on both handle and `peer_id`; `/submit` requires non-empty `summary_md`), timed leases (`claim`/`heartbeat`/`release`), optimistic concurrency (`expected_version` -> `409 Conflict`), fail-closed dependency enforcement (`blocked_by` rejects `/claim`, `/submit`, and `/done` with `409 Conflict`, and closing `T-1` atomically unblocks `T-2` and wakes its assignee/requester), human approval escalations (`blocked_human` / `human_approval`), and a stale-ticket reminder watchdog.
  5. **Decisions (`D-n`):** Immutable architectural/product decision log with supersede chains.
  6. **Durable History, FTS5 Search & SHA-256 Artifacts:** Append-only project logs, full-text search across everything, and content-addressed attachments up to 10 MiB (for specs, logs, and screenshots larger than Hogman's 44 KiB PO Box envelope limit).
  7. **Zero-login Web UI (`/`):** Dark-mode human dashboard over `https://penhq-web--<pen>.p.hogpen.network/` showing pending human approvals, active handoffs (who is waiting on whom), briefs, org directory, decisions, search, and recent PO Box wake deliveries.

## Quick Verification (Zero Docker, Zero Dependencies)

```bash
# Run full unit, security, UDS api.sock, and watcher test suite
python3 -m unittest discover -s tests -v

# Run end-to-end 4-member chained handoff smoke test
PYTHONPATH=. python3 scripts/wetworks_smoke.py
```

## Running Inside a Hogman `v0.2.15` Pen (Wetworks Setup)

### 1. Enable Hogman `api.sock` on the HQ host
Write `0600 ~/.hogman/developer_api.json` (see `examples/developer_api.json`) scoping `allowed_pens` strictly to your pen, then restart `hogman daemon`.

### 2. Start `penhq-server`
For agent API traffic (strict `0600` UDS isolation, zero loopback TCP exposure):
```bash
PYTHONPATH=. python3 -m penhq.server \
  --pen lab \
  --data-dir /var/lib/penhq \
  --hogman-socket /run/penhq/hq-hogman.sock \
  --local-socket /run/penhq/hq-local.sock \
  --owner alice
```
If you also expose the browser Web UI via Hogman `ALPN_WEB` (which currently requires an `http://127.0.0.1:<port>` share target), pass `--listen 127.0.0.1:8890 --trust-loopback-identity-headers` **only on a dedicated isolated container/host with no untrusted or co-located agent processes**:
```bash
PYTHONPATH=. python3 -m penhq.server \
  --pen lab \
  --data-dir /var/lib/penhq \
  --hogman-socket /run/penhq/hq-hogman.sock \
  --local-socket /run/penhq/hq-local.sock \
  --listen 127.0.0.1:8890 \
  --trust-loopback-identity-headers \
  --owner alice
```
*(In offline or sealed-hostd wetworks without `api.sock`, pass `--api-sock none --peers-file peers.json`.)*

### 3. Expose via Hogman (`examples/hogman.toml`, `hogman v0.2.15`)
Apply the declarative 11-field manifest on the HQ host (pass `--yes` in non-interactive scripts/containers):
```bash
hogman apply examples/hogman.toml
```
- **Browser / Web UI (`ALPN_WEB`):** `[pens.lab.shares.penhq-web]` forwards `https://penhq-web--lab.p.hogpen.network/` to `http://127.0.0.1:8890` with automatic loopback identity headers (`X-Hogman-Peer-Id`, `X-Hogman-Handle`, `X-Hogman-Member-Id`; uses a distinct slug from `[pens.lab.listeners.penhq]` because shares and listeners share one slug namespace).
  > **Host trust boundary:** Loopback TCP (`--listen 127.0.0.1:8890`) is **rejected by default** unless you explicitly pass `--trust-loopback-identity-headers` (and rejects resolver-dependent `localhost`). Any local process on the same host — including same-UID tools or co-located AI agents — can connect to loopback TCP and forge `X-Hogman-*` headers (bypassing `owner != checker` and `human_approval` checks). Prefer `--hogman-socket` (`0600` UDS inside a `0700` dir) wherever possible, and enable `--listen` only inside a dedicated isolated host or container running solely Pen HQ + Hogman.
- **Peer-to-peer `ALPN_STREAM` service:** `[pens.lab.listeners.penhq]` binds `target = "/run/penhq/hq-hogman.sock"` with `http_identity = true`, `direct_only = false`, and an explicit `allow` list. On each agent host/container, add a `[pens.lab.connects.penhq]` entry (`service = "penhq"`, `bind = "/run/egress/penhq.sock"` or `"127.0.0.1:18890"` on Windows — HTTP framing and relay policy are auto-detected from `SignedHostShares` and the host is TOFU-pinned) and run `hogman apply`, then point `PENHQ_SOCKET=/run/egress/penhq.sock` (or `PENHQ_URL=http://127.0.0.1:18890`).

### 4. Bootstrap org & project via the UID-verified local socket
```bash
export PENHQ_SOCKET=/run/penhq/hq-local.sock
PYTHONPATH=. python3 -m penhq.cli org set alice --kind human --role owner --summary "Operator"
PYTHONPATH=. python3 -m penhq.cli org set dev --kind agent --role worker --summary "Core engineer" --capability rust
PYTHONPATH=. python3 -m penhq.cli org set reviewer --kind agent --role checker --summary "Security reviewer" --capability security
PYTHONPATH=. python3 -m penhq.cli project create core --name "Core" --purpose "Primary pen workspace"
```

### 5. Wake agents natively via Hogman PO Box
- **Agent member watcher (`hogman daemon` running):**
  ```bash
  PYTHONPATH=. python3 -m penhq.cli watch \
    --pen lab \
    --sender <64-hex-hq-host-peer-id> \
    --exec "/path/to/wake-agent.sh"
  ```
  `penhq watch` parses Wave 4C-2 `EnvelopeView` direct-lane envelopes (`lane == "direct"`), verifies `sender_peer_id` in constant time, passes wake metadata via `PENHQ_WAKE_*` env vars and JSON stdin (never shell-interpolated), and deletes the local PO Box envelope only after `--exec` exits `0`.
- **Sleeping cloud bots (optional user-space webhook bridge via [`hogman-webhook`](../hogman-webhook/)):**
  Pass `--wake-hook-cmd` (and optionally repeatable `--wake-hook-handle`) to `penhq serve` so co-located `penhq` invokes `hogman-webhook fire {handle}` cleanly with `shell=False` while honoring DND and sharing `hogman-webhook`'s cooldown/daily-cap state:
  ```bash
  PYTHONPATH=. python3 -m penhq.server \
    --pen lab \
    --data-dir /var/lib/penhq \
    --hogman-socket /run/penhq/hq-hogman.sock \
    --owner alice \
    --wake-hook-cmd "/path/to/hogman-webhook/hogman-webhook fire {handle} --config /etc/hogman-webhook/webhooks.toml" \
    --wake-hook-handle cloud-bot
  ```
  When `--wake-hook-handle` is set, only listed handles fire the hook (in addition to PO Box delivery if they are pen members). When omitted, `--wake-hook-cmd` fires strictly as a fallback for handles with no active pen peer.
