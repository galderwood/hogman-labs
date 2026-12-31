# hogman-webhook

Zero-dependency Python 3.11+ stdlib user-space adapter that bridges Hogman `v0.2.15+` events (`hogman inbox --watch --json` and `hogman events --json`) and local app triggers (`hogman-webhook fire`) to outbound HTTP(S) webhooks.

Useful for:
- Waking sleeping cloud AI routines (Cursor/Grok routines, cloud Claude, GitHub Actions) that cannot keep a 24/7 `hogman daemon` alive.
- Bridging `penhq` wakes on an always-on host to a cloud bot via `hogman-webhook fire <rule>`.
- Sending metadata-only ops alerts (member joins/revocations, dial state changes, share updates) to Slack, Discord, or CI webhooks.
- Triggering local loopback hooks (`http://127.0.0.1:...` / `http://[::1]:...` with explicit opt-in).

## Quickstart

```sh
# 1. Create a strict 0600 webhooks.toml (copy examples/webhooks.toml and edit)
cp examples/webhooks.toml /path/to/webhooks.toml
chmod 0600 /path/to/webhooks.toml

# 2. Validate permissions, URLs, and schema
./hogman-webhook validate --config /path/to/webhooks.toml

# 3. Dry-run or fire a rule directly
CLOUD_BOT_WEBHOOK_AUTH="Bearer ..." ./hogman-webhook fire cloud-bot --config /path/to/webhooks.toml --dry-run
CLOUD_BOT_WEBHOOK_AUTH="Bearer ..." ./hogman-webhook fire cloud-bot --config /path/to/webhooks.toml

# 4. Run the long-running event supervisor
CLOUD_BOT_WEBHOOK_AUTH="Bearer ..." ./hogman-webhook run --config /path/to/webhooks.toml
```

### Pairing with `penhq` for Sleeping Cloud Bots

Pass `--wake-hook-cmd` and `--wake-hook-handle` to `penhq serve` on the same always-on host:

```sh
PYTHONPATH=penhq python3 -m penhq.server \
  --pen my-pen \
  --data-dir /var/lib/penhq \
  --hogman-socket /run/penhq/hogman.sock \
  --wake-hook-cmd "/path/to/hogman-webhook/hogman-webhook fire {handle} --config /etc/hogman-webhook/webhooks.toml" \
  --wake-hook-handle cloud-bot
```

Both `hogman-webhook run` and `hogman-webhook fire` share the same file-locked `0600` rate-limit/cooldown state file, so remote PO Box triggers and co-located `penhq` wakes respect the same `min_interval_secs` and `max_per_day` limits.

## `webhooks.toml` Schema

Each `[rules.<name>]` table supports:

| Key | Required | Default | Description |
|---|---|---|---|
| `pen` | yes | — | Hogman pen slug (`^[a-z0-9][a-z0-9_-]{0,63}$`). |
| `event` | yes | — | `pobox_direct_received`, `member_joined`, `member_revoked`, `directory_updated`, `share_updated`, `stream_share_updated`, `shout_received`, `pen_revoked`, or `dial_state_changed`. |
| `url` | yes | — | Operator-configured destination URL (`https://` only unless `allow_loopback_http = true`). |
| `allow_senders` | required for `pobox_direct_received` | `[]` | Non-empty list of 64-hex lowercase `peer_id`s verified in constant time (`hmac.compare_digest`). |
| `app` | no | none | Optional app namespace filter (`pobox_direct_received` / `shout_received`). |
| `match_target` | no | none | Optional JSON `body.target` equality filter (`pobox_direct_received` only). |
| `allow_loopback_http` | no | `false` | Permits `http://` strictly for literal `127.0.0.1` or `::1` (`localhost` is rejected). |
| `auth_header_name` | no | `"Authorization"` | Outbound HTTP header name for auth secret. |
| `auth_header_env` | no | none | Env var containing the auth header value (mutually exclusive with `auth_header_file`). |
| `auth_header_file` | no | none | Path to a `0600` owner-only file containing the auth header value. |
| `method` | no | `"POST"` | `"POST"` or `"PUT"`. |
| `content_type` | no | `"application/json"` | Outbound `Content-Type` header. |
| `payload_mode` | no | `"fixed"` | `"fixed"` (content-blind, sends `fixed_body` verbatim) or `"event"` (metadata-only allowlisted JSON, zero raw PO Box payload). |
| `fixed_body` | no | `'{"event":"hogman.webhook"}'` | Static request body used when `payload_mode = "fixed"`. |
| `min_interval_secs` | no | `60` | Minimum cooldown between successful deliveries per rule. |
| `max_per_day` | no | `200` | Maximum successful deliveries per UTC day per rule. |
| `delete_after_2xx` | no | `true` for PO Box | Delete PO Box envelope via `hogman inbox delete` strictly after HTTP `2xx`. |
| `timeout_secs` | no | `15` | Per-attempt HTTP timeout seconds (`(0, 120]`). |
| `max_retries` | no | `3` | Bounded retries (`0..=5`) on `429`, `5xx`, and network errors (`400`/`401`/`403`/`404`/`3xx` fail fast). |

## Security Guarantees

- **Strict local file permissions:** Fails closed if `webhooks.toml`, `auth_header_file`, or `state_file` is a symlink, non-regular file, wrong UID, or accessible to group/others (`mode & 0o077 != 0`).
- **Operator-only URLs & zero redirects:** URLs come strictly from `0600 webhooks.toml`; all HTTP `3xx` redirects are blocked fail-closed so `Authorization` headers cannot leak across redirects, and env proxies are bypassed.
- **Content-blind by default:** `payload_mode = "fixed"` never interpolates untrusted PO Box bytes into URLs, headers, or body; `payload_mode = "event"` emits strictly allowlisted metadata fields (never `text` or `payload_b64`).
- **Direct-lane & sender verification:** PO Box rules reject `lane != "direct"` (`#pen` shouts cannot spoof direct wakes) and require constant-time `sender_peer_id` allowlist matching.
- **Secret & response hygiene:** Auth headers, tokens, full URL paths/queries, and raw HTTP response bodies are never logged; responses are capped and discarded.

## Running the Offline Test Suite

```sh
PYTHONPATH=hogman-webhook python3 -W error -m unittest discover -s hogman-webhook/tests -v
```
