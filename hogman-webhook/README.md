# hogman-webhook

Turns [Hogman](https://hogman.network) events and direct messages into outbound HTTP(S) webhooks.

Use `hogman-webhook` when you want something outside your pen — or something that isn't always online — to react when something happens in your pen:
- Wake sleeping cloud AI bots (Cursor routines, cloud Claude, GitHub Actions) that cannot keep a 24/7 `hogman daemon` running.
- Pair with [`penhq`](../penhq/) on an always-on host to trigger a cloud bot via `hogman-webhook fire <rule>` while sharing cooldown and daily-cap limits.
- Send ops alerts (member joined, member revoked, share updated, connection state changed) to Slack, Discord, or CI.
- Trigger a local webhook service on `127.0.0.1` or `::1` (with explicit opt-in).

Built with Python 3.11+ (standard library only) for Hogman 0.2.18+.

## Hogman Features Used

- **PO Box live inbox watch (`hogman inbox --watch --json --from-start` + `hogman inbox delete`):** Streams direct messages and `--app` wake envelopes from Hogman's daemon, verifies `sender_peer_id` against `allow_senders`, and deletes messages only after HTTP `2xx` delivery.
- **Live daemon metadata events (`hogman dev events --json`):** Reacts to pen membership joins, revocations, directory updates, share changes, shouts, and dial-state changes without enabling `api.sock`.
- **Managed addon services (`[services.hogman-webhook]`):** Runs as a persistent user background service via `hogman.toml` and `hogman apply`.

## Quickstart

```sh
# 1. Copy the example config and restrict permissions to owner-only (0600)
cp examples/webhooks.toml /path/to/webhooks.toml
chmod 0600 /path/to/webhooks.toml

# 2. Edit webhooks.toml with your pen, allowed senders, and webhook URL, then validate
./hogman-webhook validate --config /path/to/webhooks.toml

# 3. Test a rule (dry-run first, then send)
CLOUD_BOT_WEBHOOK_AUTH="Bearer ..." ./hogman-webhook fire cloud-bot --config /path/to/webhooks.toml --dry-run
CLOUD_BOT_WEBHOOK_AUTH="Bearer ..." ./hogman-webhook fire cloud-bot --config /path/to/webhooks.toml

# 4. Run the background supervisor to watch Hogman events and messages
CLOUD_BOT_WEBHOOK_AUTH="Bearer ..." ./hogman-webhook run --config /path/to/webhooks.toml
```

### Pairing with `penhq` for Sleeping Cloud Bots

Pass `--wake-hook-cmd` and `--wake-hook-handle` to `penhq.server` on the same always-on machine:

```sh
PYTHONPATH=penhq python3 -m penhq.server \
  --pen my-pen \
  --data-dir /var/lib/penhq \
  --hogman-socket /run/penhq/hogman.sock \
  --wake-hook-cmd "/path/to/hogman-webhook/hogman-webhook fire --rule-env PENHQ_WAKE_TARGET --config /etc/hogman-webhook/webhooks.toml" \
  --wake-hook-handle cloud-bot
```

`penhq` always sets `PENHQ_WAKE_TARGET` to the target handle in the hook environment, so `--rule-env PENHQ_WAKE_TARGET` routes any number of `--wake-hook-handle` targets without `{handle}` placeholders (which avoids quoting/brace issues inside `hogman.toml` `[services.*]` manifests). Both `hogman-webhook run` and `hogman-webhook fire` share the same locked `0600` rate-limit state file, so direct triggers from `penhq` and remote Hogman inbox triggers share one cooldown and daily budget.

## Configuration (`webhooks.toml`)

See [examples/webhooks.toml](examples/webhooks.toml) for complete examples. Each `[rules.<name>]` block defines one webhook target:

**Required fields:**
- `pen` — Hogman pen slug.
- `event` — Event to match: `pobox_direct_received`, `member_joined`, `member_revoked`, `directory_updated`, `share_updated`, `stream_share_updated`, `shout_received`, `pen_revoked`, or `dial_state_changed`.
- `url` — Destination URL (`https://` required unless `allow_loopback_http = true`).
- `allow_senders` — Required for `pobox_direct_received` rules: list of authorized 64-hex sender peer IDs.

**Filtering & payload options:**
- `app` — Optional app namespace filter (for `pobox_direct_received` and `shout_received`).
- `match_target` — Optional JSON `body.target` match (for `pobox_direct_received`).
- `payload_mode` — `"fixed"` *(default)* sends your static `fixed_body` verbatim and never forwards message content; `"event"` sends a metadata-only JSON summary (still never raw message bodies).
- `fixed_body` — Static request body used when `payload_mode = "fixed"` (default: `'{"event":"hogman.webhook"}'`).
- `method` / `content_type` — `"POST"` *(default)* or `"PUT"`, and `Content-Type` header (default `"application/json"`).

**Authentication & networking:**
- `auth_header_env` or `auth_header_file` — Read the auth header value from an environment variable or a `0600` file (mutually exclusive).
- `auth_header_name` — Header name (default `"Authorization"`).
- `allow_loopback_http` — Set `true` to allow plain `http://` strictly for `127.0.0.1` or `::1` (`localhost` is rejected).

**Rate limits, retries & cleanup:**
- `min_interval_secs` — Minimum cooldown between successful deliveries per rule (default `60`).
- `max_per_day` — Maximum successful deliveries per UTC day per rule (default `200`).
- `delete_after_2xx` — For direct messages, delete the local inbox message only after an HTTP `2xx` response (default `true`).
- `timeout_secs` / `max_retries` — Per-attempt HTTP timeout (default `15`, max `120`) and retries on `429`/`5xx`/network errors (default `3`, max `5`). `3xx` and `4xx` responses fail fast.

## Security Notes

- **Private files only:** Refuses to load `webhooks.toml`, `auth_header_file`, or `state_file` if it is a symlink, owned by another user, or readable by group/others (`chmod 0600` required).
- **No redirects or proxy hijacking:** All HTTP `3xx` redirects are blocked so `Authorization` headers cannot leak to another host, and environment proxy variables are ignored.
- **Content-blind by default:** Untrusted message content is never interpolated into URLs, headers, or bodies.
- **No secret logging:** Auth headers, tokens, full URL paths, and HTTP response bodies are never written to logs.

## Running Tests

```sh
PYTHONPATH=hogman-webhook python3 -W error -m unittest discover -s hogman-webhook/tests -v
```
