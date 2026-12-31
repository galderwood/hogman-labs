# Changelog

All notable changes to `hogman-labs` are documented in this file.

## [Unreleased]

### Changed
- `hogman-webhook/` & `penhq/`: `resolve_hogman_bin` now honors the `HOGMAN_BIN` environment variable before falling back to `PATH` so generated OS service units (`D-129` `[services.<name>]`) work cleanly under restricted `launchd`/`systemd` environments without editing `PATH`.
- Rewrote root and all project READMEs (`README.md`, `hogman-auth-bridge/`, `penhq/`, `hogman-webhook/`, `hogman-sandbox/`, `hogpool/`, `ticketsd/`) for third-party readers, replaced cramped multi-column tables with scannable project sections, and updated quickstart examples for Hogman `0.2.15` (`hogman share`, `hogman.toml` + `hogman apply`, `hogman connect`).

### Added
- `hogman-webhook/`: zero-dependency Python 3.11+ stdlib user-space Hogman event to outbound HTTP(S) webhook adapter (`run`, `fire`, `validate`) supervising `hogman inbox --watch --json --from-start` and `hogman events --json` from a strict `0600` `webhooks.toml` config (HTTPS-only with opt-in literal `127.0.0.1`/`::1` loopback, fail-closed 3xx redirect blocking, constant-time `allow_senders`, direct-lane enforcement, content-blind `fixed` default + metadata-only `event` payloads, file-locked `0600` cooldown/daily-cap state shared across `run` and `fire`, delete-only-after-2xx, and offline unit tests in `hogman-webhook/tests/test_hogman_webhook.py`).
- `penhq/`: added optional local wake-hook dispatch (`--wake-hook-cmd`, `--wake-hook-handle`, `--wake-hook-timeout-s`) to `HogmanWakeDispatcher` so co-located `penhq` can invoke `hogman-webhook fire {handle}` (`shell=False`, DND-respecting) for sleeping cloud bots or handles without a live pen peer.
- `hogman-sandbox/`: lightweight per-agent OS sandbox launcher (macOS Seatbelt `sandbox-exec` + Linux `bubblewrap`) for running multiple isolated Hogman AI agent pen members on one workstation with leaf-subdir-only R/W (`h/`, `st/`, `run/`, `t/` + workspace, keeping `.workspace`/`.seatbelt.sb` immutable), `HOGMAN_NO_SERVICE=1`, isolated Unix sockets, loopback TCP blocking, cross-process signal/`KERN_PROCARGS2`/`proc_pidpath` blocking, and an automated unit + 25-check macOS kernel adversarial test suite (`hogman-sandbox/tests/test_hogman_sandbox.py`).
- `penhq/`: zero-dependency Python 3.11+ stdlib + SQLite WAL/FTS5 Hogman-native team headquarters (organization/roles/DND, versioned project briefs with `ETag`/`304`, tickets with leases/CAS/`owner != checker`/fail-closed `blocked_by`/auto-unblocking/human approvals, decisions, project logs + FTS5 search, SHA-256 artifacts, zero-login Web UI, `GET /v1` API index, and Wave 4C-2 `EnvelopeView` PO Box wakes via `penhq watch`), with offline unit tests (`penhq/tests/test_penhq.py`) and end-to-end smoke script (`penhq/scripts/wetworks_smoke.py`).
- `hogman-auth-bridge/`: zero-dependency Go OIDC Identity Provider (`RS256` JWKS, PKCE `S256`, `client_secret_basic`/`client_secret_post`, live `api.sock /v1/events` revocation), reverse proxy (trusted `X-Forwarded-Proto`/`X-Forwarded-Host` + optional `Remote-User` header auth), and optional zero-click `auto_login` redirect/cookie lifecycle, with race-tested unit/integration suite (`go test -race ./...`) wired into CI.

## [0.1.0] - 2026-12-29

### Added
- Initial repository setup (MIT license, `CODEOWNERS`, and GitHub Actions CI running offline Python unit tests across Python 3.11 and 3.13).
- `hogpool/`: stdlib-only multi-host compute router (`router.py`) and mock OpenAI/Ollama worker (`mock_worker.py`) built on Hogman `api.sock` + `dial.sock` + `listen --http-identity`, with offline unit tests (`hogpool/tests/test_hogpool.py`).
- `ticketsd/`: standalone peer-hosted dual-socket SQLite WAL ticket and work-coordination daemon (`ticketsd/server.py`, `store.py`, `client.py`, `cli.py`) built on `hogman listen --http-identity`, with offline unit tests (`ticketsd/tests/test_ticketsd.py`).
