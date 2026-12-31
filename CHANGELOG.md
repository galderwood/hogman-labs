# Changelog

All notable changes to `hogman-labs` are documented in this file.

## [Unreleased]

### Added
- `hogman-sandbox/`: lightweight per-agent OS sandbox launcher (macOS Seatbelt `sandbox-exec` + Linux `bubblewrap`) for running multiple isolated Hogman AI agent pen members on one workstation with leaf-subdir-only R/W (`h/`, `st/`, `run/`, `t/` + workspace, keeping `.workspace`/`.seatbelt.sb` immutable), `HOGMAN_NO_SERVICE=1`, isolated Unix sockets, loopback TCP blocking, cross-process signal/`KERN_PROCARGS2`/`proc_pidpath` blocking, and an automated unit + 25-check macOS kernel adversarial test suite (`hogman-sandbox/tests/test_hogman_sandbox.py`).
- `penhq/`: zero-dependency Python 3.11+ stdlib + SQLite WAL/FTS5 Hogman-native team headquarters (organization/roles/DND, versioned project briefs with `ETag`/`304`, tickets with leases/CAS/`owner != checker`/fail-closed `blocked_by`/auto-unblocking/human approvals, decisions, project logs + FTS5 search, SHA-256 artifacts, zero-login Web UI, `GET /v1` API index, and Wave 4C-2 `EnvelopeView` PO Box wakes via `penhq watch`), with offline unit tests (`penhq/tests/test_penhq.py`) and end-to-end smoke script (`penhq/scripts/wetworks_smoke.py`).
- `hogman-auth-bridge/`: zero-dependency Go OIDC Identity Provider (`RS256` JWKS, PKCE `S256`, `client_secret_basic`/`client_secret_post`, live `api.sock /v1/events` revocation), reverse proxy (trusted `X-Forwarded-Proto`/`X-Forwarded-Host` + optional `Remote-User` header auth), and optional zero-click `auto_login` redirect/cookie lifecycle, with race-tested unit/integration suite (`go test -race ./...`) wired into CI.

## [0.1.0] - 2026-12-29

### Added
- Initial repository setup (MIT license, `CODEOWNERS`, and GitHub Actions CI running offline Python unit tests across Python 3.11 and 3.13).
- `hogpool/`: stdlib-only multi-host compute router (`router.py`) and mock OpenAI/Ollama worker (`mock_worker.py`) built on Hogman `api.sock` + `dial.sock` + `listen --http-identity`, with offline unit tests (`hogpool/tests/test_hogpool.py`).
- `ticketsd/`: standalone peer-hosted dual-socket SQLite WAL ticket and work-coordination daemon (`ticketsd/server.py`, `store.py`, `client.py`, `cli.py`) built on `hogman listen --http-identity`, with offline unit tests (`ticketsd/tests/test_ticketsd.py`).
