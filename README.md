# hogman-labs

Experimental user-space tools and reference applications built on top of [Hogman](https://github.com/galderwood/hogman)'s public developer APIs (`api.sock`, `dial.sock`, `hogman listen --http-identity`, `hogman dial`, and PO Box messaging).

Everything in this repository runs strictly in user space against standard Hogman releases. Nothing here is part of Hogman core, and nothing here requires changes to `hogman` or `hogman-registry`.

> **Status & Trust Boundary:** Projects in `hogman-labs` are experimental reference implementations. They are **not** part of Hogman core and are **not** audited to Hogman core security standards. Review the code and local socket permissions before running them on sensitive machines.

## Projects

| Project | Description | Hogman Primitives Used | Dependencies |
|---|---|---|---|
| [`hogpool/`](hogpool/) | Multi-host HTTP/SSE compute router that pools local LLM servers (Ollama, `llama-server`, vLLM) across machines in a private pen with model-affinity routing, failover, and live peer eviction. | `api.sock` (`/shares`, `/members`, `/events`), `dial.sock`, `listen --http-identity` | Python 3.11+ stdlib only |
| [`ticketsd/`](ticketsd/) | Peer-hosted SQLite WAL ticket and work-coordination daemon with verified peer RBAC, `owner != checker` verification rules, content-addressed artifact bundles, and SSE event streaming. | `listen --http-identity` (`X-Hogman-Peer-Id`, `X-Hogman-Group-Id`), `dial --http` | Python 3.11+ stdlib only |
| [`hogman-auth-bridge/`](hogman-auth-bridge/) | Zero-dependency Go OIDC Identity Provider (`RS256` JWKS, PKCE `S256`, live `/v1/events` revocation) and optional `Remote-User` reverse proxy for zero-login self-hosted apps (Jellyfin, Immich, Tuwunel/Cinny, Forgejo, Navidrome, Filebrowser). | `share --identity-headers`, `api.sock` (`/members`, `/events`) | Go 1.24+ stdlib only |
| [`penhq/`](penhq/) | Hogman-native team headquarters with org/roles/DND, versioned project briefs (`ETag`/`304`), tickets (`T-n`) with leases, CAS, `owner != checker`, dependency unblocking, human approvals, decisions (`D-n`), FTS5 search, SHA-256 artifacts, zero-login Web UI, `GET /v1` API index, and PO Box wakes (`penhq watch`). | `ALPN_WEB` loopback identity, `listeners` (`http_identity`), `connects`, `api.sock` (`/members`, `/messages`), `inbox --watch` | Python 3.11+ stdlib only |
| [`hogman-sandbox/`](hogman-sandbox/) | Lightweight per-agent OS sandbox launcher (macOS Seatbelt `sandbox-exec` + Linux `bubblewrap`) for running multiple isolated AI agent pen members on one workstation with zero VMs, zero Docker daemon, and zero Hogman core changes. | Standard `HOGMAN_STATE_DIR`, `hogman daemon`, `knock`, `connects` UDS, `api.sock` | Bash + Python 3.11+ stdlib (`sandbox-exec` on macOS, `bwrap` on Linux) |
| [`hogman-webhook/`](hogman-webhook/) | General user-space Hogman event to outbound HTTP(S) webhook adapter (`run`, `fire`, `validate`) for waking sleeping cloud AI bots, local loopback agent hooks, and ops alerts from a strict `0600` `webhooks.toml` config. | `hogman inbox --watch --json --from-start`, `hogman inbox delete`, `hogman events --json` | Python 3.11+ stdlib only |

## Requirements

- [Hogman](https://hogman.network) `>= 0.2.12` (`>= 0.2.15` for `penhq/`)
- Python 3.11+ (for `hogpool/`, `ticketsd/`, and `penhq/`, stdlib only)
- Go 1.24+ (for `hogman-auth-bridge/`, stdlib only)

## Running the Test Suites

Each project carries its own offline unit test suite:

```sh
PYTHONPATH=hogpool python3 -m unittest discover -s hogpool/tests -v
PYTHONPATH=ticketsd python3 -m unittest discover -s ticketsd/tests -v
PYTHONPATH=penhq python3 -m unittest discover -s penhq/tests -v
PYTHONPATH=hogman-sandbox python3 -m unittest discover -s hogman-sandbox/tests -v
PYTHONPATH=hogman-webhook python3 -m unittest discover -s hogman-webhook/tests -v
(cd hogman-auth-bridge && go vet ./... && go test -race -v ./...)
```

## Contributing

1. Keep projects self-contained under their own top-level directory (`<project>/README.md`, source files, and offline unit tests).
2. Target standard public Hogman APIs and CLI flags — no custom core patches or internal test plumbing.
3. Open a pull request against `main` with passing unit tests and a concise `CHANGELOG.md` entry.

## License

MIT — see [LICENSE](LICENSE).
