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

## Requirements

- [Hogman](https://hogman.network) `>= 0.2.12` (Linux or macOS for Unix-socket developer APIs)
- Python 3.11+ (for `hogpool/` and `ticketsd/`, stdlib only)
- Go 1.24+ (for `hogman-auth-bridge/`, stdlib only)

## Running the Test Suites

Each project carries its own offline unit test suite:

```sh
PYTHONPATH=hogpool python3 -m unittest discover -s hogpool/tests -v
PYTHONPATH=ticketsd python3 -m unittest discover -s ticketsd/tests -v
(cd hogman-auth-bridge && go vet ./... && go test -race -v ./...)
```

## Contributing

1. Keep projects self-contained under their own top-level directory (`<project>/README.md`, source files, and offline unit tests).
2. Target standard public Hogman APIs and CLI flags — no custom core patches or internal test plumbing.
3. Open a pull request against `main` with passing unit tests and a concise `CHANGELOG.md` entry.

## License

MIT — see [LICENSE](LICENSE).
