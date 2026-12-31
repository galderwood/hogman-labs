# hogman-labs

Community tools and apps built on top of [Hogman](https://hogman.network).

Everything here runs alongside a normal Hogman installation using Hogman's public CLI and local APIs. Nothing here requires custom Hogman builds or changes to Hogman core.

> **Note:** Projects in `hogman-labs` are experimental and are not audited to the same security standard as Hogman core. Review each project's README and security notes before running it on sensitive machines.

## Projects

### [hogman-auth-bridge](hogman-auth-bridge/)
Automatic single sign-on for self-hosted web apps shared over Hogman. Sits in front of apps like Jellyfin, Immich, Forgejo, Grafana, or Navidrome and signs pen members in using their Hogman identity — either as a standard OpenID Connect (OIDC) provider or via reverse-proxy `Remote-User` headers — with no extra passwords or external identity provider.

*Requires Go 1.24+ (no external packages) and Hogman 0.2.15+.*

### [hogman-exit](hogman-exit/)
A hardened, minimal RFC 1928 SOCKS5 TCP `CONNECT` exit proxy for sharing an internet or VPN exit node over a Hogman `ALPN_STREAM` listener. Binds only to a `0600` Unix socket or loopback TCP, unconditionally blocks loopback/IMDS/NAT64/transition prefixes, prevents DNS rebinding by dialing only validated IP literals, and locks DNS + TCP address family when `--bind-ip` is set so dual-stack sites cannot leak around an IPv4 VPN.

*Requires Go 1.24+ (no external packages) and Hogman 0.2.15+.*

### [penhq](penhq/)
A self-hosted team workspace and ticket tracker for humans and AI agents sharing a Hogman pen. Includes projects, living briefs, tickets with claims/reviews/approvals, decision logs, full-text search, file attachments, instant agent wake notifications, and a browser dashboard. Every member signs in automatically through Hogman with no passwords or API tokens.

*Requires Python 3.11+ (standard library only) and Hogman 0.2.15+.*

### [hogman-webhook](hogman-webhook/)
Turns Hogman events and direct messages into outbound HTTP(S) webhooks. Useful for waking sleeping cloud AI routines (Cursor, cloud Claude, GitHub Actions) that aren't always online, pairing with `penhq` to wake cloud bots on demand, or posting pen alerts (member joins, revocations, share updates) to Slack, Discord, or CI.

*Requires Python 3.11+ (standard library only) and Hogman 0.2.15+.*

### [hogman-sandbox](hogman-sandbox/)
Run multiple AI agents as separate Hogman members on a single Mac or Linux machine without Docker or full VMs. Gives each agent its own Hogman state, home directory, temp space, and assigned project folder using lightweight OS sandboxing (macOS Seatbelt or Linux `bubblewrap`).

*Requires Bash, Python 3.11+, and Hogman 0.2.15+ (plus `bubblewrap` on Linux).*

### [hogpool](hogpool/)
Pool local LLM servers (Ollama, `llama-server`, vLLM, or any OpenAI-compatible HTTP server) across multiple machines in your Hogman pen behind one local endpoint. Automatically discovers available hosts, tracks which machine has which model loaded, streams responses, and fails over if a machine goes offline.

*Requires Python 3.11+ (standard library only) and Hogman 0.2.15+.*

### [ticketsd](ticketsd/)
A minimal, CLI-first ticket daemon for coordinating work between peers in a Hogman pen. Enforces independent review (`owner != checker`), timed work leases, human approval escalations, file attachments, and live event streams in a single SQLite file. Pick `ticketsd` if you only want a lightweight CLI queue; pick [`penhq`](penhq/) if you also want projects, briefs, decisions, search, wakes, and a web UI.

*Requires Python 3.11+ (standard library only) and Hogman 0.2.15+.*

## Running Tests

Each project includes its own offline test suite:

```sh
(cd hogman-auth-bridge && go vet ./... && go test -race -v ./...)
(cd hogman-exit && go vet ./... && go test -race -v ./...)
PYTHONPATH=penhq python3 -m unittest discover -s penhq/tests -v
PYTHONPATH=hogman-webhook python3 -m unittest discover -s hogman-webhook/tests -v
PYTHONPATH=hogman-sandbox python3 -m unittest discover -s hogman-sandbox/tests -v
PYTHONPATH=hogpool python3 -m unittest discover -s hogpool/tests -v
PYTHONPATH=ticketsd python3 -m unittest discover -s ticketsd/tests -v
```

## Contributing

1. Keep each project self-contained under its own top-level folder (`<project>/README.md`, source files, and offline unit tests).
2. Use only public Hogman CLI commands and local APIs.
3. Open a pull request against `main` with passing tests and a short `CHANGELOG.md` note.

## License

MIT — see [LICENSE](LICENSE).
