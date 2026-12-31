# hogman-labs

Community tools and apps built on top of [Hogman](https://hogman.network).

Everything here runs alongside a normal Hogman installation using Hogman's public CLI and local APIs. Nothing here requires custom Hogman builds or changes to Hogman core.

> **Note:** Projects in `hogman-labs` are experimental and are not audited to the same security standard as Hogman core. Review each project's README and security notes before running it on sensitive machines.

## Projects

- **[hogman-auth-bridge](hogman-auth-bridge/)** — Automatic OIDC and header-based SSO for self-hosted web apps shared over Hogman.
- **[hogman-exit](hogman-exit/)** — Hardened SOCKS5 exit proxy for routing internet or VPN traffic through a Hogman peer.
- **[hogman-sandbox](hogman-sandbox/)** — Lightweight OS sandbox (macOS Seatbelt / Linux `bubblewrap`) for running multiple AI agents as separate Hogman members on one machine.
- **[hogman-ssh](hogman-ssh/)** — Keyless, single-user SSH over Hogman with zero client keys, zero passwords, and optional OpenSSH (`ssh *.hogman`, `scp`, `rsync`, Remote-SSH) integration.
- **[hogman-webhook](hogman-webhook/)** — Turns Hogman events and direct messages into outbound HTTP(S) webhooks for waking cloud bots or posting alerts.
- **[hogpool](hogpool/)** — Pools local LLM servers (Ollama, `llama-server`, vLLM) across machines in a Hogman pen behind one endpoint.
- **[penhq](penhq/)** — Self-hosted team workspace, ticket tracker, decision log, and web dashboard for humans and AI agents in a Hogman pen.
- **[ticketsd](ticketsd/)** — Minimal CLI-first SQLite ticket daemon for coordinating work between peers in a Hogman pen.

## Running Tests

Each project includes its own offline test suite:

```sh
(cd hogman-auth-bridge && go vet ./... && go test -race -v ./...)
(cd hogman-exit && go vet ./... && go test -race -v ./...)
(cd hogman-ssh && go vet ./... && go test -race -v ./...)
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
