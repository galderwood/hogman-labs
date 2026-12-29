# Security Policy

## Scope

`galderwood/hogman-labs` contains experimental user-space reference applications built on top of [Hogman](https://github.com/galderwood/hogman)'s public developer APIs.

- Projects here are **not** part of Hogman core and are **not** audited to Hogman core security standards.
- All tools here rely on local Unix domain sockets (`0600` sockets inside `0700` directories) and Hogman's verified `X-Hogman-*` identity headers. Never mount a Hogman identity-trusted socket into an untrusted container or expose it to other local OS users.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

- For vulnerabilities in `hogman-labs` reference apps, use GitHub's private vulnerability reporting on this repository (or contact the maintainers privately via the security contact listed in `galderwood/hogman`).
- For vulnerabilities in Hogman core (`hogman`, `hogman-registry`, `hogman-relay`, or `hogman-hostd`), follow the security policy in [`galderwood/hogman`](https://github.com/galderwood/hogman/blob/main/SECURITY.md).
