# `hogman-ssh`

Keyless, single-user SSH over [Hogman](https://hogman.network) — zero client SSH keys, zero passwords, zero root privileges, and zero OS DNS or TUN changes.

`hogman-ssh` runs on the host as your normal OS user behind a `0600` Unix domain socket authenticated by Hogman's HMAC-signed `peer_identity_key` preamble. On client machines, it gives you both zero-setup direct access (`hogman-ssh home-server`) and optional OpenSSH integration (`hogman-ssh setup` for stock `ssh`, `scp`, `rsync`, `git`, and VS Code / Cursor Remote-SSH).

## Hogman Features Used

- **Declarative `hogman.toml` + `hogman apply`:** Configures the host SSH daemon and Unix-socket listener declaratively in one manifest (using portable `{home}` paths).
- **Managed addon services (`[services.ssh]`):** Supervises `hogman-ssh serve` as an unprivileged user service via `launchd` / `systemd`.
- **Raw Unix-socket stream listeners (`ALPN_STREAM`) with `peer_identity_key`:** Writes an HMAC-SHA256-signed `HGPI\x01` preamble (carrying verified `group_id`, `pen`, `service`, `peer_id`, `member_id`, `handle`, and `device`) before splicing bytes, enabling user-level `@alice` allowlists so newly enrolled devices work immediately with zero host edits.
- **Live revocation & kick teardown:** Kicking a member or revoking a device in Hogman closes active `ALPN_STREAM` connections immediately, triggering `hogman-ssh` to terminate the live shell and its background jobs.
- **Stdio stream tunneling (`hogman connect --stdio`):** Bridges OpenSSH `ProxyCommand` directly onto Hogman's encrypted QUIC stream (with optional `direct_only = false` relay fallback and trust-on-first-use (TOFU) host pinning).
- **Read-only status lookup (`hogman status --json`):** Resolves active pens locally with zero network calls for zero-setup direct mode (`hogman-ssh home-server`).

## Host Setup (macOS & Linux)

1. Build and install `hogman-ssh`:
   ```sh
   cd hogman-ssh
   go build -o ~/.local/bin/hogman-ssh .
   ```
2. Bootstrap `~/.hogman-ssh/` (`0700` dirs, `0600` 32-byte `peer_identity.key`, `0600` Ed25519 host key, and template `0600` `config.toml`):
   ```sh
   hogman-ssh init-host
   ```
3. Edit `~/.hogman-ssh/config.toml` and fill in `allowed_group_ids` (from `hogman status --json`) and `allowed`:
   ```toml
   allowed_group_ids = ["<64-hex-group-id>"]
   expected_service = "home-server"
   allowed = ["@alice"]   # or "@alice/workstation", "member:<32-hex>", "peer:<64-hex>"
   ```
4. Add the service and listener to `~/.config/hogman/hogman.toml` and apply it:
   ```toml
   [services.ssh]
   exec = ["{home}/.local/bin/hogman-ssh", "serve", "--config", "{home}/.hogman-ssh/config.toml"]

   [pens.my-pen.listeners.home-server]
   target = "{home}/.hogman-ssh/run/hogman-ssh.sock"
   peer_identity_key = "{home}/.hogman-ssh/run/peer_identity.key"
   allow = "all"
   direct_only = false
   ```
   ```sh
   hogman apply
   ```

To rotate the per-listener HMAC key live with no restart:
```sh
hogman-ssh init-host --rotate-key
```

## Client Usage (macOS, Linux & Windows)

**Zero-setup direct mode** (never modifies `~/.ssh/config`, works on any OpenSSH version):
```sh
hogman-ssh home-server
hogman-ssh home-server.my-pen -- ls -la
```

**Optional OpenSSH integration** (requires OpenSSH `>= 9.6`, adds one `Include` line at the top of `~/.ssh/config`):
```sh
hogman-ssh setup
ssh home-server.hogman
scp report.pdf home-server.hogman:~/
rsync -av ./site home-server.hogman:~/site
```
Use `hogman-ssh setup --print` to manage `~/.ssh/config` yourself, `--status` to check installation, or `--uninstall` to remove the managed block.

## Security Notes

- **Two-layer identity verification:** Hogman verifies pen membership at the QUIC layer and signs each UDS stream with `HGPI\x01` HMAC-SHA256 (`peer_identity_key`). `hogman-ssh` verifies `SO_PEERCRED`/`LOCAL_PEERCRED`, the HMAC tag (Authenticate-then-Parse), timestamp skew (`±30s`), and replay nonce before parsing JSON or starting SSH.
- **Handle-reuse protection:** First verified login matching `@alice` pins `(group_id, alice) -> member_id` in `0600` `~/.hogman-ssh/member_pins.json`, so enrolling a new laptop under `@alice` works immediately with zero host edits while reassigning the handle to another person fails closed.
- **Revocation kills active sessions:** Kicking a member or revoking a device closes the UDS stream and kills every process in the session (`sid == shellPid`: `SIGHUP` → 3s grace → `SIGKILL`), including background jobs.
- **Locked-down SSH surface:** Modern algorithms only (Ed25519 host key, `mlkem768x25519-sha256` / `curve25519-sha256`, AES-GCM / ChaCha20-Poly1305, EtM SHA-2 MACs), `root` rejected, X11/agent/`-R`/`streamlocal` disabled, `-L` restricted strictly to literal loopback (`127.0.0.1` / `::1` / `localhost` with zero DNS), strict `AcceptEnv` (`TERM`/`LANG`/`LC_*`/`COLORTERM`), and bounded `0600` JSONL audit logs (never logging exec arguments or terminal I/O).
- **Supervisor defaults:** Under `[services.ssh]`, Linux `systemd --user` runs with `NoNewPrivileges=yes` (blocking `sudo`/`su` inside remote shells) and macOS `launchd` runs with `ProcessType=Background`. Hosts that specifically require `sudo` over SSH should use standard `sshd` or a custom user unit.

## Running Tests

```sh
cd hogman-ssh
go vet ./...
go test -race -v ./...
```
