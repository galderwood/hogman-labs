# Design Doc: Keyless SSH via `hogman-ssh` (v2 — Red-Teamed)

**Status:** Red-teamed against live `galderwood/hogman`, `galderwood/hogman-labs`, and `golang.org/x/crypto@v0.47.0/ssh`; unanimously reviewed and signed off by security reviewers  and core maintainers ; ready for the operator's go + `D-130`.  
**Target repos:**
- **Core (`galderwood/hogman`):** One generic declarative `hogman.toml` option (`peer_identity_key`) for raw Unix-socket addons, plus two tiny generic fixes to `hogman connect --stdio` — **zero SSH code, zero SSH CLI commands, zero `~/.ssh/config` logic, zero interactive `[y/N]` prompts.**
- **Addon (`galderwood/hogman-labs/hogman-ssh`):** Standalone Go binary owning 100% of client and server SSH functionality (`hogman-ssh <host>`, `hogman-ssh setup`, `hogman-ssh proxy`, `hogman-ssh init-host`, `hogman-ssh serve`).

---

## 1. Problem & User Experience

Tunneling SSH over Hogman today requires running OS `sshd` on the host and managing SSH client keys (`~/.ssh/id_*`, `authorized_keys`, `ssh-copy-id`) across every device.

`hogman-ssh` gives pen members **zero-key, zero-password, single-user SSH** over Hogman without root privileges, TUN/VPN drivers, or OS DNS changes.

### Day-to-day flows

1. **Zero-setup shell (never touches `~/.ssh/config`):**
   ```sh
   hogman-ssh home-server
   hogman-ssh home-server.my-pen -- ls -la
   ```
2. **Optional one-time OpenSSH integration (for stock `ssh`, `scp`, `rsync`, `git`, VS Code / Cursor Remote-SSH):**
   ```sh
   hogman-ssh setup          # adds 1 Include line to ~/.ssh/config
   ssh home-server.hogman
   scp report.pdf home-server.hogman:~/
   rsync -av ./site home-server.hogman:~/site
   ```
3. **Buying a new laptop:**
   - Enroll the new laptop into `my-pen` under `@alice` (owner approval + SAS verification).
   - Run `hogman-ssh home-server` (or `hogman-ssh setup` + `ssh home-server.hogman`).
   - Works immediately with **zero edits on `home-server`** when the host allows `@alice` in `my-pen`.
4. **Standard `sshd` stays supported:**
   - `hogman-ssh <host>` and `hogman-ssh setup` both tunnel over `hogman connect --stdio`, so they work seamlessly against hosts running plain `sshd` too.

---

## 2. Architecture

```mermaid
flowchart LR
    C["Client: hogman-ssh / ssh / scp / VS Code"] --> P["hogman-ssh proxy"]
    P -->|"exec"| HC["hogman connect --stdio"]
    HC -->|"QUIC ALPN_STREAM (mTLS)"| HD["Host: hogman-daemon"]
    HD -->|"1. Check pen membership + listener allow\n2. Write HMAC peer_identity v1 preamble"| UDS["0600 UDS\n~/.hogman-ssh/run/hogman-ssh.sock"]
    UDS --> S["hogman-ssh serve\n(unprivileged host user)"]
    S -->|"3. Verify SO_PEERCRED + HMAC + ts/nonce + group_id/service\n4. Check hogman-ssh allowed (@user, @user/device, member:, peer:)"| SH["User Shell (PTY) / exec / SFTP / 127.0.0.1 forward"]
```

### Clean Core / Addon Split

| Responsibility | Owner | Notes |
|---|---|---|
| Raw-UDS HMAC `peer_identity_key` preamble + `PeerIdentityView.device_name` | `galderwood/hogman` | Generic primitive reusable by any non-HTTP `hogman-labs` addon (SSH, SFTP, DB proxies). Zero SSH code in core. |
| `hogman connect --stdio` hygiene (reject `http_identity`, always print target banner to `stderr`) | `galderwood/hogman` | Two tiny generic safety fixes; eliminates extra subprocesses or `api.sock` dependency in `hogman-ssh proxy`. |
| Host bootstrap (`init-host`) + keyless SSH server (`serve`) | `galderwood/hogman-labs/hogman-ssh` | Unprivileged Go binary (`golang.org/x/crypto/ssh` + PTY + `pkg/sftp`), supervised via `[services.ssh]`. |
| Zero-setup client (`hogman-ssh <host>`) + optional OpenSSH `Include` (`setup` / `proxy`) | `galderwood/hogman-labs/hogman-ssh` | Routes `<service>[.<pen>].hogman` through `hogman connect --stdio`. |

---

## 3. Core `hogman` Additions (Generic Addon Plumbing Only)

### 3.1 Declarative `hogman.toml` schema & host naming convention

Each host exposes its SSH service under a **unique service slug** (conventionally the host's short name, `3..=20` lowercase `[a-z0-9-]`, e.g., `home-server`, NOT a shared slug `ssh` that would collide across multiple hosts in the same pen):

```toml
[services.ssh]
exec = ["{home}/.local/bin/hogman-ssh", "serve", "--config", "{home}/.hogman-ssh/config.toml"]

[pens.my-pen.listeners.home-server]
target = "{home}/.hogman-ssh/run/hogman-ssh.sock"
peer_identity_key = "{home}/.hogman-ssh/run/peer_identity.key"
allow = "all"
direct_only = false   # optional: allow relay fallback for laptops on cellular/hotel CGNAT
```

*(Note on `hogman.toml` schema verified against `hogman-cli/src/manifest/schema.rs`: `[services.*]` accepts only `exec` and `cwd` under `#[serde(deny_unknown_fields)]`; `listeners.*.target` takes a raw absolute Unix socket path, **not** `unix://`. Core extends its single-pass `{home}` expander to `listeners.*.target` and `listeners.*.peer_identity_key` — keeping `hogman.toml` and `hogman export` portable and free of hardcoded user paths — and adds `#[serde(default, skip_serializing_if = "Option::is_none")] peer_identity_key: Option<String>` to `LocalStreamSpec` with zero `streams.json` schema bump and zero new third-party Rust crates.)*

### 3.2 Why `allow = "all"` is allowed with `peer_identity_key` (distinct from `http_identity`)
In core `hogman`, `listeners.<name>.allow` resolves entries into static `Ed25519PublicKey`s in `streams.json` (and rejects bare `@alice`). While `http_identity = true` keeps `allow = "all"` forbidden in `validate_stream_service_spec`, `peer_identity_key` explicitly permits `allow = "all"` (with zero interactive `[y/N]` prompts) under these exact invariants in `validate_stream_service_spec`:
1. `peer_identity_key` is valid **only** when `target` is a Unix socket whose parent dir is `0700` and owned by the current UID, `proto == tcp`, and `http_identity == false` (`peer_identity_key` is rejected on TCP/UDP loopback targets and alongside `http_identity = true`; normal TCP/UDP game listeners keep existing `allow = "all"` behavior unchanged).
2. Core **refuses the stream at dial time** if `peer_identity_key` is missing, a symlink, not owned by the current UID, not `0600`, or not exactly 32 bytes — a missing key can never fall back to forwarding without a preamble.
3. **Explicit core docs & `D-130` contract:** `peer_identity_key` + `allow = "all"` means **the backend is the access control and MUST verify the HMAC and its own allowlist** (pointing it at a backend that ignores the preamble exposes that socket to every pen member).

Hosts that prefer static device-level QUIC filtering can still set `allow = ["@alice/workstation"]`.

### 3.3 `peer_identity_key` validation & boot-order safety
- **Scope:** Valid only on Unix-socket listeners with `http_identity = false`. Rejected on TCP/UDP listeners or alongside `http_identity = true`.
- **Config-load vs stream-open validation (avoids `systemd`/`launchd` boot races):**
  - At `hogman apply` / daemon startup (`validate_stream_service_spec`): validate `peer_identity_key`'s path syntax, non-state-dir `DialGuard` (must be outside `HOGMAN_STATE_DIR`), and `0700` non-symlink parent directory — do **not** require the key file to already exist at daemon boot so `HostdServer` never fails to start if an addon initializes lazily.
  - On each UDS stream dial (no stale `(inode, mtime)` cache): open `peer_identity_key` with `O_NOFOLLOW`, verify regular file + owned by current UID + mode `0600` (zero group/other bits) + `0700` parent dir + exact **32 raw bytes** (single canonical format; no dual hex/raw parsing). Fail closed per stream if missing or invalid.

### 3.4 Preamble wire format (`HGPI\x01`)
Written and flushed to the Unix socket under a **2-second timeout + cancellation select** immediately before splicing QUIC stream bytes:

1. 5-byte magic + version: `HGPI\x01`
2. 2-byte big-endian payload length `L` (`1 <= L <= 4096`)
3. `L`-byte UTF-8 JSON payload:
   ```json
   {"v":1,"group_id":"<64-hex>","pen":"my-pen","service":"home-server","peer_id":"<64-hex>","member_id":"<32-hex|null>","handle":"<str|null>","device":"<str|null>","ts":1798740000,"nonce":"<32-hex>"}
   ```
4. 32-byte raw `HMAC-SHA256(key, "HGPI\x01" || uint16_be(L) || payload)`

**Core identity plumbing required:**
- Extend `PeerIdentityView` (`hogman-hostd/src/acl/identity.rs`) to carry validated `device_name` (alongside `handle` and `member_id`), and pass `pen_slug` from `hogman-daemon` into `HostdServer` (which already knows `group_id` and `service`).
- When `PeerIdentityMap` has no entry (Phase-A pen or immediately post-`RotateOwner` before a fresh `SignedDirectorySnapshot` syncs), emit `"member_id":null,"handle":null,"device":null` (never fabricate or omit fields).

### 3.5 Two tiny generic fixes to `hogman connect --stdio`
1. **Fail closed on `http_identity`:** Reject `stdio && svc.http_identity` instead of silently piping raw SSH bytes into an HTTP/1.1 identity bridge.
2. **Always print target banner to `stderr`:** Before splicing stdin/stdout, emit one sanitized line to `stderr`:
   `hogman: connected <service> -> @<handle>/<device> [<fp>] (pen: <pen_slug>)`
   so bare `<service>.hogman` can never silently point at a different host after a `default_pen` change.

---

## 4. `hogman-ssh` Design (`galderwood/hogman-labs/hogman-ssh`)

### 4.1 One-time host bootstrap (`hogman-ssh init-host`)
Because `hogman apply` validates the Unix socket parent directory in Phase 0 *before* installing/starting `[services.ssh]`, operators run `hogman-ssh init-host` once before `hogman apply`:
- Creates `0700` `~/.hogman-ssh` and `0700` `~/.hogman-ssh/run` (`O_NOFOLLOW`, UID check, `len(socketPath) <= 102` for macOS `sun_path` safety).
- Creates `0600` `~/.hogman-ssh/run/peer_identity.key` (`O_CREAT|O_EXCL|O_NOFOLLOW`, 32 random bytes from `crypto/rand`, **one dedicated key per listener — never shared across addons**) if absent. Supports `hogman-ssh init-host --rotate-key` to atomically replace the key (`0600` temp file + rename); both `hogman-daemon` (per dial) and `hogman-ssh serve` (per accept) re-read and validate the key file so rotation takes effect immediately with zero restart.
- Generates `0600` `~/.hogman-ssh/host_ed25519_key` (Ed25519) if absent — isolated from Hogman's master device key, zero manual key management.
- Writes a template `0600` `~/.hogman-ssh/config.toml` with `allowed = []` (fails closed until the operator configures `group_id` + `allowed`) and prints the exact `[services.ssh]` and `[pens.<pen>.listeners.<host>]` block to paste into `hogman.toml`.

### 4.2 Host configuration (`~/.hogman-ssh/config.toml`, `0600`)
```toml
socket = "~/.hogman-ssh/run/hogman-ssh.sock"
peer_identity_key = "~/.hogman-ssh/run/peer_identity.key"
host_key = "~/.hogman-ssh/host_ed25519_key"
audit_log = "~/.hogman-ssh/audit.log"

# Required cryptographic scope: prevents cross-pen @alice confusion and cross-listener replay
allowed_group_ids = ["<64-hex-group-id>"]
expected_service = "home-server"   # optional: pin to a specific listener slug

# Fail-closed explicit allowlist (empty or "all"/"*" rejected at startup):
#   @alice              -> any active device of @alice (supports buying a new laptop!)
#   @alice/workstation  -> active device(s) of @alice with display name "workstation"
#   member:<32-hex>     -> rename-proof member ID
#   peer:<64-hex>       -> cryptographic single-device pin (works even in Phase-A pens)
allowed = ["@alice"]

allow_loopback_forward = true   # literal 127.0.0.1 / ::1 / localhost only (for VS Code/Cursor Remote-SSH)
max_pending_handshakes = 32
max_conns = 16
max_conns_per_peer = 4
max_sessions = 32               # total active shell/exec/sftp channels across all connections
max_forwards_per_conn = 64
```

**Fail-closed config loading:**
- Refuse non-`0600` or symlinked `config.toml` (or parent dir not `0700` / not owned by current UID).
- Reject unknown TOML fields.
- Reject empty `allowed_group_ids` or empty `allowed`; reject `"all"`, `"ALL"`, `"*"`, `"@*"`, `"@alice/*"`, or whitespace in entries.
- Expand only a leading `~/` via verified `$HOME` (reject `~otheruser`). Validate `len(socket) <= 102`.

### 4.3 Preamble & identity verification (`hogman-ssh serve`)
1. **Transport boundary:** Listen strictly on the `0600` UDS (zero TCP port). Verify `SO_PEERCRED` / `LOCAL_PEERCRED` UID == own UID immediately on `Accept()`.
2. **Pre-auth slot & deadline:** Acquire `max_pending_handshakes` slot (separate from authenticated `max_conns` so unauthorized peers cannot starve authorized users). Set a 2s read deadline on the UDS; read `HGPI\x01`, uint16 length (`1..=4096`), payload, and 32-byte tag.
3. **Authenticate-then-Parse:** Open and verify `peer_identity.key` (`O_NOFOLLOW`, regular file, UID, `0600`, exact 32 bytes — fail closed on any mismatch or group/other permission bits), then verify `HMAC-SHA256` in constant time (`hmac.Equal`) **before** JSON decoding.
4. **Strict JSON decoding:** Decode with `DisallowUnknownFields`, single object + trailing EOF check, lowercase exact key check (reject duplicate keys), `v == 1`, `ts > 0`.
5. **Replay & skew guard:**
   - Reject if `|now - ts| > 30s`.
   - Retain seen nonces strictly longer than `2 * max_skew`: until `max(seen_at + 70s, ts + 35s)`.
   - Never insert unauthenticated nonces into the cache. If the bounded cache is still full after sweeping expired entries, **fail closed** (reject new connections rather than evicting live nonces).
6. **Context & allowlist authorization:**
   - Verify `group_id` is in `allowed_group_ids` (and `service == expected_service` if configured).
   - If `handle == null` (Phase-A / post-`RotateOwner`), fail closed for `@handle`, `@handle/device`, and `member:` rules — only match explicit `peer:<64-hex>`.
   - **Handle-reuse TOFU pin:** On the first verified match of a `@handle` (or `@handle/device`) rule with non-null `member_id`, atomically persist `(group_id, handle) -> member_id` in `0600` `~/.hogman-ssh/member_pins.json`. On subsequent connects, reject any session where `handle` matches but `member_id` differs (emitting a clear audit event). This keeps the operator's "buy a new laptop under `@alice` works immediately" flow intact (same `member_id`) while blocking silent handle-reuse takeover if a handle is ever reassigned.
   - Verify caller matches `allowed` AND enforce `max_conns` + `max_conns_per_peer` **before** calling `ssh.NewServerConn`.

### 4.4 SSH server hardening (`golang.org/x/crypto/ssh`)
- **Pre-auth deadline & cleanup:** Set 10s deadline for `ssh.NewServerConn`; **immediately clear the deadline** (`conn.SetDeadline(time.Time{})`) once the handshake succeeds so active sessions are not killed at 10s.
- **Keyless auth with `NoClientAuthCallback`:**
  - `NoClientAuth: true`, `MaxAuthTries: 2`, `ServerVersion: "SSH-2.0-hogman-ssh"`.
  - `NoClientAuthCallback` rejects `requested_user == "root"` (fail-closed safety against mistaken `ssh root@host` scripts), logs both `requested_user` and `effective_user` to `audit.log`, and sends a brief `BannerCallback` notice if `requested_user != effective_user` (while still letting `hogman-ssh host` work smoothly when local `$USER != remote $USER`).
- **Explicit modern crypto only (no weak defaults):**
  - Host key: Ed25519 only.
  - `KeyExchanges`: `mlkem768x25519-sha256`, `curve25519-sha256`.
  - `Ciphers`: `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com`.
  - `MACs`: `hmac-sha2-256-etm@openssh.com`, `hmac-sha2-512-etm@openssh.com` *(explicitly set so `SetDefaults()` never advertises `hmac-sha1`)*.
- **Keepalives & global requests:**
  - Explicitly service global requests: reply `true` to `keepalive@openssh.com`; reply `false` + audit-log to `tcpip-forward` (`-R`) and `streamlocal-forward@openssh.com`.
  - Server sends periodic `keepalive@openssh.com` every **60s** (disconnect after 3 missed replies) — keeps idle interactive terminals alive past `hogman-hostd`'s 30-minute stream idle timeout while detecting half-open dead peers promptly.
- **Channels & environment:**
  - **Supported:** `shell` (PTY + `window-change` resize), `exec`, `sftp` (`github.com/pkg/sftp` configured with `sftp.WithServerWorkingDirectory(homeDir)` so relative `scp` paths work even when `launchd`/`systemd` starts with CWD `/`).
  - **Off unconditionally:** `x11-req`, `auth-agent-req@openssh.com`, `tcpip-forward`, `streamlocal-forward@openssh.com`.
  - **Local forwarding (`direct-tcpip` / `-L`):** When `allow_loopback_forward = true`, capped at `max_forwards_per_conn` with a 5s dial timeout, and **zero DNS lookup**: accept ONLY literal `127.0.0.1`, literal `::1` (via `netip.ParseAddr`, explicitly rejecting `.Is4In6()`, `.Zone() != ""`, `0.0.0.0`, `::`, and `127.0.0.2`–`127.255.255.254`), or exact case-insensitive `"localhost"` (dialing literal `127.0.0.1:<port>` directly). Require `1 <= DestPort <= 65535`.
  - **Clean session env & umask:** Construct a clean child environment (`HOME`, `USER`, `LOGNAME`, `SHELL`, standard `PATH` including `/usr/local/bin` and `/opt/homebrew/bin` on macOS so `git`/`rsync`/VS Code Remote-SSH work under `launchd`/`systemd`'s minimal `PATH`, plus allowlisted `TERM`, `LANG`, `LC_*`, `COLORTERM` only — never arbitrary client `env` requests). Reset `umask(0022)` inside spawned child sessions while keeping `hogman-ssh`'s own files `0600`/`0700`.
- **Supervisor defaults (`[services.ssh]`):**
  - Linux `systemd --user` generated by `hogman apply` keeps `NoNewPrivileges=yes` by default (blocking `sudo`/`su` inside `[services.ssh]` shells — zero new TOML knobs; operators who explicitly want remote `sudo` run `hogman-ssh serve` in their own user unit, documented as a deliberate security choice).
  - macOS `launchd` uses `ProcessType=Background` (performance-only trade-off, documented).
- **Channel EOF vs Transport EOF + Session-wide revocation teardown:**
  - Close the slave PTY FD in the parent immediately after `cmd.Start()`.
  - On `SSH_MSG_CHANNEL_EOF` (e.g., `echo hi | hogman-ssh host -- cat`): close child stdin pipe only, drain stdout/stderr, send `exit-status` before `ch.Close()`.
  - **Process attributes:** PTY sessions use `Setsid: true, Setctty: true, Ctty: 0`; non-PTY `exec` uses `Setpgid: true` *(never both `Setsid` and `Setpgid` together — returns `EPERM`)*.
  - **Revocation / transport EOF kill (session-ID based, not just `-shellPgid`):** When `hogman-hostd` closes the UDS stream (e.g., on Layer-0 `hogman kick` / `RevokeDevice` / freeze — note GMK rotation alone does not drop existing streams), `sshConn.Wait()` returns. Before reaping `cmd.Wait()`, `hogman-ssh` kills **every same-UID process in that session (`sid == shellPid`)** (enumerating via `/proc/[0-9]*/stat` on Linux and `KERN_PROC_ALL` on macOS, plus `-tcgetpgrp(ptmx)` and `-shellPgid`), sending `SIGHUP` → 3s grace → `SIGKILL` so interactive shell background jobs (which job control places in new PGIDs!) cannot survive revocation.
- **Hardened JSONL audit log (`0600`):**
  - Opened inside verified `0700` dir with `O_NOFOLLOW` + regular-file + UID + `0600` check; mutex-serialized size-capped rotation (`audit.log` → `audit.log.1`, 2 × 10 MiB max).
  - Strict JSONL via `encoding/json` recording `ts`, `event`, `group_id`, `pen`, `service`, `handle`, `device`, `peer_id`, `requested_user`, `effective_user`, `session_type`, `duration_ms`, `exit_code` — never logging exec command arguments, env values, or terminal I/O.
  - Rate-limit / coalesce repeated rejected-peer log entries per `peer_id` so an unauthorized pen member cannot roll over and erase legitimate audit history.

### 4.5 Client commands (`hogman-ssh <target>`, `setup`, `proxy`)

- **Slug validation (every mode):** Service and pen slugs strictly match `^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$` (`3..=32` chars, alphanumeric start and end, blocking `-oProxyCommand=...` flag injection).
- **Direct zero-setup mode (`hogman-ssh [flags] <target> [-- <remote-cmd...>]`):**
  - Accepts `<service>` or `<service>.<pen>` (optional `--peer <@handle/device|64-hex>` and common SSH flags `-L`, `-N`, `-t`, `-T`, `-v`, `-l`).
  - Resolves `<pen>` cleanly so `known_hosts` is keyed to canonical `<service>.<resolved-pen>.hogman` (preventing `known_hosts` collisions when switching `default_pen`).
  - Invokes local `ssh` with `-o ProxyCommand=... -o ProxyJump=none -o CanonicalizeHostname=no -- <service>.<resolved-pen>.hogman [<remote-cmd...>]` — never touches `~/.ssh/config` and immune to a user's `Host *` `CanonicalizeHostname yes` or `ProxyJump` settings!
  - Works even on older OpenSSH `< 9.6` (such as stock Windows 11 `OpenSSH_for_Windows_9.5p1`) because `hogman-ssh` validates `<target>` itself before calling `ssh`.
- **Optional OpenSSH integration (`hogman-ssh setup [--print|--status|--uninstall]`):**
  - Parses `stderr` of `ssh -V` with `OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)` using **integer comparison** (`major > 9 || (major == 9 && minor >= 6)`, properly accepting `OpenSSH_10.3p1` and rejecting `OpenSSH_for_Windows_9.5p1`). Refuses wildcard `Include` installation on `< 9.6` (CVE-2023-51385 defense; offers `--print` or direct `hogman-ssh <host>`).
  - Writes `0600` `~/.hogman-ssh/ssh_config`:
    ```sshconfig
    Host *.hogman
      ProxyCommand '<canonical-hogman-ssh>' proxy -- '%h'
      CanonicalizeHostname no
      ProxyJump none
    ```
    - Unix: rejects canonical binary paths containing `'`, `\`, `!` (for `csh`/`tcsh` history expansion inside single quotes), `$`, `` ` ``, whitespace, newlines, or control chars.
    - Windows: uses double-quoted command syntax verified live on Windows 11 OpenSSH (both `CreateProcess` and `cmd.exe` edge cases with spaces in path), rejecting `"`, `%`, `&`, `|`, `<`, `>`, `^`, `!`, newlines.
    - Never sets `StrictHostKeyChecking` or `UserKnownHostsFile`.
  - Inserts unquoted `Include ~/.hogman-ssh/ssh_config` inside a deterministic begin/end marker block at the **top** of `~/.ssh/config` (preserving any leading UTF-8 BOM and CRLF line endings; refusing symlinks/reparse points or group/world-writable `~/.ssh` with `--print` guidance; atomic `0600` write; `O_NOFOLLOW` backup that does not overwrite an existing backup on idempotent re-runs; `--uninstall` deletes only the marked block).
- **Proxy helper (`hogman-ssh proxy -- <host>`):**
  - Strictly validates `^[a-z0-9][a-z0-9-]{1,30}[a-z0-9](\.[a-z0-9][a-z0-9-]{1,30}[a-z0-9])?\.hogman$`.
  - Thin, zero-extra-subprocess `exec` of `hogman connect --stdio [--pen <pen>] -- <service>` (honoring `HOGMAN_BIN`). Relies on §3.5 so `hogman` itself rejects `http_identity` and prints the resolved `@handle/device` + pen to `stderr`. Multi-pen users without `default_pen` fail closed unless `<service>.<pen>.hogman` is specified.

---

## 5. Threat Model & Honest Security Boundaries

- **Accidental `allow = "all"` in `hogman.toml`:** By design, `hogman-ssh` enforces its own fail-closed `allowed_group_ids` + `allowed` list against the HMAC-signed preamble.
- **Same-UID sandboxed agent escape (`hogman-sandbox` Seatbelt / `bwrap`):**
  1. `hogman-sandbox` already blocks `connect()` to any UDS outside the agent's sandbox (`EPERM` verified live on macOS; `--tmpfs` mount namespace on Linux).
  2. Even if a sandbox profile were misconfigured to allow dialing `hogman-ssh.sock`, the sandbox cannot read `~/.hogman-ssh/run/peer_identity.key` (`0700`/`0600`), so it cannot forge a valid `HGPI\x01` HMAC preamble.
  3. Follow-up hygiene: add `~/.hogman-ssh` to `hogman-sandbox`'s forbidden `--workspace` directory list (alongside `~/.hogman` and `~/.ssh`).
- **Malicious Git/SSH URL injection (CVE-2023-51385):** Blocked by OpenSSH `>= 9.6` setup version gate + strict quoting + `--` + strict slug validation.
- **Loopback-only `-L` (`direct-tcpip`):** Honest framing — users in `allowed` have full shell privileges as the target OS user (and can already run `curl` from a shell), so loopback-only `-L` is **defense-in-depth** against accidental proxying and untrusted local IDE/client forward requests, not a network isolation boundary against an authorized shell user.
- **Compromised/lost laptop or kicked member:** Layer-0 `hogman kick` / `RevokeDevice` / freeze drops the active QUIC stream, triggering session-wide (`sid`) process-group teardown (`SIGHUP` → 3s → `SIGKILL`) and blocking all reconnects.

---

## 6. Verification Plan

1. **Core `hogman` PR (`peer_identity_key` + `connect --stdio` fixes):**
   - Exact `HGPI\x01` HMAC preamble unit + integration tests; `PeerIdentityView` `device_name` propagation; Phase-A / post-`RotateOwner` `null` identity fields; rejection on TCP/UDP and `http_identity = true`; fail-closed on missing, symlinked, wrong-length, or non-`0600` key file; zero daemon boot failure if key is absent at startup.
   - `connect --stdio`: rejects `http_identity = true`, emits target `@handle/device` + pen line to `stderr`.
2. **`hogman-ssh` PR (`galderwood/hogman-labs/hogman-ssh`, wired into `go test -race ./...` CI):**
   - **Preamble & replay:** valid MAC, tampered MAC, wrong key, group/other-readable or !=32-byte key file (fail-closed on **both** core and `hogman-ssh`), `--rotate-key` live atomic rotation, wrong `group_id`/`service`, `handle: null` rejected for `@alice` and accepted for `peer:<hex>`, handle-reuse `member_id` pin mismatch rejected + audited, expired `ts` (`>30s`), replayed nonce at `t = 60s` (`> 2*skew`), cache-full fail-closed, duplicate/unknown JSON keys, oversized payload, 2s slowloris timeout.
   - **Allowlist & concurrency:** `@alice`, `@alice/workstation`, `member:<hex>`, `peer:<hex>`; empty/`"all"`/wildcard config rejection; unauthorized handshake flood cannot exhaust `max_conns`; channel multiplexing capped by `max_sessions` & `max_forwards_per_conn`.
   - **Channels & crypto:** `KEXINIT` has zero RSA/SHA-1/CBC/`hmac-sha1`; `root` rejected; X11, agent, `-R`, `streamlocal`, `0.0.0.0`, `::ffff:127.0.0.1`, `127.0.0.53`, `169.254.169.254`, and `DestPort=0/70000` all rejected; `127.0.0.1` and `"localhost"` (no DNS) allowed; `AcceptEnv` drops `LD_PRELOAD`/`PATH` and keeps `TERM`; `SFTP` starts in `$HOME`.
   - **Session revocation kill:** spawn interactive PTY shell with both `sleep 60 &` and `nohup sleep 60 >/dev/null 2>&1 &`, drop UDS, assert shell AND both background children exit within 4s.
   - **Client `setup`/`proxy`/direct:** integer `ssh -V` parsing (`OpenSSH_10.3p1` pass, `OpenSSH_for_Windows_9.5p1` fail), BOM/CRLF/idempotent backup, symlink refusal, `CanonicalizeHostname no` + `ProxyJump none`, `Include` line verified live on macOS and Windows with `$HOME` containing a space and a single quote, and CVE-2023-51385 injection matrix (Unix + Windows VM including binary path with spaces).
   - **Sandbox regression:** live `hogman-sandbox` test confirming `EPERM` on `~/.hogman-ssh/run/hogman-ssh.sock` and `peer_identity.key`.
3. **End-to-end live gate:**
   - Interactive `zsh` PTY, `exec` (`echo hi | hogman-ssh host -- cat`), `scp`/`sftp`, `rsync`, VS Code/Cursor Remote-SSH loopback forward, and live `hogman kick` killing active shell + background jobs across real Hogman peers.

---

## 7. Staging: MVP vs Phase 2

- **MVP:**
  - Core `hogman`: `peer_identity_key` on Unix-socket listeners + 2 small `connect --stdio` fixes.
  - `hogman-labs/hogman-ssh`: macOS + Linux hosts (`init-host`, `serve`); macOS + Linux + Windows clients (`hogman-ssh <host>`, `setup`, `proxy`); standard one-time OpenSSH `known_hosts` TOFU prompt.
- **Phase 2 (optional, later):**
  - Publish SSH host-key fingerprint inside Hogman's signed host shares + `KnownHostsCommand` (eliminating even the one-time `yes/no` prompt).
  - Windows host support (ConPTY).
  - Optional promotion into core `hogman` if widely adopted.
