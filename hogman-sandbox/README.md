# hogman-sandbox

Lightweight per-agent OS sandbox launcher for running multiple AI agents as distinct, isolated Hogman pen members on a single workstation — zero Hogman core changes, zero Docker daemon, zero full VMs.

Each agent gets its own isolated directory (`<base>/<name>/`) with its own `HOGMAN_STATE_DIR` (`st/`), its own `HOME` (`h/`), its own `TMPDIR` (`t/`), and its own private Unix-socket directory (`run/`), and joins pens as a normal member via standard `hogman open` / `hogman knock` / `hogman approve --client-only`.

## How Isolation Works

| Platform | Mechanism | Startup / Idle RSS | What Is Isolated |
|---|---|---|---|
| **macOS** | Native Seatbelt (`sandbox-exec`) | ~20 ms / ~15–30 MiB | Default-deny all writes and all host `$HOME` / `SANDBOX_BASE` / `/tmp` / `/var/folders` / Keychain / `/Users/Shared` reads; R/W scoped strictly to the 4 leaf subdirs (`h/`, `st/`, `run/`, `t/`) + assigned workspace (keeping `.workspace` and `.seatbelt.sb` immutable and unreadable from inside the sandbox); Unix sockets scoped strictly to `st/`, `run/`, `t/`; sets `HOGMAN_NO_SERVICE=1`; blocks host loopback TCP (`127.0.0.1`, `::1`, `0.0.0.0`), cross-sandbox signals (`kill`), cross-process inspection (`proc_pidpath`, `KERN_PROCARGS2` `argv` spying, `/bin/ps`), macOS Keychain, clipboard (`pbpaste`), AppleEvents (`osascript`), LaunchServices (`open`), `launchctl`, and `crontab`. Outbound internet TCP/UDP remains open for Hogman registry HTTPS and `iroh` QUIC P2P. |
| **Linux** | Unprivileged `bubblewrap` (`bwrap`) | ~5 ms / ~15–30 MiB | Mount, PID, IPC, and UTS namespaces (`--unshare-pid --unshare-ipc --unshare-uts --die-with-parent --new-session`); host `$HOME` and `/tmp` are replaced with empty `tmpfs` mounts exposing only the agent's own state dir, `run/` dir, and assigned workspace. Pair with `--unshare-net` + `pasta` if you also want an isolated per-agent `127.0.0.1` loopback namespace. |

> **Why not proxy-only sandboxes (`srt`, `nono` proxy mode)?** Hogman (`iroh`) uses direct **UDP (QUIC)** for P2P connections plus per-agent Unix domain sockets. Proxy-only sandboxes that force all traffic through HTTP/SOCKS5 proxies drop raw UDP.
>
> **Stronger boundary for untrusted code:** On macOS 26+, consider [Apple `container`](https://github.com/apple/container) (`Virtualization.framework` Linux microVMs, sub-second boot, ~150–300 MiB/VM, full `vmnet` UDP/TCP) when an agent executes untrusted packages or build scripts.

## Quickstart

```sh
# 1. Initialize an isolated sandbox for an AI agent (validates macOS 103-byte sun_path)
./hogman-sandbox init reviewer --workspace /path/to/repo

# 2. On the host, open a pen door
hogman open --pen lab

# 3. Inside the sandbox, knock as a normal pen member (keys stay inside the sandbox!)
./hogman-sandbox run reviewer -- hogman knock <door-key> --handle reviewer --device reviewer-sb

# 4. On the host, approve as client-only
hogman approve --client-only --pen lab

# 5. Start the agent's sandboxed hogman daemon
./hogman-sandbox daemon reviewer &

# 6. Run hogman / penhq / your AI agent inside the sandbox
./hogman-sandbox run reviewer -- hogman status --json
./hogman-sandbox run reviewer -- hogman inbox --watch --pen lab --app penhq.wake --json
```

### Connecting to `penhq` (or Other Pen Services) Inside the Sandbox
Because the macOS Seatbelt profile blocks outbound connections to host loopback (`127.0.0.1` / `::1` / `0.0.0.0`), expose pen services to the sandboxed agent via a Unix socket inside `<AGENT_ROOT>/run/` (which is outside `st/` so Hogman's `DialGuard` allows it, and inside `AGENT_ROOT` so the sandbox allows it):

```toml
version = 1

[pens.lab.connects.penhq]
service = "penhq"
bind = "/path/to/.hg-sb/reviewer/run/penhq.sock"
```

Then run `PENHQ_SOCKET=/path/to/.hg-sb/reviewer/run/penhq.sock` inside the sandbox.

## Security Notes & Platform Pitfalls

1. **Short sandbox base path on macOS:** Hogman stages sockets at `<state_dir>/api/.s-<8hex>/s` (`+14 B`). Keep `HOGMAN_SANDBOX_BASE` short (default `~/.hg-sb`, or e.g. `/tmp/hg-sb` if `$HOME` is long); `hogman-sandbox` fails closed if the staged path exceeds macOS's 103-byte `sun_path` limit.
2. **Seatbelt signal & process-info isolation:** On macOS, `(allow signal (target same-sandbox))` and `(deny signal (target others))` do **not** block signaling sibling sandboxes, and exact `(sysctl-name "kern.procargs2")` misses `kern.procargs2.<pid>`. This profile explicitly uses `(deny signal)` + `(allow signal (target self))` + `(allow signal (target children))`, `(deny process-info*)`, and `(deny sysctl-read (sysctl-name-prefix "kern.proc"))`.
3. **macOS `xcrun` shims:** Apple's `/usr/bin/git` and `/usr/bin/python3` shims attempt to write `xcrun_db-*` cache files into `/var/folders` (denied by the sandbox, producing a harmless stderr warning). Prefer Homebrew `/opt/homebrew/bin/git` and `/opt/homebrew/bin/python3`.
4. **Never pass secrets on argv:** Even with `KERN_PROCARGS2` blocked between sandboxes, pass secrets/tokens via files (`0600`) or stdin rather than CLI arguments.

## Running the Test Suite

```sh
PYTHONPATH=hogman-sandbox python3 -W error -m unittest discover -s hogman-sandbox/tests -v
```

- On **all OSes (including Linux CI):** verifies shell syntax (`bash -n`), name validation, missing-arg guards, `0700` directory creation, 103-byte `sun_path` fail-closed guard, symlink/permission/dangerous-workspace refusal, and Seatbelt profile invariants.
- On **macOS (when `/usr/bin/sandbox-exec` is present):** runs a **25-check live kernel adversarial isolation test** between two simultaneous sandboxes (filesystem, workspace symlink escape, sibling state & Unix sockets, own `AGENT_ROOT` / `.workspace` / `.seatbelt.sb` / `st/` rename / `t/` rmdir tamper attempts, IPv4/IPv6/`0.0.0.0` loopback, cross-sandbox `kill` vs child `kill`, `KERN_PROCARGS2`, `proc_pidpath`, `/bin/ps`, Keychain, clipboard, AppleEvents, LaunchServices, `launchctl`, and `crontab`), plus `HOGMAN_NO_SERVICE=1` and live dual-daemon `hogman` verification when `hogman` is installed.
