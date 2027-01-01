# hogman-sandbox

Run multiple AI agents as separate, isolated [Hogman](https://hogman.network) pen members on a single Mac or Linux machine — no Docker daemon and no full VMs.

Each agent gets its own private folder (`~/.hg-sb/<name>/`) containing its own Hogman keys and state (`st/`), home directory (`h/`), temp directory (`t/`), and socket directory (`run/`), plus access to one workspace directory you assign. Each agent joins pens like any normal device using `hogman open --verify --client-only` and `hogman knock` (or `hogman inbox approve --client-only` for detached approvals).

## Hogman Features Used

- **Isolated `HOGMAN_STATE_DIR` + `HOGMAN_NO_SERVICE=1`:** Runs multiple independent Hogman member identities side-by-side on one workstation without colliding with the host user's `~/.hogman` or OS service manager.
- **PO Box door enrollment (`hogman open --verify --client-only`, `hogman knock`, `hogman inbox approve --client-only`):** Enrolls each sandboxed agent as its own cryptographic pen member with 6-digit verification and client-only privileges.
- **Foreground `hogman daemon`:** Keeps each agent's QUIC P2P endpoint and PO Box synced cleanly inside its own OS sandbox.
- **Unix-socket stream connects (`[pens.<pen>.connects.*]`):** Binds pen services (such as `penhq`) to Unix sockets inside the agent's isolated `run/` directory while blocking host `127.0.0.1` loopback probing.
- **CLI inspection & live wakes (`hogman status --json`, `hogman inbox --watch --json`):** Lets sandboxed agents check pen state and receive real-time PO Box wake messages without host privileges.

## Quickstart

```sh
# 1. Create a sandbox for an agent and assign its project folder
./hogman-sandbox init reviewer --workspace /path/to/repo

# 2. On your host, open a verified client-only pen door (stays in the foreground and prompts for the 6-digit code)
hogman open --verify --client-only --pen lab

# 3. In another terminal, knock from inside the sandbox
./hogman-sandbox run reviewer -- hogman knock <door-key> --handle reviewer --device reviewer-sb

# (If you opened the door non-interactively, approve pending requests with: hogman inbox approve --client-only --pen lab)

# 4. Start the agent's own sandboxed Hogman daemon
./hogman-sandbox daemon reviewer &

# 5. Run Hogman commands or your AI agent inside the sandbox
./hogman-sandbox run reviewer -- hogman status --json
./hogman-sandbox run reviewer -- hogman inbox --watch --pen lab --app penhq.wake --json
```

### Connecting to pen services inside the sandbox

Because the macOS sandbox blocks outbound connections to your host's `127.0.0.1` ports, bind pen services (such as `penhq`) to a Unix socket inside the agent's `run/` directory in its `hogman.toml`:

```toml
version = 1

[pens.lab.connects.penhq]
service = "penhq"
bind = "/path/to/.hg-sb/reviewer/run/penhq.sock"
```

Then run your client inside the sandbox with `PENHQ_SOCKET=/path/to/.hg-sb/reviewer/run/penhq.sock`.

## How Isolation Works

### macOS (built-in Seatbelt / `sandbox-exec`)
- **Startup & footprint:** ~20 ms startup, ~15–30 MiB idle RAM per daemon.
- **Filesystem:** Read/write access is limited to the agent's own `h/`, `st/`, `run/`, `t/` folders and its assigned workspace. Your host `$HOME`, sibling sandboxes, `/tmp`, `/var/folders`, and `/Users/Shared` are hidden, and sandbox metadata files (`.workspace`, `.seatbelt.sb`) cannot be modified from inside the sandbox.
- **Network & processes:** Allows normal outbound internet TCP/UDP (needed for Hogman P2P connections) while blocking host loopback TCP (`127.0.0.1`, `::1`, `0.0.0.0`), cross-sandbox signals (`kill`), inspecting other processes, macOS Keychain, clipboard, `osascript`, `open`, `launchctl`, and `crontab`.

### Linux (`bubblewrap` / `bwrap`)
- **Startup & footprint:** ~5 ms startup, ~15–30 MiB idle RAM per daemon.
- **Isolation:** Uses unprivileged mount, PID, IPC, and UTS namespaces. Host `$HOME` and `/tmp` are replaced with empty `tmpfs` mounts exposing only the agent's own directories and assigned workspace. Pair with `--unshare-net` and `pasta` if you also want per-agent `127.0.0.1` network isolation.

> **Why not HTTP/SOCKS proxy sandboxes?** Hogman uses direct UDP (QUIC) for peer-to-peer connections. Sandboxes that force all traffic through an HTTP or SOCKS5 proxy drop raw UDP.
>
> **Running untrusted code:** OS sandboxes isolate agent state and host files well for normal workflows, but if an agent runs untrusted packages or build scripts on macOS 26+, consider microVMs such as [Apple `container`](https://github.com/apple/container).

## Platform Notes

- **Keep `HOGMAN_SANDBOX_BASE` short on macOS:** macOS limits Unix socket paths to 103 bytes. The default (`~/.hg-sb`) works for most users; if your home path is long, set `HOGMAN_SANDBOX_BASE=/tmp/hg-sb` (the script checks the limit up front and refuses paths that are too long).
- **Prefer Homebrew `git` and `python3` on macOS:** Apple's `/usr/bin/git` and `/usr/bin/python3` wrappers try to write to `/var/folders`, which logs a harmless denied warning inside the sandbox. Homebrew binaries in `/opt/homebrew/bin` avoid this.
- **Avoid passing secrets as CLI flags:** Pass tokens via `0600` files or stdin rather than command-line arguments.

## Running Tests

```sh
PYTHONPATH=hogman-sandbox python3 -W error -m unittest discover -s hogman-sandbox/tests -v
```

On macOS, the suite also runs live Seatbelt isolation tests between two simultaneous sandboxes (filesystem, workspace symlink escapes, loopback blocking, cross-sandbox signals, Keychain, clipboard, and process inspection).
