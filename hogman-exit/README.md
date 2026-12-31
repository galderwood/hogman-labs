# hogman-exit

A hardened, minimal RFC 1928 SOCKS5 TCP `CONNECT` exit proxy built with Go 1.24+ standard library only (zero external dependencies) for sharing an internet or VPN exit node over a [Hogman](https://hogman.network) `ALPN_STREAM` listener.

## Hogman Features Used

- **Declarative `hogman.toml` + `hogman apply`:** Configures the exit daemon, listener allowlist, and client bind in one file.
- **Managed addon services (`[services.vpn-exit]`):** Runs `hogman-exit` under Hogman's OS-native `launchd` / `systemd` supervisor with zero `sudo`.
- **Raw stream listeners (`ALPN_STREAM`) over `0600` Unix sockets:** Exposes the SOCKS5 proxy over an owner-only Unix socket with zero local TCP port and explicit per-device `allow` lists (`allow = ["@alice/laptop"]`).
- **Direct-only P2P transport (`direct_only = true`):** Keeps exit-node traffic strictly peer-to-peer without bouncing browsing bytes through the relay.
- **Client stream connects (`[pens.<pen>.connects.*]`):** Binds a local `127.0.0.1:1080` SOCKS5 endpoint on allowed client devices with automatic TOFU host pinning.

## Why `hogman-exit` Exists

Off-the-shelf SOCKS5 servers like `microsocks` perform zero destination filtering, zero interface pinning, and resolve hostnames through the host's ISP DNS: any pen member allowed to reach the proxy can pivot to `127.0.0.1:<port>` or the host's own LAN IP (bypassing local-only services), hit cloud instance metadata (`169.254.169.254`), scan the host's LAN, or leak traffic/DNS via `en0` if a VPN tunnel drops.

`hogman-exit` enforces strict egress boundaries fail-closed on every connection:
- **Unix socket (`0600` inside `0700` dir) or loopback TCP only:** Refuses `0.0.0.0`, `::`, hostnames, symlinks, active socket clobbering, and loose directory permissions.
- **SOCKS5 TCP `CONNECT` (`0x01`) + `NO AUTH` (`0x00`) only:** Rejects `BIND` (`0x02`), `UDP ASSOCIATE` (`0x03`), port `0`, outbound port `25` (SMTP blocked by default; opt in via `--allow-port 25`), and unsupported auth methods. Peer auth and post-quantum E2EE stay in Hogman `ALPN_STREAM` (always use an explicit `allow = [...]` device list on your Hogman listener, never `allow = "all"`).
- **Unconditional hard blocks (non-overridable in every mode):** Always denies:
  - Loopback: `127.0.0.0/8`, `::1`, `::ffff:127.0.0.1`, `::7f00:1` (`::/96`), `::ffff:0:7f00:1` (`::ffff:0:0:0/96`)
  - Exit host's own interface addresses (`net.InterfaceAddrs()`, periodically refreshed, fail-closed on error), plus `--bind-ip` and `--dns-server` gateway IP — even in `--mode lan`
  - Unspecified: `0.0.0.0/8`, `::`
  - Link-local & cloud IMDS: `169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `100.100.100.200`
  - Multicast, broadcast, reserved, deprecated site-local: `224.0.0.0/4`, `240.0.0.0/4`, `ff00::/8`, `fec0::/10`
  - Special-use / transition prefixes: `192.0.0.0/24`, `192.0.2.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `2001::/32`, `100::/64`, `2001:2::/48`
- **Fail-closed VPN interface pinning (`--bind-interface` / `--bind-ip`):**
  - Pins outbound TCP and DNS sockets to the VPN interface using `IP_BOUND_IF` / `IPV6_BOUND_IF` (macOS) or `SO_BINDTODEVICE` (Linux).
  - Passing `--bind-ip <vpn-ip>` automatically resolves the active `UP` interface holding that IP (handling macOS `utunN` renumbering across reboots) and locks DNS + TCP dialing strictly to that IP family (`ip4`/`tcp4` or `ip6`/`tcp6`) so dual-stack sites never leak around an IPv4 VPN via IPv6.
  - Passing `--bind-interface <ifname>` pins strictly to that interface name (and verifies `--bind-ip` if both are set).
  - If the bound interface drops or disappears, **every DNS query and TCP dial fails closed** — zero bytes leave via `en0`.
- **Zero ISP DNS leaks (`--dns-server`):**
  - When `--dns-server <ip:port>` is set, `ATYP=0x03` domain resolution goes exclusively to that literal DNS server over the bound interface/IP (never `/etc/resolv.conf`).
  - When `--bind-interface` or `--bind-ip` is set **without** `--dns-server`, `ATYP=0x03` domain requests fail closed (`0x02`) so hostnames never leak to the home ISP resolver.
- **DNS-rebinding-safe egress dialer:** Resolves hostnames once on the exit host, unmaps every returned IP, validates **every** answer before dialing (mixed public + blocked answers fail closed), and dials ONLY validated IP literals directly.
- **Two explicit operator modes:**
  - `--mode internet` *(default)*: Public globally routable IPs only (blocks RFC 1918, CGNAT `100.64.0.0/10`, and IPv6 ULA `fc00::/7`).
  - `--mode lan` or repeatable `--allow-cidr <cidr>`: Adds RFC 1918/ULA or explicitly listed CIDRs while still unconditionally enforcing all hard blocks and exit-host self-IP blocks above.
- **Operational limits & zero traffic logging:** Enforces `--max-conns` (default `128`), `--handshake-timeout` (default `5s`), `--dial-timeout` (default `10s`), and `--idle-timeout` (default `5m`). Never logs destination domains, destination IPs, or payloads.

## Build

```sh
cd hogman-exit
go build -o ~/.local/bin/hogman-exit .
```

## Pairing with Hogman (`hogman.toml`)

On the exit host (e.g. routing pen traffic out through a local WireGuard/VPN tunnel bound to `10.2.0.2` with in-tunnel DNS `10.2.0.1:53` over a private Unix socket with zero local TCP port):

```toml
version = 1

[services.vpn-exit]
exec = [
  "{home}/.local/bin/hogman-exit",
  "--listen", "{state_dir}/run/vpn-exit.sock",
  "--mode", "internet",
  "--bind-ip", "10.2.0.2",
  "--dns-server", "10.2.0.1:53",
]

[pens.home-pen.listeners.vpn-proxy]
target = "/path/to/hogman-state/run/vpn-exit.sock"
allow = ["@alice/laptop"]
direct_only = true
```

Apply on the exit host:

```sh
hogman apply --yes ~/.config/hogman/hogman.toml
```

On an allowed client device in the same pen:

```toml
version = 1

[pens.home-pen.connects.vpn-proxy]
service = "vpn-proxy"
bind = "127.0.0.1:1080"
```

Then test via `curl`:

```sh
curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

## Flags

| Flag | Default | Description |
|---|---|---|
| `--listen` | *(required)* | Absolute Unix socket path (`0600` in `0700` dir) or literal loopback TCP (`127.0.0.1:<port>`, `[::1]:<port>`). |
| `--mode` | `internet` | `internet` (public IPs only) or `lan` (public + RFC 1918/ULA). |
| `--bind-ip` | *(none)* | Local egress interface IP; locks IP family and pins active interface via `IP_BOUND_IF`/`SO_BINDTODEVICE` (fails closed if down). |
| `--bind-interface` | *(none)* | Explicit network interface name (e.g. `utun5`, `wg0`) to pin sockets to via `IP_BOUND_IF`/`SO_BINDTODEVICE` (fails closed if down). |
| `--dns-server` | *(none)* | Literal `<ip>:<port>` DNS server dialed over the bound interface/IP (required for `ATYP=0x03` domains when bound). |
| `--allow-cidr` | *(none)* | Repeatable CIDR to allow in addition to `--mode` (never overrides hard blocks or host own IPs). |
| `--allow-port` | *(none)* | Repeatable port override for default-blocked outbound ports (port `25` is blocked by default; port `0` is always denied). |
| `--max-conns` | `128` | Concurrent connection limit (`1..16384`). |
| `--dial-timeout` | `10s` | Combined DNS + upstream TCP connect timeout. |
| `--idle-timeout` | `5m` | Idle timeout for established tunnels. |
| `--handshake-timeout` | `5s` | SOCKS5 greeting + CONNECT handshake deadline. |
| `--verbose` | `false` | Log sanitized SOCKS5 rejection codes (never domains, IPs, or payloads). |

## Running Tests

```sh
cd hogman-exit
go vet ./...
go test -race -v ./...
```
