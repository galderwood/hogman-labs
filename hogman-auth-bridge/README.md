# hogman-auth-bridge

Automatic single sign-on for self-hosted web apps shared over [Hogman](https://hogman.network).

Run `hogman-auth-bridge` in front of a local web app on your server, share the bridge with `hogman share`, and anyone in your pen is signed in automatically using their Hogman identity — no extra passwords, no Authentik/Keycloak stack, and no exposed ports.

Built with Go 1.24+ (standard library only).

## Hogman Features Used

- **HTTPS web shares (`ALPN_WEB`, `hogman share` / `hogman.toml`):** Exposes your local web app behind a private `https://<share>--<pen>.p.hogpen.network/` URL with automatic TLS and zero open firewall ports.
- **Verified `X-Hogman-*` identity headers:** Reads Hogman's stripped, verified `X-Hogman-Peer-Id` and `X-Hogman-Share` headers on every request to authenticate pen members without passwords.
- **Local Developer API (`api.sock` / `developer_api.json`):** Queries `GET /v1/pens/{pen}/members` to map peers to immutable `member_id`s and handles, and subscribes to `GET /v1/events?pen=<pen>` so kicked or revoked members lose app sessions immediately.
- **Managed addon services (`[services.*]` in `hogman.toml`):** Can be supervised directly alongside `hogman daemon` via `hogman apply` and `hogman service`.

## Supported Apps & Modes

- **OpenID Connect (OIDC) provider (`/_hogman-oidc/*`):** Works with any app that supports OIDC login, including Jellyfin (via `K0lin/jellyfin-plugin-sso` v5.1+), Immich, Forgejo, Grafana, Paperless-ngx, Open WebUI, BookStack, Mealie, and Matrix/Cinny.
  - Supports standard Discovery, `RS256` JWKS, Authorization Code + PKCE (`S256`), `/userinfo`, and role/admin claims.
  - Watches your local Hogman daemon for membership changes and immediately revokes sessions if someone is kicked from the pen.
  - Optional **`auto_login`** mode redirects browsers straight through OIDC sign-in on first load (append `?no_sso=1` to bypass for manual login) and resets cleanly on logout.
- **Header-based auth (`Remote-User` / `X-Auth-User`):** For apps that trust reverse-proxy user headers — such as Navidrome, Filebrowser, and FreshRSS — the built-in reverse proxy strips any untrusted client headers, sets `X-Forwarded-Proto`/`X-Forwarded-Host`, and forwards the verified Hogman username in your chosen header.

## Quickstart: Auto-Login for Jellyfin 12+

### 1. Build the binary

```sh
cd hogman-auth-bridge
go build -o hogman-auth-bridge .
```

### 2. Enable Hogman's local developer API

Create `~/.hogman/developer_api.json` (mode `0600`) scoped to your pen and restart `hogman daemon`:

```json
{
  "enabled": true,
  "allowed_pens": ["home-pen"]
}
```

### 3. Generate a client secret and create `config.json`

```sh
umask 077
mkdir -p ~/.config/hogman-auth-bridge
openssl rand -hex 24 > ~/.config/hogman-auth-bridge/jellyfin-secret
```

Copy [config.example.json](config.example.json) to `~/.config/hogman-auth-bridge/config.json` and update:
- `pen`: your pen name (for example, `home-pen`)
- `listen`: local loopback address for the bridge (for example, `127.0.0.1:8097`)
- `upstream`: your local Jellyfin URL (for example, `http://127.0.0.1:8096`)
- `public_origin`: your Hogman share URL (for example, `https://movies--home-pen.p.hogpen.network`)
- `admin_handles`: Hogman handles that should receive admin privileges

### 4. Start the bridge and share it with Hogman

```sh
./hogman-auth-bridge --config ~/.config/hogman-auth-bridge/config.json
hogman share --pen home-pen movies http://127.0.0.1:8097
```

*(Hogman 0.2.15+ automatically attaches verified `X-Hogman-*` identity headers to local `127.0.0.1` web shares.)*

### 5. Configure the Jellyfin SSO plugin

In Jellyfin Dashboard → **Plugins** → **Repositories**, add:
`https://raw.githubusercontent.com/k0lin/jellyfin-plugin-sso/manifest-release/manifest.json`

Install **SSO Authentication**, restart Jellyfin, and add an OpenID provider named `hogman`:
- **OpenID Endpoint:** `http://127.0.0.1:8097/_hogman-oidc`
- **Client ID:** `jellyfin`
- **Client Secret:** contents of `~/.config/hogman-auth-bridge/jellyfin-secret`
- **Disable HTTPS:** enabled (allows Jellyfin to reach the bridge over `127.0.0.1`)
- **Do Not Validate Endpoints:** enabled (browser sign-in uses your `https://` share URL while Jellyfin exchanges tokens over `http://127.0.0.1:8097`)
- **Scheme Override:** `https`
- **Scopes:** `openid profile email groups`
- **Role Claim:** `roles`, **Roles:** `jellyfin_user`, **Admin Roles:** `jellyfin_admin`

## Account Identity (`sub_mode`)

By default (`"sub_mode": "auto"`), `hogman-auth-bridge` keys user accounts on Hogman's stable `member_id` (available in Hogman 0.2.14+), so all of one person's devices share the same app account even if they rename their handle.

You can also set `"sub_mode": "handle"` (always key by Hogman handle) or `"sub_mode": "peer_id"` (separate app account per device).

## Security Notes

- **Trusted host only:** Because Hogman delivers identity headers to web shares over `127.0.0.1`, another local process running on the same machine could connect directly to the bridge's localhost port and spoof headers. Run `hogman-auth-bridge` on machines where local processes are trusted, and keep secret files and the signing key mode `0600`.
- **Fail closed:** Requests without valid Hogman identity headers or from peers no longer in the pen are rejected with `403`.

## Running Tests

```sh
cd hogman-auth-bridge
go vet ./...
go test -race -v ./...
```
