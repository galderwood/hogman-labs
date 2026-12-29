# hogman-auth-bridge

A zero-dependency Go OIDC Identity Provider and `Remote-User` reverse proxy built on top of Hogman's `--identity-headers` (`X-Hogman-Peer-Id`, `X-Hogman-Share`) and local `api.sock` (`/v1/pens/{pen}/members`, `/v1/events`).

It lets self-hosted web apps inside a private Hogman pen sign in pen members automatically — without extra passwords, external identity providers, or modifying Hogman core.

## What It Supports

1. **Standard OIDC Provider (`/_hogman-oidc/*`):** Works with any app that supports OpenID Connect — including Jellyfin (via `K0lin/jellyfin-plugin-sso` v5.1+ for Jellyfin 12+), Immich, Matrix/Tuwunel + Cinny, Forgejo, Paperless-ngx, Open WebUI, BookStack, Mealie, and Grafana.
   - Implements Discovery (`/.well-known/openid-configuration`), RS256 JWKS (`/jwks.json`), Authorization Code flow (`/authorize`), single-use codes with PKCE `S256` and `client_secret_basic`/`client_secret_post` (`/token`), and `/userinfo`.
   - Emits `sub`, `preferred_username`, `name`, `email`, `roles`, `groups`, `nonce`, and `at_hash`.
   - Watches Hogman's `api.sock` `/v1/events` stream and immediately revokes pending codes and active access tokens if a peer is kicked.
   - Optional **`auto_login`** mode: redirects uncookied top-level HTML page loads from verified Hogman peers straight into the app's OIDC start URL, sets an `HttpOnly; Secure; SameSite=Lax` session cookie on the OIDC callback response (preventing loops on reloads and callback iframes), and clears that cookie on logout paths (e.g. `POST /Sessions/Logout`) so the next page reload signs back in automatically (`?no_sso=1` bypasses it for manual login).
2. **Built-in Reverse Proxy + Optional `Remote-User` Header Auth:** Sits directly between `hogman share ... --identity-headers` and your local app (`127.0.0.1:<port>`):
   - Strips untrusted inbound `X-Forwarded-*`, `Forwarded`, `X-Real-IP`, `Remote-User`, and `X-WEBAUTH-*` headers and never injects `X-Forwarded-For`.
   - Injects trusted `X-Forwarded-Proto: https` and `X-Forwarded-Host: <share-fqdn>` (and optionally preserves `Host: <share-fqdn>` so apps build correct `https://` OIDC redirect URIs without adding `127.0.0.1` to `KnownProxies`).
   - Optionally resolves verified `X-Hogman-Peer-Id` → mapped username into a configurable header (`Remote-User`, `X-Auth-User`, etc.) for header-auth apps like Navidrome, Filebrowser, and FreshRSS.

## Subject (`sub`) Stability Note (`Hogman 0.2.13` vs `0.2.14+`)

Hogman `0.2.13` exposes per-device `peer_id` and mutable `handle` via `api.sock /v1/pens/{pen}/members` (no immutable multi-device `member_id` yet):

- `"sub_mode": "auto"` *(default)*: Uses `member_id` automatically once Hogman adds it (`0.2.14+`), and falls back cleanly to the permanent 64-hex device `peer_id` on `0.2.13` (per-device identity).
- `"sub_mode": "handle"`: Opt-in mode that keys `sub` on the normalized Hogman handle so one person's multiple devices share one app account today on `0.2.13` (note: renaming a handle in Hogman changes `sub`).
- `"sub_mode": "peer_id"`: Always uses the 64-hex device `peer_id`.

## Security Boundaries

- **Loopback only:** `hogman-auth-bridge` refuses to bind or proxy non-loopback addresses. Because `X-Hogman-Peer-Id` arrives over loopback TCP (`hogman share ... --identity-headers`), any other local process running on the same host could connect directly to `listen`; run only on hosts where local processes are trusted, and keep client secret files and the RS256 signing key `0600`.
- **Fail closed:** Missing or mismatched `X-Hogman-Peer-Id` / `X-Hogman-Share` headers or peers absent from `api.sock /members` are rejected with `403`.

## Quickstart (Example: Jellyfin 12+ with `K0lin/jellyfin-plugin-sso`)

### 1. Build

```sh
cd hogman-auth-bridge
go build -o hogman-auth-bridge .
```

### 2. Enable Hogman `api.sock`

Create `~/.hogman/developer_api.json` (`chmod 600`) and restart `hogman daemon`:

```json
{
  "enabled": true,
  "allowed_pens": ["home-pen"]
}
```

### 3. Generate a client secret and configure `config.json`

```sh
umask 077
openssl rand -hex 24 > ~/.config/hogman-auth-bridge/jellyfin-secret
```

Use [config.example.json](config.example.json) as a template (set `listen` to `127.0.0.1:8097`, `upstream` to `http://127.0.0.1:8096`, and `public_origin` to `https://movies--home-pen.p.hogpen.network`).

### 4. Start the bridge and point `hogman share` at it with `--identity-headers`

```sh
./hogman-auth-bridge --config ~/.config/hogman-auth-bridge/config.json
hogman share --pen home-pen movies http://127.0.0.1:8097 --identity-headers
```

### 5. Configure `K0lin/jellyfin-plugin-sso` (v5.1+ for Jellyfin 12+)

In Jellyfin Dashboard → Plugins → Repositories, add:
`https://raw.githubusercontent.com/k0lin/jellyfin-plugin-sso/manifest-release/manifest.json`

Install **SSO Authentication**, restart Jellyfin, and add an OpenID provider named `hogman`:
- **OpenID Endpoint:** `http://127.0.0.1:8097/_hogman-oidc`
- **Client ID:** `jellyfin`
- **Client Secret:** contents of `jellyfin-secret`
- **Disable HTTPS:** enabled (for loopback back-channel discovery/token calls)
- **Do Not Validate Endpoints:** enabled (front-channel `/authorize` is `https://movies--home-pen.p.hogpen.network/_hogman-oidc/authorize`, back-channel `/token` is `http://127.0.0.1:8097/_hogman-oidc/token`)
- **Scheme Override:** `https`
- **Scopes:** `openid profile email groups`
- **Role Claim:** `roles`, **Roles:** `jellyfin_user`, **Admin Roles:** `jellyfin_admin`

## Running Unit Tests

```sh
cd hogman-auth-bridge
go vet ./...
go test -race -v ./...
```
