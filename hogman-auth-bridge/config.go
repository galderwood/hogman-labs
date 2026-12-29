package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	hex64Re      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	headerNameRe = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	cookieNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// Config is the top-level configuration file for hogman-auth-bridge.
type Config struct {
	// APISocket is the path to Hogman's local developer API socket (default: $HOGMAN_API_DIR/api.sock
	// or $HOGMAN_STATE_DIR/api/api.sock or ~/.hogman/api/api.sock).
	APISocket string `json:"api_socket,omitempty"`
	// SigningKeyPath persists the RS256 OIDC private key (PEM, mode 0600).
	// If omitted, an ephemeral 2048-bit RSA key is generated on startup.
	SigningKeyPath string `json:"signing_key_path,omitempty"`
	// Apps defines one or more loopback listeners, each serving one Hogman web share.
	Apps []AppConfig `json:"apps"`
}

// AppConfig configures one local bridge listener sitting behind `hogman share ... --identity-headers`.
type AppConfig struct {
	// Name is a short identifier used in logs.
	Name string `json:"name"`
	// Pen is the Hogman pen slug queried via api.sock (/v1/pens/{pen}/members).
	Pen string `json:"pen"`
	// Listen is the strictly loopback host:port to bind (e.g. "127.0.0.1:8097").
	Listen string `json:"listen"`
	// PublicOrigin is the share's external HTTPS origin (e.g. "https://movies--example.p.hogpen.network").
	PublicOrigin string `json:"public_origin"`
	// ExpectedShareFQDN optionally pins the X-Hogman-Share header (defaults to host of PublicOrigin).
	ExpectedShareFQDN string `json:"expected_share_fqdn,omitempty"`
	// Upstream is the local loopback app URL to reverse-proxy non-OIDC requests to (e.g. "http://127.0.0.1:8096").
	// Optional if this listener serves OIDC endpoints only.
	Upstream string `json:"upstream,omitempty"`
	// ForwardedHeaders injects trusted X-Forwarded-Proto: https and X-Forwarded-Host: <share> on proxied requests.
	// Defaults to true when Upstream is set.
	ForwardedHeaders *bool `json:"forwarded_headers,omitempty"`
	// PreservePublicHost sends `Host: <public_host>` to the upstream app instead of `127.0.0.1:<port>`
	// so apps like Jellyfin build external https://<share>/... URLs without adding 127.0.0.1 to KnownProxies.
	// Defaults to true when Upstream is set.
	PreservePublicHost *bool `json:"preserve_public_host,omitempty"`
	// SubMode selects the OIDC "sub" claim source:
	//   - "auto" (default): uses immutable member_id from api.sock when present (Hogman >= 0.2.14), else peer_id
	//   - "peer_id": always uses the 64-hex verified device peer_id
	//   - "handle": uses the normalized Hogman handle (convenient for multi-device single-owner home pens)
	SubMode string `json:"sub_mode,omitempty"`
	// EmailDomain synthesizes `<handle>@<email_domain>` for OIDC email claims (default: "<pen>.hogman.local").
	EmailDomain string `json:"email_domain,omitempty"`
	// AdminPeers lists 64-hex peer_ids granted the admin role claim.
	AdminPeers []string `json:"admin_peers,omitempty"`
	// AdminHandles lists Hogman handles granted the admin role claim.
	AdminHandles []string `json:"admin_handles,omitempty"`
	// UserMap optionally overrides the emitted username for specific 64-hex peer_ids or Hogman handles.
	UserMap map[string]string `json:"user_map,omitempty"`
	// OIDC enables the built-in OIDC Identity Provider under OIDCPrefix (default "/_hogman-oidc").
	OIDC *OIDCAppConfig `json:"oidc,omitempty"`
	// HeaderAuth enables trusted reverse-proxy header injection (e.g. Remote-User) on proxied requests.
	HeaderAuth *HeaderAuthConfig `json:"header_auth,omitempty"`
	// AutoLogin enables zero-click browser OIDC sign-in on top-level page loads.
	AutoLogin *AutoLoginConfig `json:"auto_login,omitempty"`

	// Derived normalized fields populated by validate().
	publicHost   string
	upstreamURL  *url.URL
	adminPeerSet map[string]struct{}
	adminHdlSet  map[string]struct{}
	userMapNorm  map[string]string
}

// OIDCAppConfig configures the OIDC Identity Provider for an app.
type OIDCAppConfig struct {
	// Prefix is the HTTP path prefix mounted on Listen (default "/_hogman-oidc").
	Prefix string `json:"prefix,omitempty"`
	// Issuer overrides the OIDC discovery & id_token `iss` value.
	// Defaults to "http://<listen><prefix>" so loopback OIDC back-channel discovery passes strict issuer checks.
	Issuer string `json:"issuer,omitempty"`
	// ClientID is the required OIDC client_id.
	ClientID string `json:"client_id"`
	// ClientSecretFile points to a regular non-symlink file containing the client secret (preferred).
	ClientSecretFile string `json:"client_secret_file,omitempty"`
	// ClientSecret optionally specifies the secret inline (prefer ClientSecretFile).
	ClientSecret string `json:"client_secret,omitempty"`
	// RedirectURIs is the exact allowlist of permitted OIDC redirect_uri values.
	RedirectURIs []string `json:"redirect_uris"`
	// RequirePKCE forces S256 PKCE on every /authorize request (default false; PKCE is always verified when sent).
	RequirePKCE bool `json:"require_pkce,omitempty"`
	// UserRole is the role string included for all authenticated pen members (default "hogman_member").
	UserRole string `json:"user_role,omitempty"`
	// AdminRole is the additional role string included for admin_peers / admin_handles (default "hogman_admin").
	AdminRole string `json:"admin_role,omitempty"`

	resolvedSecret string
	redirectSet    map[string]struct{}
}

// HeaderAuthConfig injects verified identity into a configurable upstream HTTP header (e.g. Remote-User).
type HeaderAuthConfig struct {
	// UserHeader is the header injected with the mapped username (default "Remote-User").
	UserHeader string `json:"user_header,omitempty"`
	// PeerHeader optionally injects the 64-hex peer_id into an additional header (e.g. "X-Auth-Peer-Id").
	PeerHeader string `json:"peer_header,omitempty"`
	// StripHeaders lists extra client headers to strip before forwarding.
	StripHeaders []string `json:"strip_headers,omitempty"`
	// RequireAuth fails closed with 403 if X-Hogman-Peer-Id is missing or unknown (default true).
	RequireAuth *bool `json:"require_auth,omitempty"`
}

// AutoLoginConfig enables zero-click browser OIDC sign-in on top-level page loads.
// When a verified Hogman peer loads a trigger path without the HttpOnly session cookie
// (and without the bypass query param), the bridge immediately redirects to StartPath.
// On a 2xx/3xx upstream response from CallbackPathPrefix, the bridge sets the session cookie
// so subsequent reloads and embedded callback iframes pass straight through without looping.
// On any request matching LogoutPaths, the bridge clears the session cookie so the next page
// reload signs back in automatically.
type AutoLoginConfig struct {
	// StartPath is the relative path that starts OIDC sign-in (e.g. "/sso/OID/start/hogman").
	StartPath string `json:"start_path"`
	// CallbackPathPrefix is the OIDC callback path prefix whose 2xx/3xx response sets the cookie
	// (e.g. "/sso/OID/redirect/").
	CallbackPathPrefix string `json:"callback_path_prefix"`
	// TriggerPaths lists exact GET document paths that redirect to StartPath when uncookied
	// (default: ["/", "/web/", "/web/index.html"]).
	TriggerPaths []string `json:"trigger_paths,omitempty"`
	// LogoutPaths lists exact paths (case-insensitive) whose responses clear the session cookie
	// (e.g. ["/Sessions/Logout"]).
	LogoutPaths []string `json:"logout_paths,omitempty"`
	// CookieName is the HttpOnly Secure SameSite=Lax session cookie name (default "hogman_sso_session").
	CookieName string `json:"cookie_name,omitempty"`
	// BypassQueryParam disables auto-login redirect when set to "1" or "true" (default "no_sso").
	BypassQueryParam string `json:"bypass_query_param,omitempty"`

	triggerSet    map[string]struct{}
	callbackLower string
	logoutSet     map[string]struct{}
}

func resolveDefaultAPISocket() string {
	if d := strings.TrimSpace(os.Getenv("HOGMAN_API_DIR")); d != "" {
		return filepath.Join(d, "api.sock")
	}
	if d := strings.TrimSpace(os.Getenv("HOGMAN_STATE_DIR")); d != "" {
		return filepath.Join(d, "api", "api.sock")
	}
	if d := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); d != "" {
		return filepath.Join(d, "hogman", "api", "api.sock")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".hogman/api/api.sock"
	}
	return filepath.Join(home, ".hogman", "api", "api.sock")
}

func validateLoopbackHostPort(addr string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", fmt.Errorf("invalid host:port %q: %w", addr, err)
	}
	if port == "" {
		return "", fmt.Errorf("missing port in %q", addr)
	}
	if strings.EqualFold(host, "localhost") {
		return net.JoinHostPort("127.0.0.1", port), nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("refusing non-loopback address %q (bind/proxy loopback only)", addr)
	}
	return net.JoinHostPort(ip.String(), port), nil
}

func readSecretFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("stat secret file %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("refusing symlink or non-regular secret file %q", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("secret file %q has group/other permissions %04o (require 0600 or 0400)", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read secret file %q: %w", path, err)
	}
	sec := strings.TrimSpace(string(raw))
	if sec == "" {
		return "", fmt.Errorf("secret file %q is empty", path)
	}
	return sec, nil
}

// LoadConfig reads and strictly validates a JSON config file.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate normalizes defaults and enforces strict loopback and OIDC invariants.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.APISocket) == "" {
		c.APISocket = resolveDefaultAPISocket()
	}
	if len(c.Apps) == 0 {
		return errors.New("config must define at least one entry in apps[]")
	}
	seenListen := make(map[string]struct{}, len(c.Apps))
	for i := range c.Apps {
		app := &c.Apps[i]
		if err := app.validate(); err != nil {
			return fmt.Errorf("apps[%d] (%s): %w", i, app.Name, err)
		}
		if _, dup := seenListen[app.Listen]; dup {
			return fmt.Errorf("duplicate listen address %q", app.Listen)
		}
		seenListen[app.Listen] = struct{}{}
	}
	return nil
}

func (a *AppConfig) validate() error {
	a.Name = strings.TrimSpace(a.Name)
	if a.Name == "" {
		return errors.New("name is required")
	}
	a.Pen = strings.TrimSpace(a.Pen)
	if a.Pen == "" {
		return errors.New("pen is required")
	}
	normListen, err := validateLoopbackHostPort(a.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	a.Listen = normListen

	pub, err := url.Parse(strings.TrimSpace(a.PublicOrigin))
	if err != nil || pub.Scheme != "https" || pub.Host == "" || pub.Path != "" && pub.Path != "/" {
		return fmt.Errorf("public_origin must be an https://<host> origin, got %q", a.PublicOrigin)
	}
	a.PublicOrigin = "https://" + strings.ToLower(pub.Host)
	a.publicHost = strings.ToLower(pub.Hostname())
	if strings.TrimSpace(a.ExpectedShareFQDN) == "" {
		a.ExpectedShareFQDN = a.publicHost
	} else {
		a.ExpectedShareFQDN = strings.ToLower(strings.TrimSpace(a.ExpectedShareFQDN))
	}

	if strings.TrimSpace(a.Upstream) != "" {
		u, err := url.Parse(strings.TrimSpace(a.Upstream))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("invalid upstream URL %q", a.Upstream)
		}
		if _, err := validateLoopbackHostPort(u.Host); err != nil {
			return fmt.Errorf("upstream must target loopback host:port: %w", err)
		}
		a.upstreamURL = u
	}

	if a.ForwardedHeaders == nil {
		v := a.upstreamURL != nil
		a.ForwardedHeaders = &v
	}
	if a.PreservePublicHost == nil {
		v := a.upstreamURL != nil
		a.PreservePublicHost = &v
	}

	switch strings.ToLower(strings.TrimSpace(a.SubMode)) {
	case "", "auto":
		a.SubMode = "auto"
	case "peer_id", "handle":
		a.SubMode = strings.ToLower(strings.TrimSpace(a.SubMode))
	default:
		return fmt.Errorf("invalid sub_mode %q (expected auto, peer_id, or handle)", a.SubMode)
	}

	if strings.TrimSpace(a.EmailDomain) == "" {
		a.EmailDomain = a.Pen + ".hogman.local"
	}

	a.adminPeerSet = make(map[string]struct{}, len(a.AdminPeers))
	for _, p := range a.AdminPeers {
		p = strings.ToLower(strings.TrimSpace(p))
		if !hex64Re.MatchString(p) {
			return fmt.Errorf("invalid 64-hex peer_id in admin_peers: %q", p)
		}
		a.adminPeerSet[p] = struct{}{}
	}
	a.adminHdlSet = make(map[string]struct{}, len(a.AdminHandles))
	for _, h := range a.AdminHandles {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			a.adminHdlSet[h] = struct{}{}
		}
	}
	a.userMapNorm = make(map[string]string, len(a.UserMap))
	for k, v := range a.UserMap {
		kn := strings.ToLower(strings.TrimSpace(k))
		vn := strings.TrimSpace(v)
		if kn != "" && vn != "" {
			a.userMapNorm[kn] = vn
		}
	}

	if a.OIDC == nil && a.HeaderAuth == nil && a.upstreamURL == nil {
		return errors.New("app must configure at least one of oidc, header_auth, or upstream")
	}

	if a.OIDC != nil {
		if err := a.OIDC.validate(a.Listen); err != nil {
			return fmt.Errorf("oidc: %w", err)
		}
	}
	if a.HeaderAuth != nil {
		if a.upstreamURL == nil {
			return errors.New("header_auth requires upstream")
		}
		if err := a.HeaderAuth.validate(); err != nil {
			return fmt.Errorf("header_auth: %w", err)
		}
	}
	if a.AutoLogin != nil {
		if a.upstreamURL == nil {
			return errors.New("auto_login requires upstream")
		}
		if err := a.AutoLogin.validate(); err != nil {
			return fmt.Errorf("auto_login: %w", err)
		}
	}
	return nil
}

func (o *OIDCAppConfig) validate(listen string) error {
	if strings.TrimSpace(o.Prefix) == "" {
		o.Prefix = "/_hogman-oidc"
	}
	if !strings.HasPrefix(o.Prefix, "/") || len(o.Prefix) < 2 {
		return fmt.Errorf("prefix must start with '/', got %q", o.Prefix)
	}
	o.Prefix = strings.TrimRight(o.Prefix, "/")

	if strings.TrimSpace(o.Issuer) == "" {
		o.Issuer = "http://" + listen + o.Prefix
	} else {
		o.Issuer = strings.TrimRight(strings.TrimSpace(o.Issuer), "/")
	}

	o.ClientID = strings.TrimSpace(o.ClientID)
	if o.ClientID == "" {
		return errors.New("client_id is required")
	}
	if strings.TrimSpace(o.ClientSecretFile) != "" {
		sec, err := readSecretFile(o.ClientSecretFile)
		if err != nil {
			return err
		}
		o.resolvedSecret = sec
	} else if strings.TrimSpace(o.ClientSecret) != "" {
		o.resolvedSecret = strings.TrimSpace(o.ClientSecret)
	} else {
		return errors.New("client_secret_file (recommended) or client_secret is required")
	}

	if len(o.RedirectURIs) == 0 {
		return errors.New("redirect_uris must contain at least one exact URI")
	}
	o.redirectSet = make(map[string]struct{}, len(o.RedirectURIs))
	for _, r := range o.RedirectURIs {
		r = strings.TrimSpace(r)
		u, err := url.Parse(r)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("invalid redirect_uri %q", r)
		}
		o.redirectSet[r] = struct{}{}
	}
	if strings.TrimSpace(o.UserRole) == "" {
		o.UserRole = "hogman_member"
	}
	if strings.TrimSpace(o.AdminRole) == "" {
		o.AdminRole = "hogman_admin"
	}
	return nil
}

func (h *HeaderAuthConfig) validate() error {
	if strings.TrimSpace(h.UserHeader) == "" {
		h.UserHeader = "Remote-User"
	}
	if !headerNameRe.MatchString(h.UserHeader) {
		return fmt.Errorf("invalid user_header %q", h.UserHeader)
	}
	if strings.TrimSpace(h.PeerHeader) != "" && !headerNameRe.MatchString(h.PeerHeader) {
		return fmt.Errorf("invalid peer_header %q", h.PeerHeader)
	}
	for _, s := range h.StripHeaders {
		if !headerNameRe.MatchString(strings.TrimSpace(s)) {
			return fmt.Errorf("invalid strip_headers entry %q", s)
		}
	}
	if h.RequireAuth == nil {
		v := true
		h.RequireAuth = &v
	}
	return nil
}

func validateRelPath(label, p string) (string, error) {
	p = strings.TrimSpace(p)
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return "", fmt.Errorf("%s must be a single-slash relative path, got %q", label, p)
	}
	return p, nil
}

func (al *AutoLoginConfig) validate() error {
	var err error
	if al.StartPath, err = validateRelPath("start_path", al.StartPath); err != nil {
		return err
	}
	if al.CallbackPathPrefix, err = validateRelPath("callback_path_prefix", al.CallbackPathPrefix); err != nil {
		return err
	}
	al.callbackLower = strings.ToLower(al.CallbackPathPrefix)

	if len(al.TriggerPaths) == 0 {
		al.TriggerPaths = []string{"/", "/web/", "/web/index.html"}
	}
	al.triggerSet = make(map[string]struct{}, len(al.TriggerPaths))
	for i, raw := range al.TriggerPaths {
		p, err := validateRelPath("trigger_paths", raw)
		if err != nil {
			return err
		}
		if strings.EqualFold(p, al.StartPath) {
			return fmt.Errorf("trigger_paths must not include start_path %q", al.StartPath)
		}
		al.TriggerPaths[i] = p
		al.triggerSet[p] = struct{}{}
	}

	al.logoutSet = make(map[string]struct{}, len(al.LogoutPaths))
	for i, raw := range al.LogoutPaths {
		p, err := validateRelPath("logout_paths", raw)
		if err != nil {
			return err
		}
		al.LogoutPaths[i] = p
		al.logoutSet[strings.ToLower(p)] = struct{}{}
	}

	if strings.TrimSpace(al.CookieName) == "" {
		al.CookieName = "hogman_sso_session"
	} else {
		al.CookieName = strings.TrimSpace(al.CookieName)
	}
	if !cookieNameRe.MatchString(al.CookieName) {
		return fmt.Errorf("invalid cookie_name %q", al.CookieName)
	}
	if strings.TrimSpace(al.BypassQueryParam) == "" {
		al.BypassQueryParam = "no_sso"
	} else {
		al.BypassQueryParam = strings.TrimSpace(al.BypassQueryParam)
	}
	return nil
}

func (al *AutoLoginConfig) isTriggerPath(path string) bool {
	_, ok := al.triggerSet[path]
	return ok
}

func (al *AutoLoginConfig) isCallbackPath(path string) bool {
	return strings.HasPrefix(strings.ToLower(path), al.callbackLower)
}

func (al *AutoLoginConfig) isLogoutPath(path string) bool {
	_, ok := al.logoutSet[strings.ToLower(path)]
	return ok
}

func (a *AppConfig) isAdmin(m Member) bool {
	if _, ok := a.adminPeerSet[m.PeerID]; ok {
		return true
	}
	if _, ok := a.adminHdlSet[strings.ToLower(m.Handle)]; ok {
		return true
	}
	return false
}

func (a *AppConfig) usernameFor(m Member) string {
	if mapped, ok := a.userMapNorm[m.PeerID]; ok {
		return mapped
	}
	if mapped, ok := a.userMapNorm[strings.ToLower(m.Handle)]; ok {
		return mapped
	}
	return m.Handle
}

func (a *AppConfig) subjectFor(m Member) string {
	switch a.SubMode {
	case "handle":
		return strings.ToLower(m.Handle)
	case "peer_id":
		return m.PeerID
	default: // "auto"
		if strings.TrimSpace(m.MemberID) != "" {
			return strings.TrimSpace(m.MemberID)
		}
		return m.PeerID
	}
}
