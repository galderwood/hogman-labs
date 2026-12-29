package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// SigningKey holds the RS256 private key and public JWKS metadata used for OIDC id_tokens.
type SigningKey struct {
	Private *rsa.PrivateKey
	KID     string
}

// LoadOrCreateSigningKey loads a PEM-encoded RS256 key (mode 0600) or generates and saves a new one.
// If path is empty, an ephemeral in-memory 2048-bit RSA key is generated.
func LoadOrCreateSigningKey(path string) (*SigningKey, error) {
	if strings.TrimSpace(path) == "" {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, fmt.Errorf("generate ephemeral rsa key: %w", err)
		}
		return &SigningKey{Private: priv, KID: computeKID(&priv.PublicKey)}, nil
	}

	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("refusing symlink or non-regular signing key %q", path)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("signing key %q has group/other permissions %04o (require 0600)", path, info.Mode().Perm())
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read signing key %q: %w", path, err)
		}
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, fmt.Errorf("invalid PEM in signing key %q", path)
		}
		priv, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			k, err2 := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err2 != nil {
				return nil, fmt.Errorf("parse RSA private key %q: %w", path, err)
			}
			var ok bool
			priv, ok = k.(*rsa.PrivateKey)
			if !ok {
				return nil, fmt.Errorf("signing key %q is not an RSA private key", path)
			}
		}
		return &SigningKey{Private: priv, KID: computeKID(&priv.PublicKey)}, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat signing key %q: %w", path, err)
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate rsa key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create signing key dir: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(priv),
	})
	tmp := path + ".tmp-" + randomToken(8)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create temp signing key: %w", err)
	}
	if _, err := f.Write(pemBytes); err != nil {
		f.Close()
		os.Remove(tmp)
		return nil, fmt.Errorf("write signing key: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return nil, fmt.Errorf("sync signing key: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return nil, fmt.Errorf("rename signing key: %w", err)
	}
	return &SigningKey{Private: priv, KID: computeKID(&priv.PublicKey)}, nil
}

func computeKID(pub *rsa.PublicKey) string {
	der, _ := x509.MarshalPKIXPublicKey(pub)
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

func (sk *SigningKey) jwksPayload() map[string]any {
	eBytes := big.NewInt(int64(sk.Private.PublicKey.E)).Bytes()
	return map[string]any{
		"keys": []map[string]any{
			{
				"kty": "RSA",
				"use": "sig",
				"alg": "RS256",
				"kid": sk.KID,
				"n":   base64.RawURLEncoding.EncodeToString(sk.Private.PublicKey.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(eBytes),
			},
		},
	}
}

func (sk *SigningKey) signJWT(claims map[string]any) (string, error) {
	hdrJSON, err := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": "JWT",
		"kid": sk.KID,
	})
	if err != nil {
		return "", err
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, sk.Private, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func computeAtHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

func randomToken(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Errorf("crypto/rand failed: %w", err))
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

type authCodeEntry struct {
	Member        Member
	RedirectURI   string
	Nonce         string
	Scope         string
	CodeChallenge string
	CodeMethod    string
	ExpiresAt     time.Time
	AuthTime      int64
}

type accessTokenEntry struct {
	Member    Member
	Scope     string
	ExpiresAt time.Time
}

// OIDCProvider serves OIDC Discovery, JWKS, Authorize, Token, and UserInfo for one AppConfig.
type OIDCProvider struct {
	app   *AppConfig
	cfg   *OIDCAppConfig
	dir   *DirectoryCache
	key   *SigningKey
	nowFn func() time.Time

	mu     sync.Mutex
	codes  map[string]authCodeEntry
	tokens map[string]accessTokenEntry
}

func NewOIDCProvider(app *AppConfig, dir *DirectoryCache, key *SigningKey) *OIDCProvider {
	return &OIDCProvider{
		app:    app,
		cfg:    app.OIDC,
		dir:    dir,
		key:    key,
		nowFn:  time.Now,
		codes:  make(map[string]authCodeEntry),
		tokens: make(map[string]accessTokenEntry),
	}
}

// RevokePeers immediately invalidates pending authorization codes and active access tokens for removed peers.
func (p *OIDCProvider) RevokePeers(peerIDs []string) {
	if len(peerIDs) == 0 {
		return
	}
	set := make(map[string]struct{}, len(peerIDs))
	for _, id := range peerIDs {
		set[strings.ToLower(id)] = struct{}{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, c := range p.codes {
		if _, hit := set[c.Member.PeerID]; hit {
			delete(p.codes, k)
		}
	}
	for k, t := range p.tokens {
		if _, hit := set[t.Member.PeerID]; hit {
			delete(p.tokens, k)
		}
	}
}

func (p *OIDCProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	subpath := strings.TrimPrefix(r.URL.Path, p.cfg.Prefix)
	switch subpath {
	case "/.well-known/openid-configuration":
		p.handleDiscovery(w, r)
	case "/jwks.json":
		p.handleJWKS(w, r)
	case "/authorize":
		p.handleAuthorize(w, r)
	case "/token":
		p.handleToken(w, r)
	case "/userinfo":
		p.handleUserInfo(w, r)
	default:
		http.NotFound(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeOIDCError(w http.ResponseWriter, code int, errCode, desc string) {
	writeJSON(w, code, map[string]string{
		"error":             errCode,
		"error_description": desc,
	})
}

func (p *OIDCProvider) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	backchannelBase := "http://" + p.app.Listen + p.cfg.Prefix
	frontchannelBase := p.app.PublicOrigin + p.cfg.Prefix

	doc := map[string]any{
		"issuer":                                p.cfg.Issuer,
		"authorization_endpoint":                frontchannelBase + "/authorize",
		"token_endpoint":                        backchannelBase + "/token",
		"userinfo_endpoint":                     backchannelBase + "/userinfo",
		"jwks_uri":                              backchannelBase + "/jwks.json",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported":                      []string{"openid", "profile", "email", "groups", "roles"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"code_challenge_methods_supported":      []string{"S256"},
		"claims_supported": []string{
			"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "at_hash",
			"preferred_username", "name", "email", "email_verified",
			"roles", "groups", "hogman_peer_id", "hogman_handle", "hogman_pen",
		},
	}
	writeJSON(w, http.StatusOK, doc)
}

func (p *OIDCProvider) handleJWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, p.key.jwksPayload())
}

func (p *OIDCProvider) authenticateHogmanRequest(r *http.Request) (Member, error) {
	peerID := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Hogman-Peer-Id")))
	if !hex64Re.MatchString(peerID) {
		return Member{}, errors.New("missing or invalid X-Hogman-Peer-Id")
	}
	share := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Hogman-Share")))
	if p.app.ExpectedShareFQDN != "" && share != p.app.ExpectedShareFQDN {
		return Member{}, fmt.Errorf("X-Hogman-Share %q does not match expected %q", share, p.app.ExpectedShareFQDN)
	}
	m, ok := p.dir.Lookup(p.app.Pen, peerID)
	if !ok {
		return Member{}, errors.New("peer is not an active member of pen")
	}
	return m, nil
}

func (p *OIDCProvider) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	responseType := q.Get("response_type")
	state := q.Get("state")
	nonce := q.Get("nonce")
	scope := q.Get("scope")
	codeChallenge := q.Get("code_challenge")
	codeMethod := q.Get("code_challenge_method")

	if subtle.ConstantTimeCompare([]byte(clientID), []byte(p.cfg.ClientID)) != 1 {
		http.Error(w, "unknown client_id", http.StatusBadRequest)
		return
	}
	if _, allowed := p.cfg.redirectSet[redirectURI]; !allowed {
		http.Error(w, "unauthorized redirect_uri", http.StatusBadRequest)
		return
	}
	if responseType != "code" {
		redirectOIDCError(w, r, redirectURI, state, "unsupported_response_type", "only response_type=code is supported")
		return
	}
	if codeChallenge != "" {
		if codeMethod != "S256" {
			redirectOIDCError(w, r, redirectURI, state, "invalid_request", "only code_challenge_method=S256 is supported")
			return
		}
	} else if p.cfg.RequirePKCE {
		redirectOIDCError(w, r, redirectURI, state, "invalid_request", "PKCE S256 code_challenge is required")
		return
	}

	member, err := p.authenticateHogmanRequest(r)
	if err != nil {
		http.Error(w, "forbidden: "+err.Error(), http.StatusForbidden)
		return
	}

	now := p.nowFn()
	code := randomToken(32)
	p.mu.Lock()
	p.pruneLocked(now)
	p.codes[code] = authCodeEntry{
		Member:        member,
		RedirectURI:   redirectURI,
		Nonce:         nonce,
		Scope:         scope,
		CodeChallenge: codeChallenge,
		CodeMethod:    codeMethod,
		ExpiresAt:     now.Add(60 * time.Second),
		AuthTime:      now.Unix(),
	}
	p.mu.Unlock()

	target, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusInternalServerError)
		return
	}
	rq := target.Query()
	rq.Set("code", code)
	if state != "" {
		rq.Set("state", state)
	}
	target.RawQuery = rq.Encode()
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target.String(), http.StatusFound)
}

func redirectOIDCError(w http.ResponseWriter, r *http.Request, redirectURI, state, errCode, desc string) {
	target, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, errCode+": "+desc, http.StatusBadRequest)
		return
	}
	rq := target.Query()
	rq.Set("error", errCode)
	rq.Set("error_description", desc)
	if state != "" {
		rq.Set("state", state)
	}
	target.RawQuery = rq.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound)
}

func (p *OIDCProvider) verifyClientAuth(r *http.Request) bool {
	if u, pw, ok := r.BasicAuth(); ok {
		idOK := subtle.ConstantTimeCompare([]byte(u), []byte(p.cfg.ClientID)) == 1
		secOK := subtle.ConstantTimeCompare([]byte(pw), []byte(p.cfg.resolvedSecret)) == 1
		return idOK && secOK
	}
	cid := r.PostFormValue("client_id")
	csec := r.PostFormValue("client_secret")
	idOK := subtle.ConstantTimeCompare([]byte(cid), []byte(p.cfg.ClientID)) == 1
	secOK := subtle.ConstantTimeCompare([]byte(csec), []byte(p.cfg.resolvedSecret)) == 1
	return idOK && secOK
}

func (p *OIDCProvider) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOIDCError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	if err := r.ParseForm(); err != nil {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}
	if !p.verifyClientAuth(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="hogman-oidc"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_client", "invalid client credentials")
		return
	}
	if r.PostFormValue("grant_type") != "authorization_code" {
		writeOIDCError(w, http.StatusBadRequest, "unsupported_grant_type", "only authorization_code is supported")
		return
	}
	code := r.PostFormValue("code")
	redirectURI := r.PostFormValue("redirect_uri")
	codeVerifier := r.PostFormValue("code_verifier")

	now := p.nowFn()
	p.mu.Lock()
	p.pruneLocked(now)
	entry, ok := p.codes[code]
	if ok {
		delete(p.codes, code) // strictly single-use
	}
	p.mu.Unlock()

	if !ok || now.After(entry.ExpiresAt) {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "invalid or expired authorization code")
		return
	}
	if entry.RedirectURI != redirectURI {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")
		return
	}
	if entry.CodeChallenge != "" {
		if codeVerifier == "" {
			writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "missing code_verifier")
			return
		}
		sum := sha256.Sum256([]byte(codeVerifier))
		computed := base64.RawURLEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(computed), []byte(entry.CodeChallenge)) != 1 {
			writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "PKCE code_verifier mismatch")
			return
		}
	}

	// Re-verify peer is still active at token exchange time (prevents race with live revocation).
	liveMember, active := p.dir.Lookup(p.app.Pen, entry.Member.PeerID)
	if !active {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "member was revoked")
		return
	}

	accessToken := randomToken(32)
	const ttlSeconds = 3600
	claims := p.buildClaims(liveMember, now, ttlSeconds, entry.AuthTime, entry.Nonce, accessToken)
	idToken, err := p.key.signJWT(claims)
	if err != nil {
		writeOIDCError(w, http.StatusInternalServerError, "server_error", "failed signing id_token")
		return
	}

	p.mu.Lock()
	p.tokens[accessToken] = accessTokenEntry{
		Member:    liveMember,
		Scope:     entry.Scope,
		ExpiresAt: now.Add(ttlSeconds * time.Second),
	}
	p.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   ttlSeconds,
		"id_token":     idToken,
		"scope":        entry.Scope,
	})
}

func (p *OIDCProvider) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeOIDCError(w, http.StatusMethodNotAllowed, "invalid_request", "GET or POST required")
		return
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "missing bearer token")
		return
	}
	tok := strings.TrimSpace(authz[len("Bearer "):])

	now := p.nowFn()
	p.mu.Lock()
	p.pruneLocked(now)
	entry, ok := p.tokens[tok]
	p.mu.Unlock()
	if !ok || now.After(entry.ExpiresAt) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "invalid or expired access token")
		return
	}
	liveMember, active := p.dir.Lookup(p.app.Pen, entry.Member.PeerID)
	if !active {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "member revoked")
		return
	}

	writeJSON(w, http.StatusOK, p.buildUserInfoClaims(liveMember))
}

func (p *OIDCProvider) rolesFor(m Member) []string {
	roles := []string{p.cfg.UserRole}
	if p.app.isAdmin(m) {
		roles = append(roles, p.cfg.AdminRole)
	}
	return roles
}

func (p *OIDCProvider) buildUserInfoClaims(m Member) map[string]any {
	username := p.app.usernameFor(m)
	roles := p.rolesFor(m)
	return map[string]any{
		"sub":                p.app.subjectFor(m),
		"preferred_username": username,
		"name":               username,
		"email":              strings.ToLower(username) + "@" + p.app.EmailDomain,
		"email_verified":     true,
		"roles":              roles,
		"groups":             roles,
		"hogman_peer_id":     m.PeerID,
		"hogman_handle":      m.Handle,
		"hogman_pen":         p.app.Pen,
	}
}

func (p *OIDCProvider) buildClaims(m Member, now time.Time, ttlSecs int64, authTime int64, nonce, accessToken string) map[string]any {
	claims := p.buildUserInfoClaims(m)
	claims["iss"] = p.cfg.Issuer
	claims["aud"] = p.cfg.ClientID
	claims["iat"] = now.Unix()
	claims["exp"] = now.Unix() + ttlSecs
	claims["auth_time"] = authTime
	claims["at_hash"] = computeAtHash(accessToken)
	if nonce != "" {
		claims["nonce"] = nonce
	}
	return claims
}

func (p *OIDCProvider) pruneLocked(now time.Time) {
	for k, c := range p.codes {
		if now.After(c.ExpiresAt) {
			delete(p.codes, k)
		}
	}
	for k, t := range p.tokens {
		if now.After(t.ExpiresAt) {
			delete(p.tokens, k)
		}
	}
}
