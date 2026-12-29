package main

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testPeerAlice = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testPeerBob   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testPeerRogue = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
)

type mockHogmanAPI struct {
	sockPath string
	ln       net.Listener
	srv      *http.Server

	mu      sync.Mutex
	members []Member
	evCh    chan string
}

func startMockHogmanAPI(t *testing.T, initial []Member) *mockHogmanAPI {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "hab_")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	sockPath := filepath.Join(dir, "api.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}

	m := &mockHogmanAPI{
		sockPath: sockPath,
		ln:       ln,
		members:  append([]Member(nil), initial...),
		evCh:     make(chan string, 16),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/pens/demo/members", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		list := append([]Member(nil), m.members...)
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, membersResponse{
			PenSlug:       "demo",
			GroupID:       strings.Repeat("1", 64),
			DirectoryETag: "1:1:1",
			Members:       list,
		})
	})
	mux.HandleFunc("/v1/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		if fl != nil {
			fl.Flush()
		}
		for {
			select {
			case <-r.Context().Done():
				return
			case ev, ok := <-m.evCh:
				if !ok {
					return
				}
				_, _ = w.Write([]byte(ev + "\n"))
				if fl != nil {
					fl.Flush()
				}
			}
		}
	})

	m.srv = &http.Server{Handler: mux}
	go func() { _ = m.srv.Serve(ln) }()
	t.Cleanup(func() {
		close(m.evCh)
		_ = m.srv.Close()
	})
	return m
}

func (m *mockHogmanAPI) setMembers(next []Member, eventType string) {
	m.mu.Lock()
	m.members = append([]Member(nil), next...)
	m.mu.Unlock()
	if eventType != "" {
		m.evCh <- `{"type":"` + eventType + `"}`
	}
}

func verifyRS256JWTWithJWKS(t *testing.T, jwtStr string, jwksBody []byte) map[string]any {
	t.Helper()
	parts := strings.Split(jwtStr, ".")
	if len(parts) != 3 {
		t.Fatalf("malformed jwt: %d parts", len(parts))
	}
	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode jwt header: %v", err)
	}
	var hdr map[string]string
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
		t.Fatalf("unmarshal jwt header: %v", err)
	}
	if hdr["alg"] != "RS256" {
		t.Fatalf("expected RS256, got %q", hdr["alg"])
	}

	var jwks struct {
		Keys []struct {
			KID string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(jwksBody, &jwks); err != nil {
		t.Fatalf("unmarshal jwks: %v", err)
	}
	if len(jwks.Keys) != 1 || jwks.Keys[0].KID != hdr["kid"] {
		t.Fatalf("kid mismatch: jwks=%+v hdr=%+v", jwks.Keys, hdr)
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(jwks.Keys[0].N)
	if err != nil {
		t.Fatalf("decode n: %v", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(jwks.Keys[0].E)
	if err != nil {
		t.Fatalf("decode e: %v", err)
	}
	pub := &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: int(new(big.Int).SetBytes(eBytes).Int64()),
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode sig: %v", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sigBytes); err != nil {
		t.Fatalf("RS256 signature verification failed: %v", err)
	}

	claimsRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode claims: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(claimsRaw, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	return claims
}

func TestConfigRejectsNonLoopbackAndBadSecretPerms(t *testing.T) {
	dir := t.TempDir()
	secFile := filepath.Join(dir, "secret")
	if err := os.WriteFile(secFile, []byte("topsecret\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Reject 0644 secret file.
	cfg := Config{
		Apps: []AppConfig{{
			Name:         "movies",
			Pen:          "demo",
			Listen:       "127.0.0.1:18097",
			PublicOrigin: "https://movies--demo.p.hogpen.network",
			OIDC: &OIDCAppConfig{
				ClientID:         "jellyfin",
				ClientSecretFile: secFile,
				RedirectURIs:     []string{"https://movies--demo.p.hogpen.network/sso/OID/redirect/hogman"},
			},
		}},
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "group/other permissions") {
		t.Fatalf("expected 0644 secret file rejection, got: %v", err)
	}

	// Fix perms to 0600, then verify non-loopback listen fails closed.
	if err := os.Chmod(secFile, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Apps[0].Listen = "0.0.0.0:18097"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "non-loopback") {
		t.Fatalf("expected non-loopback listen rejection, got: %v", err)
	}

	// Verify non-loopback upstream fails closed.
	cfg.Apps[0].Listen = "127.0.0.1:18097"
	cfg.Apps[0].Upstream = "http://203.0.113.10:8096"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "non-loopback") {
		t.Fatalf("expected non-loopback upstream rejection, got: %v", err)
	}
}

func TestOIDCFullFlowPKCEJWKSReplayAndLiveRevocation(t *testing.T) {
	api := startMockHogmanAPI(t, []Member{
		{Handle: "alice", DeviceName: "laptop", PeerID: testPeerAlice, MemberID: "mem-alice-001", IsHost: true},
		{Handle: "bob", DeviceName: "phone", PeerID: testPeerBob},
	})

	keyPath := filepath.Join(t.TempDir(), "oidc.pem")
	key, err := LoadOrCreateSigningKey(keyPath)
	if err != nil {
		t.Fatalf("signing key: %v", err)
	}
	// Reloading the exact same PEM must yield identical KID.
	keyReloaded, err := LoadOrCreateSigningKey(keyPath)
	if err != nil || keyReloaded.KID != key.KID {
		t.Fatalf("reload signing key mismatch: err=%v got=%q want=%q", err, keyReloaded.KID, key.KID)
	}
	// Widening perms on the PEM must fail closed.
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateSigningKey(keyPath); err == nil || !strings.Contains(err.Error(), "group/other permissions") {
		t.Fatalf("expected 0644 signing key rejection, got: %v", err)
	}
	_ = os.Chmod(keyPath, 0o600)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"host":              r.Host,
			"x_forwarded_proto": r.Header.Get("X-Forwarded-Proto"),
			"x_forwarded_host":  r.Header.Get("X-Forwarded-Host"),
			"x_forwarded_for":   r.Header.Get("X-Forwarded-For"),
			"remote_user":       r.Header.Get("Remote-User"),
		})
	}))
	defer upstream.Close()

	cfg := Config{
		APISocket: api.sockPath,
		Apps: []AppConfig{{
			Name:         "movies",
			Pen:          "demo",
			Listen:       "127.0.0.1:18097",
			PublicOrigin: "https://movies--demo.p.hogpen.network",
			Upstream:     upstream.URL,
			AdminHandles: []string{"alice"},
			OIDC: &OIDCAppConfig{
				ClientID:     "jellyfin",
				ClientSecret: "s3cr3t-client-value",
				RedirectURIs: []string{"https://movies--demo.p.hogpen.network/sso/OID/redirect/hogman"},
				RequirePKCE:  true,
			},
		}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}

	var handler *AppHandler
	dir := NewDirectoryCache(api.sockPath, func(pen string, removed []string) {
		if handler != nil && handler.oidc != nil {
			handler.oidc.RevokePeers(removed)
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := dir.Refresh(ctx, "demo"); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}
	go dir.WatchPen(ctx, "demo")

	handler = NewAppHandler(&cfg.Apps[0], dir, key)
	ts := httptest.NewServer(handler)
	defer ts.Close()

	// 1. Discovery document checks.
	discResp, err := http.Get(ts.URL + "/_hogman-oidc/.well-known/openid-configuration")
	if err != nil || discResp.StatusCode != 200 {
		t.Fatalf("discovery failed: err=%v resp=%v", err, discResp)
	}
	var disc map[string]any
	if err := json.NewDecoder(discResp.Body).Decode(&disc); err != nil {
		t.Fatal(err)
	}
	discResp.Body.Close()
	if disc["authorization_endpoint"] != "https://movies--demo.p.hogpen.network/_hogman-oidc/authorize" {
		t.Fatalf("unexpected authorization_endpoint: %v", disc["authorization_endpoint"])
	}
	if disc["issuer"] != "http://127.0.0.1:18097/_hogman-oidc" {
		t.Fatalf("unexpected issuer: %v", disc["issuer"])
	}

	// Fetch JWKS.
	jwksResp, err := http.Get(ts.URL + "/_hogman-oidc/jwks.json")
	if err != nil || jwksResp.StatusCode != 200 {
		t.Fatalf("jwks failed: %v", err)
	}
	var jwksBuf []byte
	jwksRaw := map[string]any{}
	if err := json.NewDecoder(jwksResp.Body).Decode(&jwksRaw); err != nil {
		t.Fatal(err)
	}
	jwksResp.Body.Close()
	jwksBuf, _ = json.Marshal(jwksRaw)

	// 2. Non-OIDC reverse proxy strips spoofed X-Forwarded-* and never emits X-Forwarded-For.
	proxyReq, _ := http.NewRequest("GET", ts.URL+"/System/Info/Public", nil)
	proxyReq.Header.Set("X-Forwarded-Host", "evil.example")
	proxyReq.Header.Set("X-Forwarded-For", "1.2.3.4")
	proxyReq.Header.Set("Remote-User", "spoofed-admin")
	proxyResp, err := http.DefaultClient.Do(proxyReq)
	if err != nil || proxyResp.StatusCode != 200 {
		t.Fatalf("proxy failed: err=%v resp=%v", err, proxyResp)
	}
	var proxied map[string]string
	if err := json.NewDecoder(proxyResp.Body).Decode(&proxied); err != nil {
		t.Fatal(err)
	}
	proxyResp.Body.Close()
	if proxied["host"] != "movies--demo.p.hogpen.network" ||
		proxied["x_forwarded_proto"] != "https" ||
		proxied["x_forwarded_host"] != "movies--demo.p.hogpen.network" ||
		proxied["x_forwarded_for"] != "" ||
		proxied["remote_user"] != "" {
		t.Fatalf("unexpected proxied headers: %+v", proxied)
	}

	// 3. /authorize fails closed on missing X-Hogman-Peer-Id, wrong share, rogue peer, and unknown redirect_uri.
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	authParams := url.Values{
		"client_id":             {"jellyfin"},
		"redirect_uri":          {"https://movies--demo.p.hogpen.network/sso/OID/redirect/hogman"},
		"response_type":         {"code"},
		"scope":                 {"openid profile email groups"},
		"state":                 {"st-123"},
		"nonce":                 {"nn-456"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}

	// Missing X-Hogman-Peer-Id -> 403
	reqMissing, _ := http.NewRequest("GET", ts.URL+"/_hogman-oidc/authorize?"+authParams.Encode(), nil)
	if resp, err := noFollow.Do(reqMissing); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on missing peer header, got err=%v resp=%v", err, resp)
	}

	// Wrong X-Hogman-Share -> 403
	reqBadShare, _ := http.NewRequest("GET", ts.URL+"/_hogman-oidc/authorize?"+authParams.Encode(), nil)
	reqBadShare.Header.Set("X-Hogman-Peer-Id", testPeerAlice)
	reqBadShare.Header.Set("X-Hogman-Share", "other--demo.p.hogpen.network")
	if resp, err := noFollow.Do(reqBadShare); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on share mismatch, got err=%v resp=%v", err, resp)
	}

	// Unknown peer -> 403
	reqRogue, _ := http.NewRequest("GET", ts.URL+"/_hogman-oidc/authorize?"+authParams.Encode(), nil)
	reqRogue.Header.Set("X-Hogman-Peer-Id", testPeerRogue)
	reqRogue.Header.Set("X-Hogman-Share", "movies--demo.p.hogpen.network")
	if resp, err := noFollow.Do(reqRogue); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on rogue peer, got err=%v resp=%v", err, resp)
	}

	// Unauthorized redirect_uri -> 400
	badRedirect := url.Values{}
	for k, v := range authParams {
		badRedirect[k] = v
	}
	badRedirect.Set("redirect_uri", "https://evil.example/cb")
	reqBadRedir, _ := http.NewRequest("GET", ts.URL+"/_hogman-oidc/authorize?"+badRedirect.Encode(), nil)
	reqBadRedir.Header.Set("X-Hogman-Peer-Id", testPeerAlice)
	reqBadRedir.Header.Set("X-Hogman-Share", "movies--demo.p.hogpen.network")
	if resp, err := noFollow.Do(reqBadRedir); err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad redirect_uri, got err=%v resp=%v", err, resp)
	}

	// 4. Valid /authorize for alice -> 302 with single-use code + state.
	reqOK, _ := http.NewRequest("GET", ts.URL+"/_hogman-oidc/authorize?"+authParams.Encode(), nil)
	reqOK.Header.Set("X-Hogman-Peer-Id", testPeerAlice)
	reqOK.Header.Set("X-Hogman-Share", "movies--demo.p.hogpen.network")
	respOK, err := noFollow.Do(reqOK)
	if err != nil || respOK.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from /authorize, got err=%v resp=%v", err, respOK)
	}
	loc, err := url.Parse(respOK.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != "st-123" {
		t.Fatalf("missing code/state in redirect: %s", loc.String())
	}

	// 5. Wrong PKCE code_verifier -> 400 invalid_grant (and burns single-use code!).
	badTokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://movies--demo.p.hogpen.network/sso/OID/redirect/hogman"},
		"client_id":     {"jellyfin"},
		"client_secret": {"s3cr3t-client-value"},
		"code_verifier": {"wrong-verifier"},
	}
	respBadPKCE, err := http.PostForm(ts.URL+"/_hogman-oidc/token", badTokForm)
	if err != nil || respBadPKCE.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad PKCE, got err=%v resp=%v", err, respBadPKCE)
	}

	// Re-authorize alice and complete clean token exchange using Basic auth.
	reqOK2, _ := http.NewRequest("GET", ts.URL+"/_hogman-oidc/authorize?"+authParams.Encode(), nil)
	reqOK2.Header.Set("X-Hogman-Peer-Id", testPeerAlice)
	reqOK2.Header.Set("X-Hogman-Share", "movies--demo.p.hogpen.network")
	respOK2, err := noFollow.Do(reqOK2)
	if err != nil || respOK2.StatusCode != http.StatusFound {
		t.Fatalf("re-authorize failed: %v", err)
	}
	loc2, _ := url.Parse(respOK2.Header.Get("Location"))
	code2 := loc2.Query().Get("code")

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code2},
		"redirect_uri":  {"https://movies--demo.p.hogpen.network/sso/OID/redirect/hogman"},
		"code_verifier": {verifier},
	}
	// Verify wrong client credentials return 401.
	badCredReq, _ := http.NewRequest("POST", ts.URL+"/_hogman-oidc/token", strings.NewReader(tokForm.Encode()))
	badCredReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badCredReq.SetBasicAuth("jellyfin", "wrong-secret")
	if bResp, err := http.DefaultClient.Do(badCredReq); err != nil || bResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad client secret, got err=%v resp=%v", err, bResp)
	}

	tokReq, _ := http.NewRequest("POST", ts.URL+"/_hogman-oidc/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.SetBasicAuth("jellyfin", "s3cr3t-client-value")
	tokResp, err := http.DefaultClient.Do(tokReq)
	if err != nil || tokResp.StatusCode != http.StatusOK {
		t.Fatalf("token exchange failed: err=%v resp=%v", err, tokResp)
	}
	var tokData struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
		TokenType   string `json:"token_type"`
	}
	if err := json.NewDecoder(tokResp.Body).Decode(&tokData); err != nil {
		t.Fatal(err)
	}
	tokResp.Body.Close()

	// Verify RS256 signature via JWKS + all required OIDC claims (including member_id sub & admin role!).
	claims := verifyRS256JWTWithJWKS(t, tokData.IDToken, jwksBuf)
	if claims["sub"] != "mem-alice-001" {
		t.Fatalf("expected auto sub=member_id 'mem-alice-001', got %v", claims["sub"])
	}
	if claims["preferred_username"] != "alice" || claims["nonce"] != "nn-456" {
		t.Fatalf("unexpected username/nonce claims: %+v", claims)
	}
	if claims["at_hash"] != computeAtHash(tokData.AccessToken) {
		t.Fatalf("at_hash mismatch: got %v", claims["at_hash"])
	}
	rolesSlice, _ := claims["roles"].([]any)
	if len(rolesSlice) != 2 || rolesSlice[0] != "hogman_member" || rolesSlice[1] != "hogman_admin" {
		t.Fatalf("expected alice admin+member roles, got %v", rolesSlice)
	}

	// Replaying code2 must fail closed with 400.
	replayReq, _ := http.NewRequest("POST", ts.URL+"/_hogman-oidc/token", strings.NewReader(tokForm.Encode()))
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayReq.SetBasicAuth("jellyfin", "s3cr3t-client-value")
	if rResp, err := http.DefaultClient.Do(replayReq); err != nil || rResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on code replay, got err=%v resp=%v", err, rResp)
	}

	// 6. /userinfo succeeds while alice is active.
	uiReq, _ := http.NewRequest("GET", ts.URL+"/_hogman-oidc/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+tokData.AccessToken)
	uiResp, err := http.DefaultClient.Do(uiReq)
	if err != nil || uiResp.StatusCode != http.StatusOK {
		t.Fatalf("userinfo failed: err=%v resp=%v", err, uiResp)
	}
	uiResp.Body.Close()

	// 7. Live member revocation via /v1/events immediately evicts alice & invalidates her access token.
	api.setMembers([]Member{{Handle: "bob", DeviceName: "phone", PeerID: testPeerBob}}, "member_revoked")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := dir.Lookup("demo", testPeerAlice); !ok {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, ok := dir.Lookup("demo", testPeerAlice); ok {
		t.Fatalf("alice was not evicted after member_revoked event")
	}

	uiReq2, _ := http.NewRequest("GET", ts.URL+"/_hogman-oidc/userinfo", nil)
	uiReq2.Header.Set("Authorization", "Bearer "+tokData.AccessToken)
	if uiResp2, err := http.DefaultClient.Do(uiReq2); err != nil || uiResp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on revoked userinfo token, got err=%v resp=%v", err, uiResp2)
	}
}

func TestHeaderAuthModeAndSubFallback(t *testing.T) {
	api := startMockHogmanAPI(t, []Member{
		{Handle: "bob", DeviceName: "phone", PeerID: testPeerBob}, // no MemberID (Hogman 0.2.13)
	})

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"remote_user":  r.Header.Get("Remote-User"),
			"peer_hdr":     r.Header.Get("X-Auth-Peer"),
			"spoof_custom": r.Header.Get("X-Spoof-Me"),
		})
	}))
	defer upstream.Close()

	cfg := Config{
		APISocket: api.sockPath,
		Apps: []AppConfig{{
			Name:         "music",
			Pen:          "demo",
			Listen:       "127.0.0.1:18098",
			PublicOrigin: "https://music--demo.p.hogpen.network",
			Upstream:     upstream.URL,
			UserMap:      map[string]string{"bob": "bob_media"},
			HeaderAuth: &HeaderAuthConfig{
				UserHeader:   "Remote-User",
				PeerHeader:   "X-Auth-Peer",
				StripHeaders: []string{"X-Spoof-Me"},
			},
		}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	// Verify auto sub_mode falls back to peer_id when member_id is absent, and handle/peer_id modes work.
	if got := cfg.Apps[0].subjectFor(Member{Handle: "bob", PeerID: testPeerBob}); got != testPeerBob {
		t.Fatalf("expected fallback sub=peer_id, got %q", got)
	}
	cfgHandle := cfg.Apps[0]
	cfgHandle.SubMode = "handle"
	if got := cfgHandle.subjectFor(Member{Handle: "Bob", PeerID: testPeerBob, MemberID: "mem-1"}); got != "bob" {
		t.Fatalf("expected handle sub='bob', got %q", got)
	}
	cfgPeer := cfg.Apps[0]
	cfgPeer.SubMode = "peer_id"
	if got := cfgPeer.subjectFor(Member{Handle: "Bob", PeerID: testPeerBob, MemberID: "mem-1"}); got != testPeerBob {
		t.Fatalf("expected peer_id sub, got %q", got)
	}

	dir := NewDirectoryCache(api.sockPath, nil)
	if err := dir.Refresh(context.Background(), "demo"); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(NewAppHandler(&cfg.Apps[0], dir, nil))
	defer ts.Close()

	// Unauthenticated request fails closed with 403.
	if resp, err := http.Get(ts.URL + "/"); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without verified peer header, got err=%v resp=%v", err, resp)
	}

	// Authenticated request strips spoofed Remote-User & custom header, injects mapped user.
	req, _ := http.NewRequest("GET", ts.URL+"/app", nil)
	req.Header.Set("X-Hogman-Peer-Id", testPeerBob)
	req.Header.Set("X-Hogman-Share", "music--demo.p.hogpen.network")
	req.Header.Set("Remote-User", "evil-admin")
	req.Header.Set("X-Spoof-Me", "injected")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("header auth proxy failed: err=%v resp=%v", err, resp)
	}
	var got map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got["remote_user"] != "bob_media" || got["peer_hdr"] != testPeerBob || got["spoof_custom"] != "" {
		t.Fatalf("unexpected header auth result: %+v", got)
	}
}

func TestAutoLoginRedirectCookieAndLogout(t *testing.T) {
	api := startMockHogmanAPI(t, []Member{
		{Handle: "alice", DeviceName: "laptop", PeerID: testPeerAlice},
	})

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sso/OID/redirect/hogman":
			if r.URL.Query().Get("fail") == "1" {
				http.Error(w, "oidc failed", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("logging in"))
		case "/Sessions/Logout", "/sessions/logout":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("app:" + r.URL.Path))
		}
	}))
	defer upstream.Close()

	// Reject protocol-relative start_path and self-looping trigger_paths.
	badCfg := Config{
		APISocket: api.sockPath,
		Apps: []AppConfig{{
			Name:         "movies",
			Pen:          "demo",
			Listen:       "127.0.0.1:18099",
			PublicOrigin: "https://movies--demo.p.hogpen.network",
			Upstream:     upstream.URL,
			AutoLogin: &AutoLoginConfig{
				StartPath:          "//evil.example/start",
				CallbackPathPrefix: "/sso/OID/redirect/",
			},
		}},
	}
	if err := badCfg.Validate(); err == nil {
		t.Fatalf("expected protocol-relative start_path rejection")
	}
	badCfg.Apps[0].AutoLogin.StartPath = "/"
	if err := badCfg.Validate(); err == nil {
		t.Fatalf("expected self-loop trigger/start_path rejection")
	}

	cfg := Config{
		APISocket: api.sockPath,
		Apps: []AppConfig{{
			Name:         "movies",
			Pen:          "demo",
			Listen:       "127.0.0.1:18099",
			PublicOrigin: "https://movies--demo.p.hogpen.network",
			Upstream:     upstream.URL,
			AutoLogin: &AutoLoginConfig{
				StartPath:          "/sso/OID/start/hogman",
				CallbackPathPrefix: "/sso/OID/redirect/",
				TriggerPaths:       []string{"/", "/web/", "/web/index.html"},
				LogoutPaths:        []string{"/Sessions/Logout"},
			},
		}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}

	dir := NewDirectoryCache(api.sockPath, nil)
	if err := dir.Refresh(context.Background(), "demo"); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(NewAppHandler(&cfg.Apps[0], dir, nil))
	defer ts.Close()

	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	newBrowserReq := func(method, path string) *http.Request {
		req, _ := http.NewRequest(method, ts.URL+path, nil)
		req.Header.Set("X-Hogman-Peer-Id", testPeerAlice)
		req.Header.Set("X-Hogman-Share", "movies--demo.p.hogpen.network")
		req.Header.Set("Accept", "text/html,application/xhtml+xml")
		req.Header.Set("Sec-Fetch-Dest", "document")
		return req
	}

	// 1. Verified uncookied browser hitting "/" or "/web/index.html" redirects 302 -> StartPath.
	for _, p := range []string{"/", "/web/", "/web/index.html"} {
		resp, err := noFollow.Do(newBrowserReq("GET", p))
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/sso/OID/start/hogman" {
			t.Fatalf("GET %s: expected 302 -> /sso/OID/start/hogman, got %d %q", p, resp.StatusCode, resp.Header.Get("Location"))
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("GET %s: expected Cache-Control: no-store, got %q", p, resp.Header.Get("Cache-Control"))
		}
	}

	// 2. Unverified peer must NOT redirect.
	unauthReq, _ := http.NewRequest("GET", ts.URL+"/", nil)
	unauthReq.Header.Set("Accept", "text/html")
	if resp, err := noFollow.Do(unauthReq); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected unverified peer pass-through 200, got err=%v resp=%v", err, resp)
	}

	// 3. Callback iframe (Sec-Fetch-Dest: iframe) must NOT redirect.
	iframeReq := newBrowserReq("GET", "/web/index.html")
	iframeReq.Header.Set("Sec-Fetch-Dest", "iframe")
	if resp, err := noFollow.Do(iframeReq); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected iframe pass-through 200, got err=%v resp=%v", err, resp)
	}

	// 4. Non-HTML API client (Accept: application/json) must NOT redirect.
	apiReq := newBrowserReq("GET", "/")
	apiReq.Header.Set("Accept", "application/json")
	apiReq.Header.Del("Sec-Fetch-Dest")
	if resp, err := noFollow.Do(apiReq); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected JSON client pass-through 200, got err=%v resp=%v", err, resp)
	}

	// 5. Explicit bypass query param (?no_sso=1) must NOT redirect.
	if resp, err := noFollow.Do(newBrowserReq("GET", "/web/index.html?no_sso=1")); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected ?no_sso=1 pass-through 200, got err=%v resp=%v", err, resp)
	}

	// 6. Failed OIDC callback (500) must NOT set the session cookie.
	failCbResp, err := noFollow.Do(newBrowserReq("GET", "/sso/OID/redirect/hogman?fail=1"))
	if err != nil || failCbResp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 callback, got err=%v resp=%v", err, failCbResp)
	}
	failCbResp.Body.Close()
	if len(failCbResp.Cookies()) != 0 {
		t.Fatalf("failed callback must not set session cookie, got %+v", failCbResp.Cookies())
	}

	// 7. Successful OIDC callback (200) sets HttpOnly Secure SameSite=Lax session cookie.
	cbResp, err := noFollow.Do(newBrowserReq("GET", "/sso/OID/redirect/hogman?code=ok"))
	if err != nil || cbResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 callback, got err=%v resp=%v", err, cbResp)
	}
	cbResp.Body.Close()
	var sessCookie *http.Cookie
	for _, c := range cbResp.Cookies() {
		if c.Name == "hogman_sso_session" {
			sessCookie = c
		}
	}
	if sessCookie == nil || sessCookie.Value != "1" || !sessCookie.HttpOnly || !sessCookie.Secure || sessCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected session cookie: %+v", sessCookie)
	}

	// 8. Reloading /web/index.html WITH session cookie passes straight through (no loop).
	reloadReq := newBrowserReq("GET", "/web/index.html")
	reloadReq.AddCookie(sessCookie)
	if resp, err := noFollow.Do(reloadReq); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected cookied reload 200, got err=%v resp=%v", err, resp)
	}

	// 9. POST /sessions/logout (case-insensitive) clears the cookie with Max-Age=0.
	logoutReq := newBrowserReq("POST", "/sessions/logout")
	logoutReq.AddCookie(sessCookie)
	logoutResp, err := noFollow.Do(logoutReq)
	if err != nil || logoutResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 logout, got err=%v resp=%v", err, logoutResp)
	}
	logoutResp.Body.Close()
	setCookieHdr := logoutResp.Header.Get("Set-Cookie")
	if !strings.Contains(setCookieHdr, "hogman_sso_session=") || !strings.Contains(setCookieHdr, "Max-Age=0") || !strings.Contains(setCookieHdr, "HttpOnly") {
		t.Fatalf("expected logout to clear cookie with Max-Age=0, got %q", setCookieHdr)
	}
}
