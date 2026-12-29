package main

import (
	"context"
	"log"
	"net/http"
	"net/http/httputil"
	"strings"
)

type verifiedMemberCtxKey struct{}

// AppHandler combines OIDC endpoints under `oidc.prefix` with an optional reverse proxy
// (supporting trusted X-Forwarded-Proto/Host + optional Remote-User header auth).
type AppHandler struct {
	app   *AppConfig
	dir   *DirectoryCache
	oidc  *OIDCProvider
	proxy *httputil.ReverseProxy
}

func NewAppHandler(app *AppConfig, dir *DirectoryCache, key *SigningKey) *AppHandler {
	h := &AppHandler{
		app: app,
		dir: dir,
	}
	if app.OIDC != nil {
		h.oidc = NewOIDCProvider(app, dir, key)
	}
	if app.upstreamURL != nil {
		rp := &httputil.ReverseProxy{
			FlushInterval: -1, // Preserve streaming, SSE, and media chunking.
			Rewrite: func(pr *httputil.ProxyRequest) {
				// Use Rewrite (never Director) so Go never auto-appends X-Forwarded-For.
				pr.SetURL(app.upstreamURL)
				if app.PreservePublicHost != nil && *app.PreservePublicHost {
					pr.Out.Host = app.publicHost
				} else {
					pr.Out.Host = app.upstreamURL.Host
				}
				stripUntrustedProxyHeaders(pr.Out.Header)
				if app.HeaderAuth != nil {
					pr.Out.Header.Del(app.HeaderAuth.UserHeader)
					if app.HeaderAuth.PeerHeader != "" {
						pr.Out.Header.Del(app.HeaderAuth.PeerHeader)
					}
					for _, extra := range app.HeaderAuth.StripHeaders {
						pr.Out.Header.Del(strings.TrimSpace(extra))
					}
				}
				if app.ForwardedHeaders != nil && *app.ForwardedHeaders {
					pr.Out.Header.Set("X-Forwarded-Proto", "https")
					pr.Out.Header.Set("X-Forwarded-Host", app.publicHost)
				}
				if app.HeaderAuth != nil {
					if m, ok := pr.In.Context().Value(verifiedMemberCtxKey{}).(Member); ok {
						pr.Out.Header.Set(app.HeaderAuth.UserHeader, app.usernameFor(m))
						if app.HeaderAuth.PeerHeader != "" {
							pr.Out.Header.Set(app.HeaderAuth.PeerHeader, m.PeerID)
						}
					}
				}
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				log.Printf("[%s] upstream proxy error %s %s: %v", app.Name, r.Method, r.URL.Path, err)
				http.Error(w, "upstream unavailable", http.StatusBadGateway)
			},
			ModifyResponse: func(resp *http.Response) error {
				if app.AutoLogin == nil || resp.Request == nil {
					return nil
				}
				reqPath := resp.Request.URL.Path
				if app.AutoLogin.isLogoutPath(reqPath) {
					clearCookie := &http.Cookie{
						Name:     app.AutoLogin.CookieName,
						Value:    "",
						Path:     "/",
						MaxAge:   -1,
						HttpOnly: true,
						Secure:   true,
						SameSite: http.SameSiteLaxMode,
					}
					resp.Header.Add("Set-Cookie", clearCookie.String())
					return nil
				}
				if resp.StatusCode >= 200 && resp.StatusCode < 400 && app.AutoLogin.isCallbackPath(reqPath) {
					setCookie := &http.Cookie{
						Name:     app.AutoLogin.CookieName,
						Value:    "1",
						Path:     "/",
						HttpOnly: true,
						Secure:   true,
						SameSite: http.SameSiteLaxMode,
					}
					resp.Header.Add("Set-Cookie", setCookie.String())
					resp.Header.Set("Cache-Control", "no-store")
				}
				return nil
			},
		}
		h.proxy = rp
	}
	return h
}

func stripUntrustedProxyHeaders(hdr http.Header) {
	for k := range hdr {
		kl := strings.ReplaceAll(strings.ToLower(k), "_", "-")
		if kl == "forwarded" ||
			kl == "x-forwarded" ||
			strings.HasPrefix(kl, "x-forwarded-") ||
			kl == "x-real-ip" ||
			kl == "remote-user" ||
			kl == "x-remote-user" ||
			strings.HasPrefix(kl, "x-webauth-") {
			hdr.Del(k)
		}
	}
}

func (h *AppHandler) verifyHogmanPeer(r *http.Request) (Member, bool, bool) {
	share := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Hogman-Share")))
	if h.app.ExpectedShareFQDN != "" && share != h.app.ExpectedShareFQDN {
		return Member{}, false, true
	}
	peerID := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Hogman-Peer-Id")))
	if !hex64Re.MatchString(peerID) {
		return Member{}, false, false
	}
	member, ok := h.dir.Lookup(h.app.Pen, peerID)
	return member, ok, false
}

func (h *AppHandler) shouldAutoLoginRedirect(r *http.Request) bool {
	al := h.app.AutoLogin
	if al == nil || r.Method != http.MethodGet || !al.isTriggerPath(r.URL.Path) {
		return false
	}
	if al.BypassQueryParam != "" {
		v := strings.ToLower(strings.TrimSpace(r.URL.Query().Get(al.BypassQueryParam)))
		if v == "1" || v == "true" {
			return false
		}
	}
	if dest := strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")); dest != "" && !strings.EqualFold(dest, "document") {
		return false
	}
	if !strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") {
		return false
	}
	if c, err := r.Cookie(al.CookieName); err == nil && c.Value == "1" {
		return false
	}
	_, ok, shareMismatch := h.verifyHogmanPeer(r)
	return ok && !shareMismatch
}

func (h *AppHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.oidc != nil && (r.URL.Path == h.app.OIDC.Prefix || strings.HasPrefix(r.URL.Path, h.app.OIDC.Prefix+"/")) {
		h.oidc.ServeHTTP(w, r)
		return
	}
	if h.proxy == nil {
		http.NotFound(w, r)
		return
	}

	if h.shouldAutoLoginRedirect(r) {
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, h.app.AutoLogin.StartPath, http.StatusFound)
		return
	}

	if h.app.HeaderAuth != nil {
		member, ok, shareMismatch := h.verifyHogmanPeer(r)
		if shareMismatch {
			http.Error(w, "forbidden: share mismatch", http.StatusForbidden)
			return
		}
		if !ok {
			if h.app.HeaderAuth.RequireAuth != nil && *h.app.HeaderAuth.RequireAuth {
				http.Error(w, "forbidden: unknown or unauthenticated Hogman peer", http.StatusForbidden)
				return
			}
		} else {
			ctx := context.WithValue(r.Context(), verifiedMemberCtxKey{}, member)
			h.proxy.ServeHTTP(w, r.WithContext(ctx))
			return
		}
	}

	h.proxy.ServeHTTP(w, r)
}
