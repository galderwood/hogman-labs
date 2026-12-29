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

func (h *AppHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.oidc != nil && (r.URL.Path == h.app.OIDC.Prefix || strings.HasPrefix(r.URL.Path, h.app.OIDC.Prefix+"/")) {
		h.oidc.ServeHTTP(w, r)
		return
	}
	if h.proxy == nil {
		http.NotFound(w, r)
		return
	}

	if h.app.HeaderAuth != nil {
		peerID := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Hogman-Peer-Id")))
		share := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Hogman-Share")))
		if h.app.ExpectedShareFQDN != "" && share != h.app.ExpectedShareFQDN {
			http.Error(w, "forbidden: share mismatch", http.StatusForbidden)
			return
		}
		member, ok := h.dir.Lookup(h.app.Pen, peerID)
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
