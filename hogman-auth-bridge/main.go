package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

func main() {
	configPath := flag.String("config", "config.json", "Path to JSON config file")
	flag.Parse()

	cfg, err := LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("config error: %v", err)
	}
	key, err := LoadOrCreateSigningKey(cfg.SigningKeyPath)
	if err != nil {
		log.Fatalf("signing key error: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var providersByPenMu sync.RWMutex
	providersByPen := make(map[string][]*OIDCProvider)

	dir := NewDirectoryCache(cfg.APISocket, func(pen string, removed []string) {
		providersByPenMu.RLock()
		provs := providersByPen[pen]
		providersByPenMu.RUnlock()
		for _, p := range provs {
			p.RevokePeers(removed)
		}
		log.Printf("[revocation] pen=%s evicted %d peer(s)", pen, len(removed))
	})

	watchedPens := make(map[string]struct{})
	var servers []*http.Server
	var wg sync.WaitGroup

	for i := range cfg.Apps {
		app := &cfg.Apps[i]
		if _, seen := watchedPens[app.Pen]; !seen {
			if err := dir.Refresh(ctx, app.Pen); err != nil {
				log.Printf("[startup] initial api.sock refresh pen=%s failed (will retry): %v", app.Pen, err)
			}
			watchedPens[app.Pen] = struct{}{}
			wg.Add(1)
			go func(pen string) {
				defer wg.Done()
				dir.WatchPen(ctx, pen)
			}(app.Pen)
		}

		handler := NewAppHandler(app, dir, key)
		if handler.oidc != nil {
			providersByPenMu.Lock()
			providersByPen[app.Pen] = append(providersByPen[app.Pen], handler.oidc)
			providersByPenMu.Unlock()
		}

		srv := &http.Server{
			Addr:              app.Listen,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
		}
		servers = append(servers, srv)

		wg.Add(1)
		go func(name, addr string, s *http.Server) {
			defer wg.Done()
			log.Printf("[%s] listening on http://%s", name, addr)
			if err := s.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("[%s] listen error on %s: %v", name, addr, err)
			}
		}(app.Name, app.Listen, srv)
	}

	<-ctx.Done()
	log.Printf("shutting down %d listener(s)...", len(servers))
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shutdownCtx)
	}
	wg.Wait()
}
