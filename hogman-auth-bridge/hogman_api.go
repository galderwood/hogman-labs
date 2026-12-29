package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Member represents one active device returned by Hogman's `GET /v1/pens/{pen}/members`.
type Member struct {
	Handle     string `json:"handle"`
	DeviceName string `json:"device_name"`
	PeerID     string `json:"peer_id"`
	MemberID   string `json:"member_id,omitempty"` // Forward-compatible for Hogman >= 0.2.14
	IsHost     bool   `json:"is_host"`
	IsSelf     bool   `json:"is_self"`
}

type membersResponse struct {
	PenSlug       string   `json:"pen_slug"`
	GroupID       string   `json:"group_id"`
	DirectoryETag string   `json:"directory_etag"`
	Members       []Member `json:"members"`
}

// DirectoryCache maintains a thread-safe, live-updated map of active Hogman pen members
// sourced strictly from Hogman daemon's local `api.sock`.
type DirectoryCache struct {
	apiSocket string
	client    *http.Client

	mu        sync.RWMutex
	byPen     map[string]map[string]Member // pen -> peer_id(lower) -> Member
	etags     map[string]string
	onRevoked func(pen string, removedPeerIDs []string)
}

// NewDirectoryCache constructs a DirectoryCache backed by Hogman's local Unix socket `api.sock`.
func NewDirectoryCache(apiSocket string, onRevoked func(pen string, removedPeerIDs []string)) *DirectoryCache {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", apiSocket)
		},
		DisableCompression: true,
	}
	return &DirectoryCache{
		apiSocket: apiSocket,
		client: &http.Client{
			Transport: tr,
			Timeout:   5 * time.Second,
		},
		byPen:     make(map[string]map[string]Member),
		etags:     make(map[string]string),
		onRevoked: onRevoked,
	}
}

// Lookup returns the active Member record for a verified 64-hex peer_id in `pen`.
func (dc *DirectoryCache) Lookup(pen, peerID string) (Member, bool) {
	p := strings.ToLower(strings.TrimSpace(peerID))
	if !hex64Re.MatchString(p) {
		return Member{}, false
	}
	dc.mu.RLock()
	defer dc.mu.RUnlock()
	m, ok := dc.byPen[pen][p]
	return m, ok
}

// Refresh fetches `GET /v1/pens/{pen}/members` over `api.sock` and atomically swaps the pen snapshot.
func (dc *DirectoryCache) Refresh(ctx context.Context, pen string) error {
	endpoint := "http://localhost/v1/pens/" + url.PathEscape(pen) + "/members"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Host = "localhost"
	resp, err := dc.client.Do(req)
	if err != nil {
		return fmt.Errorf("api.sock GET %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return fmt.Errorf("read /members body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("api.sock /members HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed membersResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return fmt.Errorf("decode /members JSON: %w", err)
	}

	next := make(map[string]Member, len(parsed.Members))
	for _, m := range parsed.Members {
		pid := strings.ToLower(strings.TrimSpace(m.PeerID))
		if !hex64Re.MatchString(pid) {
			continue
		}
		m.PeerID = pid
		next[pid] = m
	}

	var removed []string
	dc.mu.Lock()
	prev := dc.byPen[pen]
	for oldPeer := range prev {
		if _, stillActive := next[oldPeer]; !stillActive {
			removed = append(removed, oldPeer)
		}
	}
	dc.byPen[pen] = next
	dc.etags[pen] = parsed.DirectoryETag
	dc.mu.Unlock()

	if len(removed) > 0 && dc.onRevoked != nil {
		dc.onRevoked(pen, removed)
	}
	return nil
}

// WatchPen subscribes to `GET /v1/events?pen=<pen>` (`Accept: application/x-ndjson`) and refreshes
// the member cache on directory/membership events, with a 30s fallback poll until ctx is canceled.
func (dc *DirectoryCache) WatchPen(ctx context.Context, pen string) {
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := dc.Refresh(ctx, pen); err != nil && ctx.Err() == nil {
					log.Printf("[api.sock] periodic refresh pen=%s error: %v", pen, err)
				}
			}
		}
	}()

	streamClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dctx, "unix", dc.apiSocket)
			},
			DisableCompression: true,
		},
	}

	for {
		if ctx.Err() != nil {
			return
		}
		err := dc.consumeEventStream(ctx, streamClient, pen)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			log.Printf("[api.sock] event stream pen=%s disconnected: %v (reconnecting)", pen, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(1 * time.Second):
		}
		if err := dc.Refresh(ctx, pen); err != nil && ctx.Err() == nil {
			log.Printf("[api.sock] reconnect refresh pen=%s error: %v", pen, err)
		}
	}
}

func (dc *DirectoryCache) consumeEventStream(ctx context.Context, client *http.Client, pen string) error {
	endpoint := "http://localhost/v1/events?pen=" + url.QueryEscape(pen)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Host = "localhost"
	req.Header.Set("Accept", "application/x-ndjson")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		switch ev.Type {
		case "directory_updated", "member_revoked", "pen_revoked":
			if err := dc.Refresh(ctx, pen); err != nil && ctx.Err() == nil {
				log.Printf("[api.sock] event-driven refresh pen=%s (%s) error: %v", pen, ev.Type, err)
			}
		}
	}
	return scanner.Err()
}
