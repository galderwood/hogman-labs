package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sync"
	"time"
	"unicode"
)

const (
	PreambleMagic           = "HGPI\x01"
	PreambleHeaderLen       = 7 // 5-byte magic + 2-byte big-endian payload length
	MaxPreamblePayloadBytes = 4096
	PreambleTagLen          = 32
	PreambleReadTimeout     = 2 * time.Second
	DefaultMaxClockSkew     = 30 * time.Second
	DefaultNonceRetention   = 70 * time.Second // strictly > 2 * DefaultMaxClockSkew
	DefaultNoncePostTSGrace = 35 * time.Second // strictly > DefaultMaxClockSkew
	DefaultMaxNonceEntries  = 8192
)

var (
	reHex64  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reHex32  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	reSlug   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$`)
	reHandle = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// PeerIdentity represents the verified HGPI\x01 preamble payload emitted by hogman-daemon.
type PeerIdentity struct {
	V        int     `json:"v"`
	GroupID  string  `json:"group_id"`
	Pen      string  `json:"pen"`
	Service  string  `json:"service"`
	PeerID   string  `json:"peer_id"`
	MemberID *string `json:"member_id"`
	Handle   *string `json:"handle"`
	Device   *string `json:"device"`
	TS       int64   `json:"ts"`
	Nonce    string  `json:"nonce"`
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", fmt.Errorf("crypto/rand: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func isValidSlug(s string) bool {
	return reSlug.MatchString(s)
}

func isValidDeviceName(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	hasVisible := false
	for _, r := range s {
		if r == '/' || r == '@' || r == '\x00' || unicode.IsControl(r) {
			return false
		}
		if !unicode.IsSpace(r) {
			hasVisible = true
		}
	}
	return hasVisible
}

// EncodePreamble encodes and HMAC-SHA256 signs a PeerIdentity into HGPI\x01 wire format.
func EncodePreamble(id PeerIdentity, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("HMAC key must be 32 bytes (got %d)", len(key))
	}
	payload, err := json.Marshal(id)
	if err != nil {
		return nil, fmt.Errorf("marshal preamble: %w", err)
	}
	if len(payload) == 0 || len(payload) > MaxPreamblePayloadBytes {
		return nil, fmt.Errorf("preamble payload size out of range: %d", len(payload))
	}
	out := make([]byte, PreambleHeaderLen+len(payload)+PreambleTagLen)
	copy(out[:5], PreambleMagic)
	binary.BigEndian.PutUint16(out[5:7], uint16(len(payload)))
	copy(out[7:7+len(payload)], payload)

	mac := hmac.New(sha256.New, key)
	mac.Write(out[:7+len(payload)])
	copy(out[7+len(payload):], mac.Sum(nil))
	return out, nil
}

// NonceCache enforces bounded, fail-closed replay detection across verified preambles.
type NonceCache struct {
	mu          sync.Mutex
	maxEntries  int
	maxSkew     time.Duration
	retention   time.Duration
	postTSGrace time.Duration
	entries     map[string]int64 // cacheKey -> expireUnixSec
}

func NewNonceCache(maxEntries int) *NonceCache {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxNonceEntries
	}
	return &NonceCache{
		maxEntries:  maxEntries,
		maxSkew:     DefaultMaxClockSkew,
		retention:   DefaultNonceRetention,
		postTSGrace: DefaultNoncePostTSGrace,
		entries:     make(map[string]int64),
	}
}

// CheckAndRecord checks timestamp skew and records the verified nonce.
// Must ONLY be called after HMAC verification succeeds.
func (c *NonceCache) CheckAndRecord(groupID, nonce string, ts int64, now time.Time) error {
	nowSec := now.Unix()
	maxSkewSec := int64(c.maxSkew / time.Second)
	diff := nowSec - ts
	if diff < 0 {
		diff = -diff
	}
	if diff > maxSkewSec {
		return fmt.Errorf("preamble timestamp skew too large (ts=%d, now=%d, max_skew=%ds)", ts, nowSec, maxSkewSec)
	}

	expireBySeen := nowSec + int64(c.retention/time.Second)
	expireByTS := ts + int64(c.postTSGrace/time.Second)
	expireAt := expireBySeen
	if expireByTS > expireAt {
		expireAt = expireByTS
	}

	key := groupID + ":" + nonce

	c.mu.Lock()
	defer c.mu.Unlock()

	if exp, exists := c.entries[key]; exists && exp >= nowSec {
		return errors.New("replayed preamble nonce")
	}

	if len(c.entries) >= c.maxEntries {
		for k, exp := range c.entries {
			if exp < nowSec {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.maxEntries {
			return errors.New("nonce replay cache full (fail closed)")
		}
	}

	c.entries[key] = expireAt
	return nil
}

// ReadAndVerifyPreamble reads a single HGPI\x01 preamble from conn, verifies HMAC-SHA256
// BEFORE parsing JSON, validates all fields strictly, and checks timestamp/nonce replay.
func ReadAndVerifyPreamble(conn net.Conn, keyPath string, cache *NonceCache, nowFn func() time.Time) (PeerIdentity, error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	if err := conn.SetReadDeadline(nowFn().Add(PreambleReadTimeout)); err != nil {
		return PeerIdentity{}, fmt.Errorf("set preamble read deadline: %w", err)
	}

	var header [PreambleHeaderLen]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return PeerIdentity{}, fmt.Errorf("read preamble header: %w", err)
	}
	if string(header[:5]) != PreambleMagic {
		return PeerIdentity{}, errors.New("invalid preamble magic or version")
	}
	payloadLen := int(binary.BigEndian.Uint16(header[5:7]))
	if payloadLen < 1 || payloadLen > MaxPreamblePayloadBytes {
		return PeerIdentity{}, fmt.Errorf("invalid preamble payload length %d", payloadLen)
	}

	buf := make([]byte, payloadLen+PreambleTagLen)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return PeerIdentity{}, fmt.Errorf("read preamble payload/tag: %w", err)
	}
	payload := buf[:payloadLen]
	tag := buf[payloadLen:]

	// Re-open and validate the per-listener 0600 32-byte HMAC key on every accept.
	key, err := readPeerIdentityKey(keyPath)
	if err != nil {
		return PeerIdentity{}, fmt.Errorf("load peer_identity_key: %w", err)
	}

	// Authenticate-then-Parse: verify HMAC before touching JSON.
	mac := hmac.New(sha256.New, key)
	mac.Write(header[:])
	mac.Write(payload)
	expectedTag := mac.Sum(nil)
	if !hmac.Equal(tag, expectedTag) {
		return PeerIdentity{}, errors.New("invalid preamble HMAC")
	}

	id, err := parseStrictPreambleJSON(payload)
	if err != nil {
		return PeerIdentity{}, err
	}
	if err := validatePeerIdentity(id); err != nil {
		return PeerIdentity{}, err
	}
	if cache != nil {
		if err := cache.CheckAndRecord(id.GroupID, id.Nonce, id.TS, nowFn()); err != nil {
			return PeerIdentity{}, err
		}
	}
	return id, nil
}

// parseStrictPreambleJSON decodes exactly one JSON object with exact lowercase field names,
// rejecting unknown keys, case-folded keys, duplicate keys, and trailing data.
func parseStrictPreambleJSON(payload []byte) (PeerIdentity, error) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return PeerIdentity{}, fmt.Errorf("decode preamble start: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return PeerIdentity{}, errors.New("preamble payload must be a JSON object")
	}

	seen := make(map[string]bool, 10)
	var id PeerIdentity

	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return PeerIdentity{}, fmt.Errorf("decode preamble key: %w", err)
		}
		k, ok := kTok.(string)
		if !ok {
			return PeerIdentity{}, errors.New("preamble key must be a string")
		}
		if seen[k] {
			return PeerIdentity{}, fmt.Errorf("duplicate preamble key %q", k)
		}
		seen[k] = true

		switch k {
		case "v":
			n, err := decodeExactInt64(dec, k)
			if err != nil {
				return PeerIdentity{}, err
			}
			id.V = int(n)
		case "ts":
			n, err := decodeExactInt64(dec, k)
			if err != nil {
				return PeerIdentity{}, err
			}
			id.TS = n
		case "group_id":
			s, err := decodeReqString(dec, k)
			if err != nil {
				return PeerIdentity{}, err
			}
			id.GroupID = s
		case "pen":
			s, err := decodeReqString(dec, k)
			if err != nil {
				return PeerIdentity{}, err
			}
			id.Pen = s
		case "service":
			s, err := decodeReqString(dec, k)
			if err != nil {
				return PeerIdentity{}, err
			}
			id.Service = s
		case "peer_id":
			s, err := decodeReqString(dec, k)
			if err != nil {
				return PeerIdentity{}, err
			}
			id.PeerID = s
		case "nonce":
			s, err := decodeReqString(dec, k)
			if err != nil {
				return PeerIdentity{}, err
			}
			id.Nonce = s
		case "member_id":
			sp, err := decodeOptString(dec, k)
			if err != nil {
				return PeerIdentity{}, err
			}
			id.MemberID = sp
		case "handle":
			sp, err := decodeOptString(dec, k)
			if err != nil {
				return PeerIdentity{}, err
			}
			id.Handle = sp
		case "device":
			sp, err := decodeOptString(dec, k)
			if err != nil {
				return PeerIdentity{}, err
			}
			id.Device = sp
		default:
			return PeerIdentity{}, fmt.Errorf("unknown preamble key %q", k)
		}
	}

	endTok, err := dec.Token()
	if err != nil {
		return PeerIdentity{}, fmt.Errorf("decode preamble end: %w", err)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return PeerIdentity{}, errors.New("expected end of preamble JSON object")
	}
	if extraTok, err := dec.Token(); err != io.EOF {
		return PeerIdentity{}, fmt.Errorf("unexpected trailing JSON token %v (%v)", extraTok, err)
	}
	for _, req := range []string{"v", "group_id", "pen", "service", "peer_id", "ts", "nonce"} {
		if !seen[req] {
			return PeerIdentity{}, fmt.Errorf("missing required preamble key %q", req)
		}
	}
	return id, nil
}

func decodeExactInt64(dec *json.Decoder, field string) (int64, error) {
	tok, err := dec.Token()
	if err != nil {
		return 0, fmt.Errorf("decode %q: %w", field, err)
	}
	num, ok := tok.(json.Number)
	if !ok {
		return 0, fmt.Errorf("field %q must be an integer", field)
	}
	v, err := num.Int64()
	if err != nil {
		return 0, fmt.Errorf("field %q invalid integer: %w", field, err)
	}
	return v, nil
}

func decodeReqString(dec *json.Decoder, field string) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", fmt.Errorf("decode %q: %w", field, err)
	}
	s, ok := tok.(string)
	if !ok {
		return "", fmt.Errorf("field %q must be a string", field)
	}
	return s, nil
}

func decodeOptString(dec *json.Decoder, field string) (*string, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("decode %q: %w", field, err)
	}
	if tok == nil {
		return nil, nil
	}
	s, ok := tok.(string)
	if !ok {
		return nil, fmt.Errorf("field %q must be a string or null", field)
	}
	return &s, nil
}

func validatePeerIdentity(id PeerIdentity) error {
	if id.V != 1 {
		return fmt.Errorf("unsupported preamble version %d", id.V)
	}
	if id.TS <= 0 {
		return errors.New("preamble ts must be positive")
	}
	if !reHex64.MatchString(id.GroupID) {
		return errors.New("invalid preamble group_id")
	}
	if !reHex64.MatchString(id.PeerID) {
		return errors.New("invalid preamble peer_id")
	}
	if !reHex32.MatchString(id.Nonce) {
		return errors.New("invalid preamble nonce")
	}
	if !isValidSlug(id.Pen) {
		return fmt.Errorf("invalid preamble pen %q", id.Pen)
	}
	if !isValidSlug(id.Service) {
		return fmt.Errorf("invalid preamble service %q", id.Service)
	}
	if id.MemberID != nil && !reHex32.MatchString(*id.MemberID) {
		return errors.New("invalid preamble member_id")
	}
	if id.Handle != nil && !reHandle.MatchString(*id.Handle) {
		return fmt.Errorf("invalid preamble handle %q", *id.Handle)
	}
	if id.Device != nil && !isValidDeviceName(*id.Device) {
		return fmt.Errorf("invalid preamble device %q", *id.Device)
	}
	return nil
}
