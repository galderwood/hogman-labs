package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

type RuleKind int

const (
	RuleHandle RuleKind = iota + 1
	RuleHandleDevice
	RuleMemberID
	RulePeerID
)

type AllowRule struct {
	Raw      string
	Kind     RuleKind
	Handle   string
	Device   string
	MemberID string
	PeerID   string
}

type Config struct {
	Socket               string
	PeerIdentityKey      string
	HostKey              string
	AuditLog             string
	MemberPins           string
	AllowedGroupIDs      map[string]struct{}
	ExpectedService      string
	Allowed              []AllowRule
	AllowLoopbackForward bool
	MaxPendingHandshakes int
	MaxConns             int
	MaxConnsPerPeer      int
	MaxSessions          int
	MaxForwardsPerConn   int
}

var (
	ErrUnauthorized      = errors.New("peer not authorized")
	ErrMemberPinMismatch = errors.New("handle member_id pin mismatch (possible handle reuse)")
)

func expandUserHomePath(raw, homeDir string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty path")
	}
	if s == "~" {
		return homeDir, nil
	}
	if strings.HasPrefix(s, "~/") {
		return filepath.Join(homeDir, s[2:]), nil
	}
	if strings.HasPrefix(s, "~") {
		return "", fmt.Errorf("refusing unsupported ~user path %q", raw)
	}
	return s, nil
}

// ParseAllowRule parses a single fail-closed hogman-ssh allowlist entry.
// Supported forms: @alice, @alice/workstation, member:<32-hex>, peer:<64-hex>.
func ParseAllowRule(raw string) (AllowRule, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return AllowRule{}, fmt.Errorf("invalid allow entry %q (empty or surrounding whitespace)", raw)
	}
	lower := strings.ToLower(raw)
	if lower == "all" || strings.Contains(raw, "*") {
		return AllowRule{}, fmt.Errorf("refusing wildcard/all allow entry %q (explicit users/devices required)", raw)
	}
	if strings.HasPrefix(raw, "peer:") {
		hexID := raw[len("peer:"):]
		if !reHex64.MatchString(hexID) {
			return AllowRule{}, fmt.Errorf("invalid peer rule %q (expected 64 lowercase hex)", raw)
		}
		return AllowRule{Raw: raw, Kind: RulePeerID, PeerID: hexID}, nil
	}
	if strings.HasPrefix(raw, "member:") {
		hexID := raw[len("member:"):]
		if !reHex32.MatchString(hexID) {
			return AllowRule{}, fmt.Errorf("invalid member rule %q (expected 32 lowercase hex)", raw)
		}
		return AllowRule{Raw: raw, Kind: RuleMemberID, MemberID: hexID}, nil
	}
	if strings.HasPrefix(raw, "@") {
		rest := raw[1:]
		if idx := strings.IndexByte(rest, '/'); idx >= 0 {
			handle := rest[:idx]
			device := rest[idx+1:]
			if strings.ContainsRune(device, '/') {
				return AllowRule{}, fmt.Errorf("invalid @handle/device rule %q", raw)
			}
			if !reHandle.MatchString(handle) || !isValidDeviceName(device) {
				return AllowRule{}, fmt.Errorf("invalid @handle/device rule %q", raw)
			}
			return AllowRule{Raw: raw, Kind: RuleHandleDevice, Handle: handle, Device: device}, nil
		}
		if !reHandle.MatchString(rest) {
			return AllowRule{}, fmt.Errorf("invalid @handle rule %q", raw)
		}
		return AllowRule{Raw: raw, Kind: RuleHandle, Handle: rest}, nil
	}
	return AllowRule{}, fmt.Errorf("invalid allow entry %q (expected @handle, @handle/device, member:<32-hex>, or peer:<64-hex>)", raw)
}

// ParseConfigBytes parses and validates a hogman-ssh config.toml payload.
func ParseConfigBytes(data []byte, homeDir string) (*Config, error) {
	kv, err := parseFlatTOML(data)
	if err != nil {
		return nil, err
	}

	known := map[string]bool{
		"socket":                 true,
		"peer_identity_key":      true,
		"host_key":               true,
		"audit_log":              true,
		"member_pins":            true,
		"allowed_group_ids":      true,
		"expected_service":       true,
		"allowed":                true,
		"allow_loopback_forward": true,
		"max_pending_handshakes": true,
		"max_conns":              true,
		"max_conns_per_peer":     true,
		"max_sessions":           true,
		"max_forwards_per_conn":  true,
	}
	for k := range kv {
		if !known[k] {
			return nil, fmt.Errorf("unknown config key %q", k)
		}
	}

	getStr := func(k, def string) (string, error) {
		v, ok := kv[k]
		if !ok {
			return def, nil
		}
		s, ok := v.(string)
		if !ok {
			return "", fmt.Errorf("config key %q must be a string", k)
		}
		return s, nil
	}
	getBool := func(k string, def bool) (bool, error) {
		v, ok := kv[k]
		if !ok {
			return def, nil
		}
		b, ok := v.(bool)
		if !ok {
			return false, fmt.Errorf("config key %q must be a boolean", k)
		}
		return b, nil
	}
	getInt := func(k string, def, minV, maxV int) (int, error) {
		v, ok := kv[k]
		if !ok {
			return def, nil
		}
		n, ok := v.(int)
		if !ok {
			return 0, fmt.Errorf("config key %q must be an integer", k)
		}
		if n < minV || n > maxV {
			return 0, fmt.Errorf("config key %q=%d out of range [%d..%d]", k, n, minV, maxV)
		}
		return n, nil
	}
	getStrList := func(k string) ([]string, error) {
		v, ok := kv[k]
		if !ok {
			return nil, nil
		}
		sl, ok := v.([]string)
		if !ok {
			return nil, fmt.Errorf("config key %q must be a list of strings", k)
		}
		return sl, nil
	}

	rawSock, err := getStr("socket", filepath.Join(homeDir, ".hogman-ssh", "run", "hogman-ssh.sock"))
	if err != nil {
		return nil, err
	}
	sockExp, err := expandUserHomePath(rawSock, homeDir)
	if err != nil {
		return nil, fmt.Errorf("socket: %w", err)
	}
	sockPath, err := validateUnixSocketPath(sockExp)
	if err != nil {
		return nil, err
	}

	rawKey, err := getStr("peer_identity_key", filepath.Join(homeDir, ".hogman-ssh", "run", "peer_identity.key"))
	if err != nil {
		return nil, err
	}
	keyExp, err := expandUserHomePath(rawKey, homeDir)
	if err != nil {
		return nil, fmt.Errorf("peer_identity_key: %w", err)
	}
	keyPath, err := validateCleanAbsPath("peer_identity_key", keyExp)
	if err != nil {
		return nil, err
	}

	rawHostKey, err := getStr("host_key", filepath.Join(homeDir, ".hogman-ssh", "host_ed25519_key"))
	if err != nil {
		return nil, err
	}
	hostKeyExp, err := expandUserHomePath(rawHostKey, homeDir)
	if err != nil {
		return nil, fmt.Errorf("host_key: %w", err)
	}
	hostKeyPath, err := validateCleanAbsPath("host_key", hostKeyExp)
	if err != nil {
		return nil, err
	}

	rawAudit, err := getStr("audit_log", filepath.Join(homeDir, ".hogman-ssh", "audit.log"))
	if err != nil {
		return nil, err
	}
	auditExp, err := expandUserHomePath(rawAudit, homeDir)
	if err != nil {
		return nil, fmt.Errorf("audit_log: %w", err)
	}
	auditPath, err := validateCleanAbsPath("audit_log", auditExp)
	if err != nil {
		return nil, err
	}

	rawPins, err := getStr("member_pins", filepath.Join(homeDir, ".hogman-ssh", "member_pins.json"))
	if err != nil {
		return nil, err
	}
	pinsExp, err := expandUserHomePath(rawPins, homeDir)
	if err != nil {
		return nil, fmt.Errorf("member_pins: %w", err)
	}
	pinsPath, err := validateCleanAbsPath("member_pins", pinsExp)
	if err != nil {
		return nil, err
	}

	groupList, err := getStrList("allowed_group_ids")
	if err != nil {
		return nil, err
	}
	if len(groupList) == 0 {
		return nil, errors.New("allowed_group_ids must contain at least one 64-hex pen group_id")
	}
	groupSet := make(map[string]struct{}, len(groupList))
	for _, g := range groupList {
		if !reHex64.MatchString(g) {
			return nil, fmt.Errorf("invalid group_id %q in allowed_group_ids (expected 64 lowercase hex)", g)
		}
		groupSet[g] = struct{}{}
	}

	expSvc, err := getStr("expected_service", "")
	if err != nil {
		return nil, err
	}
	if expSvc != "" && !isValidSlug(expSvc) {
		return nil, fmt.Errorf("invalid expected_service %q", expSvc)
	}

	rawAllowed, err := getStrList("allowed")
	if err != nil {
		return nil, err
	}
	if len(rawAllowed) == 0 {
		return nil, errors.New("allowed must contain at least one explicit user/device rule (fail closed)")
	}
	rules := make([]AllowRule, 0, len(rawAllowed))
	for _, entry := range rawAllowed {
		r, err := ParseAllowRule(entry)
		if err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}

	allowLoop, err := getBool("allow_loopback_forward", true)
	if err != nil {
		return nil, err
	}
	maxPending, err := getInt("max_pending_handshakes", 32, 1, 512)
	if err != nil {
		return nil, err
	}
	maxConns, err := getInt("max_conns", 16, 1, 256)
	if err != nil {
		return nil, err
	}
	maxPerPeer, err := getInt("max_conns_per_peer", 4, 1, 64)
	if err != nil {
		return nil, err
	}
	maxSessions, err := getInt("max_sessions", 32, 1, 512)
	if err != nil {
		return nil, err
	}
	maxForwards, err := getInt("max_forwards_per_conn", 64, 1, 512)
	if err != nil {
		return nil, err
	}

	return &Config{
		Socket:               sockPath,
		PeerIdentityKey:      keyPath,
		HostKey:              hostKeyPath,
		AuditLog:             auditPath,
		MemberPins:           pinsPath,
		AllowedGroupIDs:      groupSet,
		ExpectedService:      expSvc,
		Allowed:              rules,
		AllowLoopbackForward: allowLoop,
		MaxPendingHandshakes: maxPending,
		MaxConns:             maxConns,
		MaxConnsPerPeer:      maxPerPeer,
		MaxSessions:          maxSessions,
		MaxForwardsPerConn:   maxForwards,
	}, nil
}

// Authorize checks a verified PeerIdentity against group scope, expected_service,
// explicit allow rules, and handle->member_id TOFU pinning.
func (c *Config) Authorize(id PeerIdentity, pins *MemberPinStore) (string, error) {
	if _, ok := c.AllowedGroupIDs[id.GroupID]; !ok {
		return "", fmt.Errorf("%w: group_id %s not in allowed_group_ids", ErrUnauthorized, id.GroupID)
	}
	if c.ExpectedService != "" && id.Service != c.ExpectedService {
		return "", fmt.Errorf("%w: service %q does not match expected_service %q", ErrUnauthorized, id.Service, c.ExpectedService)
	}

	// Evaluate explicit cryptographic peer:/member: rules first, then @handle/@handle/device rules.
	for _, r := range c.Allowed {
		if r.Kind == RulePeerID && r.PeerID == id.PeerID {
			return r.Raw, nil
		}
	}
	for _, r := range c.Allowed {
		if r.Kind == RuleMemberID && id.MemberID != nil && *id.MemberID == r.MemberID {
			return r.Raw, nil
		}
	}

	// Handle-based rules fail closed whenever handle or member_id is null (Phase-A / post-RotateOwner).
	if id.Handle == nil || id.MemberID == nil {
		return "", fmt.Errorf("%w: no peer/member rule matched and handle/member_id is null", ErrUnauthorized)
	}

	var matchedHandleRule string
	for _, r := range c.Allowed {
		switch r.Kind {
		case RuleHandle:
			if *id.Handle == r.Handle {
				matchedHandleRule = r.Raw
			}
		case RuleHandleDevice:
			if *id.Handle == r.Handle && id.Device != nil && *id.Device == r.Device {
				matchedHandleRule = r.Raw
			}
		}
		if matchedHandleRule != "" {
			break
		}
	}
	if matchedHandleRule == "" {
		return "", fmt.Errorf("%w: @%s not in allowed list", ErrUnauthorized, *id.Handle)
	}

	if pins != nil {
		if err := pins.VerifyOrPin(id.GroupID, *id.Handle, *id.MemberID); err != nil {
			return "", err
		}
	}
	return matchedHandleRule, nil
}

// MemberPinStore persists (group_id, handle) -> member_id TOFU pins in a 0600 JSON file
// to prevent handle-reuse takeover while keeping new devices under the same member working seamlessly.
type MemberPinStore struct {
	mu   sync.Mutex
	path string
	pins map[string]string // "<group_id>:@<handle>" -> "<32-hex member_id>"
}

func NewMemberPinStore(path string) (*MemberPinStore, error) {
	s := &MemberPinStore{
		path: path,
		pins: make(map[string]string),
	}
	data, err := openPrivateFileNoFollow(path, 1<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("load member pins %q: %w", path, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return s, nil
	}
	if err := json.Unmarshal(data, &s.pins); err != nil {
		return nil, fmt.Errorf("parse member pins %q: %w", path, err)
	}
	for k, v := range s.pins {
		if !reHex32.MatchString(v) {
			return nil, fmt.Errorf("invalid pinned member_id %q for %q", v, k)
		}
	}
	return s, nil
}

func (s *MemberPinStore) VerifyOrPin(groupID, handle, memberID string) error {
	if !reHex64.MatchString(groupID) || !reHandle.MatchString(handle) || !reHex32.MatchString(memberID) {
		return errors.New("invalid member pin arguments")
	}
	key := groupID + ":@" + handle

	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, ok := s.pins[key]; ok {
		if existing != memberID {
			return fmt.Errorf("%w: @%s in group %s pinned to member %s, got %s", ErrMemberPinMismatch, handle, groupID[:8], existing[:8], memberID[:8])
		}
		return nil
	}

	s.pins[key] = memberID
	raw, err := json.MarshalIndent(s.pins, "", "  ")
	if err != nil {
		delete(s.pins, key)
		return err
	}
	raw = append(raw, '\n')
	if err := writeAtomicFile0600(s.path, raw, false); err != nil {
		delete(s.pins, key)
		return fmt.Errorf("persist member pin: %w", err)
	}
	return nil
}

// parseFlatTOML parses a strict flat TOML file (key = string | int | bool | string[]).
// Rejects tables/sections, duplicate keys, and invalid syntax.
func parseFlatTOML(data []byte) (map[string]any, error) {
	s := string(data)
	s = strings.TrimPrefix(s, "\uFEFF")
	out := make(map[string]any)

	i := 0
	n := len(s)
	lineNo := 1

	skipWSAndComments := func() {
		for i < n {
			c := s[i]
			if c == ' ' || c == '\t' || c == '\r' {
				i++
			} else if c == '\n' {
				i++
				lineNo++
			} else if c == '#' {
				for i < n && s[i] != '\n' {
					i++
				}
			} else {
				break
			}
		}
	}

	skipInlineWS := func() {
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
	}

	parseString := func() (string, error) {
		quote := s[i]
		i++
		if quote == '\'' {
			start := i
			for i < n && s[i] != '\'' {
				if s[i] == '\n' || s[i] == '\r' {
					return "", fmt.Errorf("line %d: unterminated literal string", lineNo)
				}
				i++
			}
			if i >= n {
				return "", fmt.Errorf("line %d: unterminated literal string", lineNo)
			}
			val := s[start:i]
			i++
			return val, nil
		}
		// Double-quoted basic string
		var b strings.Builder
		for i < n {
			c := s[i]
			if c == '"' {
				i++
				return b.String(), nil
			}
			if c == '\n' || c == '\r' {
				return "", fmt.Errorf("line %d: unterminated string", lineNo)
			}
			if c == '\\' {
				i++
				if i >= n {
					return "", fmt.Errorf("line %d: incomplete escape", lineNo)
				}
				switch s[i] {
				case '"':
					b.WriteByte('"')
				case '\\':
					b.WriteByte('\\')
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				default:
					return "", fmt.Errorf("line %d: unsupported escape \\%c", lineNo, s[i])
				}
				i++
				continue
			}
			b.WriteByte(c)
			i++
		}
		return "", fmt.Errorf("line %d: unterminated string", lineNo)
	}

	parseStringArray := func() ([]string, error) {
		i++ // consume '['
		arr := make([]string, 0)
		for {
			skipWSAndComments()
			if i >= n {
				return nil, fmt.Errorf("line %d: unterminated array", lineNo)
			}
			if s[i] == ']' {
				i++
				return arr, nil
			}
			if s[i] != '"' && s[i] != '\'' {
				return nil, fmt.Errorf("line %d: array elements must be strings", lineNo)
			}
			elem, err := parseString()
			if err != nil {
				return nil, err
			}
			arr = append(arr, elem)
			skipWSAndComments()
			if i >= n {
				return nil, fmt.Errorf("line %d: unterminated array", lineNo)
			}
			if s[i] == ',' {
				i++
				continue
			}
			if s[i] == ']' {
				i++
				return arr, nil
			}
			return nil, fmt.Errorf("line %d: expected ',' or ']' in array", lineNo)
		}
	}

	for {
		skipWSAndComments()
		if i >= n {
			break
		}
		if s[i] == '[' {
			return nil, fmt.Errorf("line %d: TOML sections/tables are not supported in hogman-ssh config", lineNo)
		}
		kStart := i
		for i < n && ((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '_' || s[i] == '-') {
			i++
		}
		key := s[kStart:i]
		if key == "" {
			return nil, fmt.Errorf("line %d: expected config key", lineNo)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("line %d: duplicate config key %q", lineNo, key)
		}
		skipInlineWS()
		if i >= n || s[i] != '=' {
			return nil, fmt.Errorf("line %d: expected '=' after key %q", lineNo, key)
		}
		i++
		skipInlineWS()
		if i >= n {
			return nil, fmt.Errorf("line %d: missing value for key %q", lineNo, key)
		}

		var val any
		var err error
		switch s[i] {
		case '"', '\'':
			val, err = parseString()
		case '[':
			val, err = parseStringArray()
		default:
			vStart := i
			for i < n && s[i] != '\n' && s[i] != '\r' && s[i] != '#' && s[i] != ' ' && s[i] != '\t' {
				i++
			}
			raw := s[vStart:i]
			switch raw {
			case "true":
				val = true
			case "false":
				val = false
			default:
				iv, convErr := strconv.Atoi(raw)
				if convErr != nil {
					return nil, fmt.Errorf("line %d: invalid value %q for key %q", lineNo, raw, key)
				}
				val = iv
			}
		}
		if err != nil {
			return nil, err
		}
		out[key] = val

		skipInlineWS()
		if i < n && s[i] == '#' {
			for i < n && s[i] != '\n' {
				i++
			}
		}
		if i < n {
			if s[i] == '\r' {
				i++
			}
			if i < n && s[i] != '\n' {
				return nil, fmt.Errorf("line %d: unexpected trailing token after value for %q", lineNo, key)
			}
			if i < n && s[i] == '\n' {
				i++
				lineNo++
			}
		}
	}
	return out, nil
}
