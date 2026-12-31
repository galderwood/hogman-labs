package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Mode controls which non-hard-blocked destination ranges are allowed.
type Mode string

const (
	ModeInternet Mode = "internet"
	ModeLAN      Mode = "lan"
)

// ErrPolicyBlocked indicates the destination violates the egress policy.
var ErrPolicyBlocked = errors.New("destination blocked by egress policy")

// DefaultDeniedPorts are blocked outbound unless explicitly opted in via --allow-port.
// Port 25 (SMTP) is blocked by default to prevent spam relaying over shared/VPN exits.
var defaultDeniedPorts = map[uint16]struct{}{
	25: {},
}

// hardBlockedPrefixes are unconditionally denied in EVERY mode and can never
// be overridden by --mode lan or --allow-cidr.
var hardBlockedPrefixes = mustParsePrefixes(
	// Loopback
	"127.0.0.0/8",
	"::1/128",

	// Unspecified
	"0.0.0.0/8",
	"::/128",

	// Link-local & Cloud IMDS
	"169.254.0.0/16",
	"fe80::/10",
	"fd00:ec2::254/128",
	"100.100.100.200/32",

	// Multicast, broadcast, reserved, deprecated site-local
	"224.0.0.0/4",
	"240.0.0.0/4",
	"ff00::/8",
	"fec0::/10",

	// Special-use, documentation, benchmarking, discard, and IPv4-embedding transition prefixes
	"192.0.0.0/24",
	"192.0.2.0/24",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"2001:db8::/32",
	"64:ff9b::/96",    // NAT64 well-known prefix (can embed 127.0.0.0/8)
	"64:ff9b:1::/48",  // NAT64 local-use prefix
	"2002::/16",       // 6to4 (embeds IPv4)
	"2001::/32",       // Teredo (embeds IPv4)
	"::/96",           // Deprecated IPv4-compatible IPv6 (e.g. ::7f00:1 / ::127.0.0.1)
	"::ffff:0:0:0/96", // SIIT IPv4-translated (e.g. ::ffff:0:7f00:1)
	"100::/64",        // Discard-only (RFC 6666)
	"2001:2::/48",     // Benchmarking (RFC 5180)
)

// lanAllowedPrefixes are allowed in --mode lan (still subject to hardBlockedPrefixes
// and host local interface IP hard blocks first).
var lanAllowedPrefixes = mustParsePrefixes(
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"fc00::/7",
)

// privateNonPublicPrefixes are blocked in --mode internet unless explicitly listed in --allow-cidr.
var privateNonPublicPrefixes = mustParsePrefixes(
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"100.64.0.0/10", // Shared CGNAT / overlay space
	"fc00::/7",      // IPv6 ULA
)

var ipv6GlobalUnicast = netip.MustParsePrefix("2000::/3")

func mustParsePrefixes(raw ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		p := netip.MustParsePrefix(s).Masked()
		out = append(out, p)
	}
	return out
}

// LocalAddrsFunc enumerates all local IP addresses assigned to the exit host.
type LocalAddrsFunc func() ([]netip.Addr, error)

// DefaultLocalAddrs returns all unicast IPs currently configured on host interfaces.
func DefaultLocalAddrs() ([]netip.Addr, error) {
	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ifAddrs))
	for _, a := range ifAddrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, addr.Unmap())
		}
	}
	return out, nil
}

// PolicyConfig configures an egress Policy.
type PolicyConfig struct {
	Mode            Mode
	AllowCIDRs      []netip.Prefix
	AllowPorts      []uint16
	BindIP          netip.Addr   // zero Addr if unbound
	ExtraHardBlocks []netip.Addr // e.g., --bind-ip and --dns-server gateway IP
	LocalAddrsFn    LocalAddrsFunc
	LocalCacheTTL   time.Duration
}

// Policy enforces destination IP/port filtering, host self-IP hard blocks,
// and optional address-family locking.
type Policy struct {
	Mode            Mode
	AllowCIDRs      []netip.Prefix
	AllowPorts      map[uint16]bool
	BindIP          netip.Addr
	extraHardBlocks map[netip.Addr]struct{}

	localAddrsFn  LocalAddrsFunc
	localCacheTTL time.Duration
	localMu       sync.RWMutex
	localAddrs    map[netip.Addr]struct{}
	localUpdated  time.Time
}

// ParseMode validates --mode values fail-closed.
func ParseMode(raw string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(ModeInternet):
		return ModeInternet, nil
	case string(ModeLAN):
		return ModeLAN, nil
	default:
		return "", fmt.Errorf("unsupported --mode %q (want %q or %q)", raw, ModeInternet, ModeLAN)
	}
}

// ParseBindIP validates --bind-ip fail-closed.
func ParseBindIP(raw string) (netip.Addr, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid --bind-ip %q: %w", raw, err)
	}
	if addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("invalid --bind-ip %q: IPv6 zone IDs are not supported", raw)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("invalid --bind-ip %q: must be a non-loopback unicast interface IP", raw)
	}
	return addr, nil
}

// ParseBindInterface validates --bind-interface syntax fail-closed.
func ParseBindInterface(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if len(s) > 32 {
		return "", fmt.Errorf("invalid --bind-interface %q: name too long", raw)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return "", fmt.Errorf("invalid --bind-interface %q: disallowed character %q", raw, c)
		}
	}
	return s, nil
}

// ParseDNSServer validates --dns-server as a strict literal IP:port (no hostnames).
func ParseDNSServer(raw string) (netip.AddrPort, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.AddrPort{}, nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("invalid --dns-server %q: expected literal <ip>:<port> (e.g. 10.2.0.1:53)", raw)
	}
	if ap.Addr().Zone() != "" {
		return netip.AddrPort{}, fmt.Errorf("invalid --dns-server %q: IPv6 zone IDs are not supported", raw)
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("invalid --dns-server %q: port must be 1..65535", raw)
	}
	addr := ap.Addr().Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() {
		return netip.AddrPort{}, fmt.Errorf("invalid --dns-server %q: unspecified/multicast address not allowed", raw)
	}
	return netip.AddrPortFrom(addr, ap.Port()), nil
}

// ParseAllowCIDR validates a single --allow-cidr prefix fail-closed.
func ParseAllowCIDR(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid --allow-cidr %q: %w", raw, err)
	}
	if p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid --allow-cidr %q: IPv6 zone IDs are not supported", raw)
	}
	// Normalize IPv4-mapped IPv6 prefixes (::ffff:a.b.c.d/96+n) into IPv4 prefixes.
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

// ParsePort validates an explicit --allow-port flag (1..65535; port 0 is always denied).
func ParsePort(raw string) (uint16, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid --allow-port %q (must be 1..65535)", raw)
	}
	return uint16(n), nil
}

// NewPolicy constructs and validates an egress Policy.
func NewPolicy(cfg PolicyConfig) (*Policy, error) {
	if cfg.Mode != ModeInternet && cfg.Mode != ModeLAN {
		return nil, fmt.Errorf("invalid mode %q", cfg.Mode)
	}
	bindIP := cfg.BindIP
	if bindIP.IsValid() {
		bindIP = bindIP.Unmap()
	}

	copied := make([]netip.Prefix, len(cfg.AllowCIDRs))
	copy(copied, cfg.AllowCIDRs)

	allowPorts := make(map[uint16]bool, len(cfg.AllowPorts))
	for _, port := range cfg.AllowPorts {
		if port == 0 {
			return nil, errors.New("port 0 cannot be allowed")
		}
		allowPorts[port] = true
	}

	extraHard := make(map[netip.Addr]struct{}, len(cfg.ExtraHardBlocks)+1)
	if bindIP.IsValid() {
		extraHard[bindIP] = struct{}{}
	}
	for _, a := range cfg.ExtraHardBlocks {
		if a.IsValid() {
			extraHard[a.Unmap()] = struct{}{}
		}
	}

	localFn := cfg.LocalAddrsFn
	if localFn == nil {
		localFn = DefaultLocalAddrs
	}
	ttl := cfg.LocalCacheTTL
	if ttl <= 0 {
		ttl = 10 * time.Second
	}

	p := &Policy{
		Mode:            cfg.Mode,
		AllowCIDRs:      copied,
		AllowPorts:      allowPorts,
		BindIP:          bindIP,
		extraHardBlocks: extraHard,
		localAddrsFn:    localFn,
		localCacheTTL:   ttl,
	}
	if err := p.refreshLocalAddrs(); err != nil {
		return nil, fmt.Errorf("enumerating local interface addresses: %w", err)
	}
	return p, nil
}

func (p *Policy) refreshLocalAddrs() error {
	addrs, err := p.localAddrsFn()
	if err != nil {
		return err
	}
	set := make(map[netip.Addr]struct{}, len(addrs))
	for _, a := range addrs {
		if a.IsValid() {
			set[a.Unmap()] = struct{}{}
		}
	}
	p.localMu.Lock()
	p.localAddrs = set
	p.localUpdated = time.Now()
	p.localMu.Unlock()
	return nil
}

func (p *Policy) isHostLocalAddr(addr netip.Addr, forceRefreshOnMiss bool) (bool, error) {
	p.localMu.RLock()
	fresh := p.localAddrs != nil && time.Since(p.localUpdated) < p.localCacheTTL
	if fresh {
		_, hit := p.localAddrs[addr]
		p.localMu.RUnlock()
		if hit || !forceRefreshOnMiss {
			return hit, nil
		}
	} else {
		p.localMu.RUnlock()
	}

	if err := p.refreshLocalAddrs(); err != nil {
		// Fail closed if host interface enumeration fails.
		return true, err
	}
	p.localMu.RLock()
	_, hit := p.localAddrs[addr]
	p.localMu.RUnlock()
	return hit, nil
}

func isPrivateOrNonGlobal(addr netip.Addr) bool {
	for _, priv := range privateNonPublicPrefixes {
		if priv.Contains(addr) {
			return true
		}
	}
	return addr.Is6() && !ipv6GlobalUnicast.Contains(addr)
}

// LookupNetwork returns the address-family-locked network string for net.Resolver.LookupNetIP.
func (p *Policy) LookupNetwork() string {
	if !p.BindIP.IsValid() {
		return "ip"
	}
	if p.BindIP.Is4() {
		return "ip4"
	}
	return "ip6"
}

// CheckPort validates the destination TCP port fail-closed.
func (p *Policy) CheckPort(port uint16) error {
	if port == 0 {
		return fmt.Errorf("%w: port 0 rejected", ErrPolicyBlocked)
	}
	if _, denied := defaultDeniedPorts[port]; denied && !p.AllowPorts[port] {
		return fmt.Errorf("%w: port %d blocked by default (pass --allow-port %d to permit)", ErrPolicyBlocked, port, port)
	}
	return nil
}

// CheckAddr validates an address after unmapping IPv4-in-IPv6.
// Returns the normalized (unmapped) netip.Addr when allowed, or an error wrapping ErrPolicyBlocked.
func (p *Policy) CheckAddr(raw netip.Addr) (netip.Addr, error) {
	if !raw.IsValid() {
		return netip.Addr{}, fmt.Errorf("%w: invalid address", ErrPolicyBlocked)
	}
	if raw.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%w: zoned address rejected", ErrPolicyBlocked)
	}
	addr := raw.Unmap()

	// 1a. Unconditional hard-blocked prefixes: non-overridable in EVERY mode and regardless of --allow-cidr.
	for _, prefix := range hardBlockedPrefixes {
		if prefix.Contains(addr) {
			return netip.Addr{}, fmt.Errorf("%w: hard-blocked prefix", ErrPolicyBlocked)
		}
	}

	// 1b. Unconditional hard block for configured bind IP and VPN DNS/gateway IP.
	if _, blocked := p.extraHardBlocks[addr]; blocked {
		return netip.Addr{}, fmt.Errorf("%w: hard-blocked local/gateway address", ErrPolicyBlocked)
	}

	// 1c. Unconditional hard block for ALL of the exit host's own interface addresses
	// (prevents pivoting via the host's LAN IP to 0.0.0.0-bound local services even in --mode lan).
	// Force a live refresh on cache miss for private/LAN destinations so a newly assigned
	// DHCP LAN IP cannot slip through the TTL window.
	isLocal, err := p.isHostLocalAddr(addr, isPrivateOrNonGlobal(addr))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w: failed to verify host interface addresses", ErrPolicyBlocked)
	}
	if isLocal {
		return netip.Addr{}, fmt.Errorf("%w: exit host own interface address", ErrPolicyBlocked)
	}

	// 2. Address-family lock when --bind-ip is set (prevents IPv6 leaks around IPv4 VPNs and vice versa).
	if p.BindIP.IsValid() {
		if p.BindIP.Is4() && !addr.Is4() {
			return netip.Addr{}, fmt.Errorf("%w: IPv6 destination disallowed under IPv4 --bind-ip", ErrPolicyBlocked)
		}
		if p.BindIP.Is6() && !addr.Is6() {
			return netip.Addr{}, fmt.Errorf("%w: IPv4 destination disallowed under IPv6 --bind-ip", ErrPolicyBlocked)
		}
	}

	// 3. Explicit operator --allow-cidr entries (still strictly subordinate to steps 1 & 2).
	for _, allowed := range p.AllowCIDRs {
		if allowed.Contains(addr) {
			return addr, nil
		}
	}

	// 4. --mode lan allows RFC 1918 and IPv6 ULA (hard blocks and host own IPs already denied above).
	if p.Mode == ModeLAN {
		for _, lan := range lanAllowedPrefixes {
			if lan.Contains(addr) {
				return addr, nil
			}
		}
	}

	// 5. Public globally routable destinations.
	for _, priv := range privateNonPublicPrefixes {
		if priv.Contains(addr) {
			return netip.Addr{}, fmt.Errorf("%w: private destination disallowed in %s mode", ErrPolicyBlocked, p.Mode)
		}
	}
	if addr.Is6() && !ipv6GlobalUnicast.Contains(addr) {
		return netip.Addr{}, fmt.Errorf("%w: non-global IPv6 destination disallowed", ErrPolicyBlocked)
	}
	return addr, nil
}
