package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Resolver abstracts DNS resolution for offline testing.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// BoundInterface identifies an active UP host network interface used to pin outbound sockets.
type BoundInterface struct {
	Name  string
	Index int
	HasV4 bool
	HasV6 bool
}

// ResolveInterfaceFunc resolves and verifies that the target egress interface is UP
// (and holds bindIP when set). Fails closed if the interface is missing or down.
type ResolveInterfaceFunc func(ifaceName string, bindIP netip.Addr) (BoundInterface, error)

// RawDialFunc dials a validated TCP endpoint (network is "tcp4" or "tcp6",
// address is a validated netip.AddrPort string — NEVER a domain name).
type RawDialFunc func(ctx context.Context, network, addr string, bindIP netip.Addr, boundIface *BoundInterface) (net.Conn, error)

// ErrHostUnreachable signals DNS resolution yielded no usable addresses.
var ErrHostUnreachable = errors.New("host unreachable")

// ErrBindInterfaceDown signals the required VPN/egress interface is missing or down.
var ErrBindInterfaceDown = errors.New("bound egress interface is down or missing")

const maxCandidateIPs = 8

// SafeDialer validates every destination IP and port against Policy before dialing,
// pins outbound TCP and DNS sockets to the configured egress interface/IP fail-closed,
// and dials ONLY validated IP literals directly (never re-resolving hostnames).
type SafeDialer struct {
	Policy        *Policy
	BindInterface string         // optional explicit interface name (e.g. "utun5" / "wg0")
	DNSServer     netip.AddrPort // optional pinned DNS server (required for domain requests when bound)
	Resolver      Resolver       // optional override for tests; nil builds pinned or default resolver
	ResolveIface  ResolveInterfaceFunc
	DialTimeout   time.Duration
	RawDial       RawDialFunc // nil uses default net.Dialer with interface/IP pinning
}

// IsBound returns true when either --bind-interface or --bind-ip is configured.
func (d *SafeDialer) IsBound() bool {
	return d.BindInterface != "" || d.Policy.BindIP.IsValid()
}

// DefaultResolveInterface finds and verifies an active UP interface for pinning.
//   - If ifaceName is set: requires that interface to exist, be FlagUp, and (if bindIP is set) hold bindIP.
//   - Else if bindIP is set: finds the active FlagUp interface currently holding bindIP
//     (handles macOS utunN renumbering across reboots while still failing closed if VPN drops).
func DefaultResolveInterface(ifaceName string, bindIP netip.Addr) (BoundInterface, error) {
	if ifaceName != "" {
		iface, err := net.InterfaceByName(ifaceName)
		if err != nil {
			return BoundInterface{}, fmt.Errorf("%w: %s (%v)", ErrBindInterfaceDown, ifaceName, err)
		}
		if iface.Flags&net.FlagUp == 0 {
			return BoundInterface{}, fmt.Errorf("%w: %s is down", ErrBindInterfaceDown, ifaceName)
		}
		if bindIP.IsValid() {
			hasIP, err := interfaceHasAddr(iface, bindIP)
			if err != nil || !hasIP {
				return BoundInterface{}, fmt.Errorf("%w: %s does not hold %s", ErrBindInterfaceDown, ifaceName, bindIP)
			}
		}
		hasV4, hasV6 := interfaceFamilies(iface)
		return BoundInterface{Name: iface.Name, Index: iface.Index, HasV4: hasV4, HasV6: hasV6}, nil
	}

	if bindIP.IsValid() {
		ifaces, err := net.Interfaces()
		if err != nil {
			return BoundInterface{}, fmt.Errorf("%w: listing interfaces: %v", ErrBindInterfaceDown, err)
		}
		for i := range ifaces {
			iface := &ifaces[i]
			if iface.Flags&net.FlagUp == 0 {
				continue
			}
			hasIP, err := interfaceHasAddr(iface, bindIP)
			if err == nil && hasIP {
				hasV4, hasV6 := interfaceFamilies(iface)
				return BoundInterface{Name: iface.Name, Index: iface.Index, HasV4: hasV4, HasV6: hasV6}, nil
			}
		}
		return BoundInterface{}, fmt.Errorf("%w: no active UP interface holds %s", ErrBindInterfaceDown, bindIP)
	}

	return BoundInterface{}, nil
}

func interfaceFamilies(iface *net.Interface) (hasV4, hasV6 bool) {
	addrs, err := iface.Addrs()
	if err != nil {
		return false, false
	}
	for _, a := range addrs {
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
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.Is4() {
			hasV4 = true
		} else if addr.Is6() && !addr.IsLinkLocalUnicast() {
			hasV6 = true
		}
	}
	return hasV4, hasV6
}

func interfaceHasAddr(iface *net.Interface, target netip.Addr) (bool, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return false, err
	}
	want := target.Unmap()
	for _, a := range addrs {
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
		if addr, ok := netip.AddrFromSlice(ip); ok && addr.Unmap() == want {
			return true, nil
		}
	}
	return false, nil
}

func (d *SafeDialer) resolveBoundInterface() (*BoundInterface, error) {
	if !d.IsBound() {
		return nil, nil
	}
	fn := d.ResolveIface
	if fn == nil {
		fn = DefaultResolveInterface
	}
	bi, err := fn(d.BindInterface, d.Policy.BindIP)
	if err != nil {
		return nil, err
	}
	return &bi, nil
}

// DialLiteral validates a literal IP + port and dials it directly.
func (d *SafeDialer) DialLiteral(ctx context.Context, ip netip.Addr, port uint16) (net.Conn, error) {
	if err := d.Policy.CheckPort(port); err != nil {
		return nil, err
	}
	validated, err := d.Policy.CheckAddr(ip)
	if err != nil {
		return nil, err
	}
	return d.dialValidatedAddrs(ctx, []netip.Addr{validated}, port)
}

// DialDomain resolves host using the policy's address-family lock (and pinned DNS server
// when configured), validates EVERY resolved IP before attempting any connection, and
// dials ONLY validated IP literals directly.
//
// DNS-leak guard: when bound to a VPN interface/IP (--bind-interface or --bind-ip)
// without --dns-server, domain requests (ATYP=0x03) fail closed with ErrPolicyBlocked
// so hostnames never leak to the host's ISP system resolver.
func (d *SafeDialer) DialDomain(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if err := d.Policy.CheckPort(port); err != nil {
		return nil, err
	}
	if err := validateDomainName(host); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicyBlocked, err)
	}

	// If the client passed an IP literal inside ATYP=0x03, validate directly without DNS.
	trimmed := strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if literal, err := netip.ParseAddr(trimmed); err == nil {
		return d.DialLiteral(ctx, literal, port)
	}

	// Fail closed on domain names when VPN-bound without an explicit --dns-server.
	if d.IsBound() && !d.DNSServer.IsValid() {
		return nil, fmt.Errorf("%w: domain requests refused while bound without --dns-server (prevents ISP DNS leak)", ErrPolicyBlocked)
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if d.DialTimeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, d.DialTimeout)
		defer cancel()
	}

	// Verify egress interface is UP BEFORE sending any DNS query.
	boundIface, err := d.resolveBoundInterface()
	if err != nil {
		return nil, err
	}

	lookupNet := d.Policy.LookupNetwork()
	if lookupNet == "ip" && boundIface != nil {
		if boundIface.HasV4 && !boundIface.HasV6 {
			lookupNet = "ip4"
		} else if boundIface.HasV6 && !boundIface.HasV4 {
			lookupNet = "ip6"
		}
	}

	lookupHost := host
	// When using an explicit --dns-server, append a trailing dot so Go's pure-Go resolver
	// treats the name as an FQDN and skips /etc/resolv.conf search suffixes.
	if d.DNSServer.IsValid() && d.Resolver == nil && !strings.HasSuffix(lookupHost, ".") {
		lookupHost += "."
	}

	resolver := d.resolverFor(boundIface)
	ips, err := resolver.LookupNetIP(dialCtx, lookupNet, lookupHost)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHostUnreachable, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: no addresses returned", ErrHostUnreachable)
	}

	// Validate EVERY resolved IP before dialing ANY of them (blocks split-horizon /
	// mixed-record DNS rebinding attempts where one answer is public and another is 127.0.0.1).
	seen := make(map[netip.Addr]struct{}, len(ips))
	validated := make([]netip.Addr, 0, len(ips))
	for _, rawIP := range ips {
		norm, checkErr := d.Policy.CheckAddr(rawIP)
		if checkErr != nil {
			return nil, checkErr
		}
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			validated = append(validated, norm)
		}
	}
	if len(validated) > maxCandidateIPs {
		validated = validated[:maxCandidateIPs]
	}
	return d.dialValidatedAddrsWithIface(dialCtx, validated, port, boundIface)
}

func (d *SafeDialer) resolverFor(boundIface *BoundInterface) Resolver {
	if d.Resolver != nil {
		return d.Resolver
	}
	if !d.DNSServer.IsValid() {
		return net.DefaultResolver
	}
	dnsTarget := d.DNSServer.String()
	dnsIs6 := d.DNSServer.Addr().Is6()
	bindIP := d.Policy.BindIP
	timeout := d.DialTimeout
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			isTCP := strings.HasPrefix(network, "tcp")
			dialNet := "udp4"
			if isTCP {
				dialNet = "tcp4"
			}
			if dnsIs6 {
				dialNet = "udp6"
				if isTCP {
					dialNet = "tcp6"
				}
			}
			nd := &net.Dialer{Timeout: timeout}
			if bindIP.IsValid() {
				if isTCP {
					nd.LocalAddr = &net.TCPAddr{IP: bindIP.AsSlice()}
				} else {
					nd.LocalAddr = &net.UDPAddr{IP: bindIP.AsSlice()}
				}
			}
			if boundIface != nil {
				nd.Control = bindSocketToInterface(dialNet, boundIface.Index, boundIface.Name)
			}
			return nd.DialContext(ctx, dialNet, dnsTarget)
		},
	}
}

func (d *SafeDialer) dialValidatedAddrs(ctx context.Context, addrs []netip.Addr, port uint16) (net.Conn, error) {
	boundIface, err := d.resolveBoundInterface()
	if err != nil {
		return nil, err
	}
	return d.dialValidatedAddrsWithIface(ctx, addrs, port, boundIface)
}

func (d *SafeDialer) dialValidatedAddrsWithIface(ctx context.Context, addrs []netip.Addr, port uint16, boundIface *BoundInterface) (net.Conn, error) {
	dialCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && d.DialTimeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, d.DialTimeout)
		defer cancel()
	}

	rawDial := d.RawDial
	if rawDial == nil {
		rawDial = d.defaultRawDial
	}

	var lastErr error
	for _, ip := range addrs {
		network := "tcp4"
		if ip.Is6() {
			network = "tcp6"
		}
		target := netip.AddrPortFrom(ip, port).String()
		conn, err := rawDial(dialCtx, network, target, d.Policy.BindIP, boundIface)
		if err != nil {
			lastErr = err
			continue
		}
		// Defense-in-depth: re-verify the connected peer IP if it is a TCPAddr.
		if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && tcpAddr != nil {
			if remoteIP, ok := netip.AddrFromSlice(tcpAddr.IP); ok {
				if _, checkErr := d.Policy.CheckAddr(remoteIP); checkErr != nil {
					_ = conn.Close()
					return nil, checkErr
				}
			}
		}
		return conn, nil
	}
	if lastErr == nil {
		lastErr = ErrHostUnreachable
	}
	return nil, lastErr
}

func (d *SafeDialer) defaultRawDial(ctx context.Context, network, addr string, bindIP netip.Addr, boundIface *BoundInterface) (net.Conn, error) {
	nd := &net.Dialer{
		Timeout: d.DialTimeout,
	}
	if bindIP.IsValid() {
		nd.LocalAddr = &net.TCPAddr{IP: bindIP.AsSlice()}
	}
	if boundIface != nil {
		nd.Control = bindSocketToInterface(network, boundIface.Index, boundIface.Name)
	}
	return nd.DialContext(ctx, network, addr)
}

func validateDomainName(host string) error {
	if len(host) == 0 || len(host) > 255 {
		return errors.New("invalid domain length")
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c >= 0x7f {
			return errors.New("invalid character in domain name")
		}
	}
	return nil
}
