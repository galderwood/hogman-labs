package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mockResolver struct {
	mu       sync.Mutex
	calls    int
	networks []string
	fn       func(ctx context.Context, network, host string, call int) ([]netip.Addr, error)
}

func (m *mockResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	m.mu.Lock()
	m.calls++
	call := m.calls
	m.networks = append(m.networks, network)
	fn := m.fn
	m.mu.Unlock()
	return fn(ctx, network, host, call)
}

func (m *mockResolver) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

func (m *mockResolver) seenNetworks() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.networks))
	copy(out, m.networks)
	return out
}

func staticLocalAddrs(ips ...string) LocalAddrsFunc {
	parsed := make([]netip.Addr, 0, len(ips))
	for _, s := range ips {
		parsed = append(parsed, netip.MustParseAddr(s))
	}
	return func() ([]netip.Addr, error) {
		return parsed, nil
	}
}

func mockUpIface(name string, index int) ResolveInterfaceFunc {
	return func(_ string, _ netip.Addr) (BoundInterface, error) {
		return BoundInterface{Name: name, Index: index}, nil
	}
}

// socks5Request performs a raw RFC 1928 greeting + request and returns the reply byte.
func socks5Request(t *testing.T, network, addr string, cmd byte, atyp byte, dst []byte, port uint16) (net.Conn, byte) {
	t.Helper()
	conn, err := net.DialTimeout(network, addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy %s %s: %v", network, addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	// Greeting: VER=5, NMETHODS=1, METHOD=0x00 (NO AUTH)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		conn.Close()
		t.Fatalf("write greeting: %v", err)
	}
	var gResp [2]byte
	if _, err := io.ReadFull(conn, gResp[:]); err != nil {
		conn.Close()
		t.Fatalf("read greeting resp: %v", err)
	}
	if gResp != [2]byte{0x05, 0x00} {
		conn.Close()
		t.Fatalf("unexpected greeting resp: %x", gResp)
	}

	req := make([]byte, 0, 4+len(dst)+2)
	req = append(req, 0x05, cmd, 0x00, atyp)
	req = append(req, dst...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	req = append(req, p[:]...)
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		t.Fatalf("write request: %v", err)
	}

	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		conn.Close()
		t.Fatalf("read reply: %v", err)
	}
	if rep[0] != 0x05 || rep[2] != 0x00 {
		conn.Close()
		t.Fatalf("malformed reply header: %x", rep)
	}
	return conn, rep[1]
}

func startTestServer(t *testing.T, srv *Server, target ListenTarget) (net.Listener, context.CancelFunc) {
	t.Helper()
	ln, cleanup, err := OpenListener(target)
	if err != nil {
		t.Fatalf("OpenListener(%+v): %v", target, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		cleanup()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("server exit error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("server did not shut down cleanly")
		}
	})
	return ln, cancel
}

func mustPolicy(t *testing.T, cfg PolicyConfig) *Policy {
	t.Helper()
	if cfg.LocalAddrsFn == nil {
		cfg.LocalAddrsFn = staticLocalAddrs("192.168.1.50", "10.2.0.2", "fd12:3456::50")
	}
	p, err := NewPolicy(cfg)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	return p
}

func TestPolicyHardBlocksAndHostOwnIPsCannotBeOverridden(t *testing.T) {
	// Even in LAN mode AND with aggressive --allow-cidr 0.0.0.0/0 and ::/0,
	// unconditional hard blocks AND the exit host's own interface IPs + VPN gateway MUST be rejected.
	allowAllV4, _ := ParseAllowCIDR("0.0.0.0/0")
	allowAllV6, _ := ParseAllowCIDR("::/0")
	allowCGNAT, _ := ParseAllowCIDR("100.64.0.0/10")
	vpnGW := netip.MustParseAddr("10.2.0.1")

	policies := []*Policy{
		mustPolicy(t, PolicyConfig{Mode: ModeInternet, ExtraHardBlocks: []netip.Addr{vpnGW}}),
		mustPolicy(t, PolicyConfig{Mode: ModeLAN, ExtraHardBlocks: []netip.Addr{vpnGW}}),
		mustPolicy(t, PolicyConfig{
			Mode:            ModeLAN,
			AllowCIDRs:      []netip.Prefix{allowAllV4, allowAllV6, allowCGNAT},
			ExtraHardBlocks: []netip.Addr{vpnGW},
		}),
	}

	mustBlock := []string{
		// Loopback & IPv4-mapped / IPv4-compatible / SIIT encodings
		"127.0.0.1",
		"127.255.255.254",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:127.0.1.5",
		"::7f00:1",
		"::127.0.0.1",
		"::ffff:0:7f00:1",
		// Unspecified
		"0.0.0.0",
		"0.1.2.3",
		"::",
		// Link-local & Cloud IMDS
		"169.254.169.254",
		"169.254.0.1",
		"fe80::1",
		"fd00:ec2::254",
		"100.100.100.200",
		// Multicast, broadcast, reserved, deprecated site-local
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"ff02::1",
		"fec0::1",
		// Special-use, docs, NAT64, 6to4, Teredo, discard
		"192.0.0.1",
		"192.0.2.1",
		"198.18.0.1",
		"198.51.100.1",
		"203.0.113.1",
		"2001:db8::1",
		"64:ff9b::7f00:1",
		"64:ff9b:1::7f00:1",
		"2002:7f00:1::1",
		"2001::1",
		"100::1",
		// Exit host's own interface IPs (must stay blocked even in --mode lan!)
		"192.168.1.50",
		"10.2.0.2",
		"fd12:3456::50",
		// VPN DNS / gateway IP
		"10.2.0.1",
	}

	for pi, pol := range policies {
		for _, ipStr := range mustBlock {
			addr := netip.MustParseAddr(ipStr)
			if got, err := pol.CheckAddr(addr); err == nil {
				t.Errorf("policy[%d] (mode=%s allow=%v) ALLOWED hard-blocked %s (returned %s)", pi, pol.Mode, pol.AllowCIDRs, ipStr, got)
			} else if !errors.Is(err, ErrPolicyBlocked) {
				t.Errorf("policy[%d] %s expected ErrPolicyBlocked, got %v", pi, ipStr, err)
			}
		}
	}

	// Host interface enumeration failure MUST fail closed.
	var failFlag atomic.Bool
	polFail := mustPolicy(t, PolicyConfig{
		Mode:          ModeInternet,
		LocalCacheTTL: time.Nanosecond,
		LocalAddrsFn: func() ([]netip.Addr, error) {
			if failFlag.Load() {
				return nil, errors.New("netlink failure")
			}
			return []netip.Addr{netip.MustParseAddr("192.168.1.50")}, nil
		},
	})
	failFlag.Store(true)
	time.Sleep(time.Millisecond)
	if _, err := polFail.CheckAddr(netip.MustParseAddr("1.1.1.1")); !errors.Is(err, ErrPolicyBlocked) {
		t.Fatalf("expected fail-closed ErrPolicyBlocked when InterfaceAddrs fails, got %v", err)
	}
}

func TestPolicyInternetVsLANAndAllowCIDRAndPorts(t *testing.T) {
	inet := mustPolicy(t, PolicyConfig{Mode: ModeInternet})
	lan := mustPolicy(t, PolicyConfig{Mode: ModeLAN})
	p192, err := ParseAllowCIDR("192.168.1.0/24")
	if err != nil {
		t.Fatalf("ParseAllowCIDR: %v", err)
	}
	inetWithCIDR := mustPolicy(t, PolicyConfig{Mode: ModeInternet, AllowCIDRs: []netip.Prefix{p192}})

	// Public IPs allowed in all modes.
	for _, ipStr := range []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"} {
		addr := netip.MustParseAddr(ipStr)
		if _, err := inet.CheckAddr(addr); err != nil {
			t.Errorf("internet mode blocked public %s: %v", ipStr, err)
		}
		if _, err := lan.CheckAddr(addr); err != nil {
			t.Errorf("lan mode blocked public %s: %v", ipStr, err)
		}
	}

	// RFC 1918 and ULA (non-host-own) blocked in internet mode, allowed in lan mode.
	for _, ipStr := range []string{"192.168.1.1", "10.0.0.5", "172.16.4.2", "fd12:3456::1"} {
		addr := netip.MustParseAddr(ipStr)
		if _, err := inet.CheckAddr(addr); !errors.Is(err, ErrPolicyBlocked) {
			t.Errorf("internet mode should block %s, got %v", ipStr, err)
		}
		if _, err := lan.CheckAddr(addr); err != nil {
			t.Errorf("lan mode should allow peer %s: %v", ipStr, err)
		}
	}

	// 192.168.1.1 allowed via --allow-cidr 192.168.1.0/24, while 192.168.2.1 stays blocked
	// and host's own 192.168.1.50 stays hard-blocked!
	if _, err := inetWithCIDR.CheckAddr(netip.MustParseAddr("192.168.1.1")); err != nil {
		t.Errorf("internet + --allow-cidr 192.168.1.0/24 should allow 192.168.1.1: %v", err)
	}
	if _, err := inetWithCIDR.CheckAddr(netip.MustParseAddr("192.168.1.50")); !errors.Is(err, ErrPolicyBlocked) {
		t.Errorf("internet + --allow-cidr 192.168.1.0/24 MUST still block host own IP 192.168.1.50, got %v", err)
	}
	if _, err := inetWithCIDR.CheckAddr(netip.MustParseAddr("192.168.2.1")); !errors.Is(err, ErrPolicyBlocked) {
		t.Errorf("internet + --allow-cidr 192.168.1.0/24 should block 192.168.2.1, got %v", err)
	}

	// CGNAT 100.64.0.1 blocked in both internet and lan unless explicitly allowed.
	for _, pol := range []*Policy{inet, lan} {
		if _, err := pol.CheckAddr(netip.MustParseAddr("100.64.0.1")); !errors.Is(err, ErrPolicyBlocked) {
			t.Errorf("mode=%s should block CGNAT 100.64.0.1, got %v", pol.Mode, err)
		}
	}

	// Default port policy: port 0 and port 25 (SMTP) blocked by default; 443 allowed.
	if err := inet.CheckPort(0); !errors.Is(err, ErrPolicyBlocked) {
		t.Errorf("port 0 should be blocked, got %v", err)
	}
	if err := inet.CheckPort(25); !errors.Is(err, ErrPolicyBlocked) {
		t.Errorf("port 25 (SMTP) should be blocked by default, got %v", err)
	}
	if err := inet.CheckPort(443); err != nil {
		t.Errorf("port 443 should be allowed, got %v", err)
	}

	// Explicit --allow-port 25 permits SMTP while port 0 stays blocked.
	allowSMTP := mustPolicy(t, PolicyConfig{Mode: ModeInternet, AllowPorts: []uint16{25}})
	if err := allowSMTP.CheckPort(25); err != nil {
		t.Errorf("--allow-port 25 should allow port 25: %v", err)
	}
	if err := allowSMTP.CheckPort(0); !errors.Is(err, ErrPolicyBlocked) {
		t.Errorf("port 0 must always stay blocked, got %v", err)
	}
}

func TestPolicyBindIPAddressFamilyLockAndParsers(t *testing.T) {
	v4Bind, err := ParseBindIP("10.2.0.2")
	if err != nil {
		t.Fatalf("ParseBindIP v4: %v", err)
	}
	v4Pol := mustPolicy(t, PolicyConfig{Mode: ModeInternet, BindIP: v4Bind})
	if v4Pol.LookupNetwork() != "ip4" {
		t.Fatalf("expected LookupNetwork=ip4, got %s", v4Pol.LookupNetwork())
	}
	if _, err := v4Pol.CheckAddr(netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Errorf("v4 bind should allow 1.1.1.1: %v", err)
	}
	if _, err := v4Pol.CheckAddr(netip.MustParseAddr("2606:4700:4700::1111")); !errors.Is(err, ErrPolicyBlocked) {
		t.Errorf("v4 bind MUST block IPv6 public destination to prevent VPN leak, got %v", err)
	}

	v6Bind, err := ParseBindIP("2001:4860:4860::8888")
	if err != nil {
		t.Fatalf("ParseBindIP v6: %v", err)
	}
	v6Pol := mustPolicy(t, PolicyConfig{Mode: ModeInternet, BindIP: v6Bind})
	if v6Pol.LookupNetwork() != "ip6" {
		t.Fatalf("expected LookupNetwork=ip6, got %s", v6Pol.LookupNetwork())
	}
	if _, err := v6Pol.CheckAddr(netip.MustParseAddr("2606:4700:4700::1111")); err != nil {
		t.Errorf("v6 bind should allow public IPv6: %v", err)
	}
	if _, err := v6Pol.CheckAddr(netip.MustParseAddr("1.1.1.1")); !errors.Is(err, ErrPolicyBlocked) {
		t.Errorf("v6 bind MUST block IPv4 destination, got %v", err)
	}
	if _, err := v6Pol.CheckAddr(netip.MustParseAddr("::ffff:1.1.1.1")); !errors.Is(err, ErrPolicyBlocked) {
		t.Errorf("v6 bind MUST block IPv4-mapped IPv6 destination, got %v", err)
	}

	for _, bad := range []string{"0.0.0.0", "::", "127.0.0.1", "::1", "fe80::1%en0", "not-an-ip"} {
		if _, err := ParseBindIP(bad); err == nil {
			t.Errorf("ParseBindIP(%q) should fail", bad)
		}
	}
	for _, bad := range []string{"dns.example.com:53", "10.2.0.1", "10.2.0.1:0", "0.0.0.0:53", "[fe80::1%en0]:53"} {
		if _, err := ParseDNSServer(bad); err == nil {
			t.Errorf("ParseDNSServer(%q) should fail", bad)
		}
	}
	if ap, err := ParseDNSServer("10.2.0.1:53"); err != nil || ap.String() != "10.2.0.1:53" {
		t.Errorf("ParseDNSServer valid failed: ap=%v err=%v", ap, err)
	}
	for _, bad := range []string{"utun 5", "../etc", "utun5;rm"} {
		if _, err := ParseBindInterface(bad); err == nil {
			t.Errorf("ParseBindInterface(%q) should fail", bad)
		}
	}
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	// Use a short base dir so macOS Unix socket sun_path stays well under 104 bytes.
	dir, err := os.MkdirTemp("", "hgx-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestListenValidationAndHardenedUnixSocket(t *testing.T) {
	for _, bad := range []string{
		"",
		"0.0.0.0:1080",
		"[::]:1080",
		"192.168.1.5:1080",
		"10.0.0.1:1080",
		"localhost:1080",
		"example.com:1080",
		"127.0.0.2:1080",
		"relative/exit.sock",
		"/tmp/../etc/exit.sock",
		"/",
	} {
		if _, err := ParseListenTarget(bad); err == nil {
			t.Errorf("ParseListenTarget(%q) should fail", bad)
		}
	}

	for _, ok := range []string{"127.0.0.1:0", "[::1]:1080", "/tmp/hogman-exit-test.sock"} {
		if _, err := ParseListenTarget(ok); err != nil {
			t.Errorf("ParseListenTarget(%q) failed: %v", ok, err)
		}
	}

	base := shortTempDir(t)
	privDir := filepath.Join(base, "run")
	sockPath := filepath.Join(privDir, "exit.sock")

	target, err := ParseListenTarget(sockPath)
	if err != nil {
		t.Fatalf("ParseListenTarget: %v", err)
	}
	ln, cleanup, err := OpenListener(target)
	if err != nil {
		t.Fatalf("OpenListener UDS: %v", err)
	}
	if ln.Addr().String() != sockPath {
		t.Errorf("unexpected listener addr: %s", ln.Addr().String())
	}

	dirInfo, err := os.Lstat(privDir)
	if err != nil {
		t.Fatalf("Lstat parent dir: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Errorf("expected parent dir mode 0700, got %04o", dirInfo.Mode().Perm())
	}
	sockInfo, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("Lstat socket: %v", err)
	}
	if sockInfo.Mode()&os.ModeSocket == 0 {
		t.Errorf("expected Unix socket mode bit")
	}
	if sockInfo.Mode().Perm() != 0o600 {
		t.Errorf("expected socket mode 0600, got %04o", sockInfo.Mode().Perm())
	}

	// Refuse clobbering an active listening socket.
	if ln2, c2, err := OpenListener(target); err == nil {
		c2()
		_ = ln2.Close()
		t.Fatalf("expected OpenListener to refuse replacing an active Unix socket")
	}
	cleanup()
	if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("cleanup should remove socket file, stat err=%v", err)
	}

	// Refuse group/world-readable parent directory.
	looseDir := filepath.Join(base, "loose")
	if err := os.Mkdir(looseDir, 0o755); err != nil {
		t.Fatalf("mkdir loose: %v", err)
	}
	_ = os.Chmod(looseDir, 0o755)
	looseTarget, _ := ParseListenTarget(filepath.Join(looseDir, "exit.sock"))
	if lnLoose, cLoose, err := OpenListener(looseTarget); err == nil {
		cLoose()
		_ = lnLoose.Close()
		t.Fatalf("expected OpenListener to refuse 0755 parent directory")
	}

	// Refuse symlink at socket path.
	symSock := filepath.Join(privDir, "sym.sock")
	if err := os.Symlink(filepath.Join(base, "target"), symSock); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	symTarget, _ := ParseListenTarget(symSock)
	if lnSym, cSym, err := OpenListener(symTarget); err == nil {
		cSym()
		_ = lnSym.Close()
		t.Fatalf("expected OpenListener to refuse binding over symlink")
	}

	// Refuse symlink parent directory.
	symDir := filepath.Join(base, "symdir")
	if err := os.Symlink(privDir, symDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	symDirTarget, _ := ParseListenTarget(filepath.Join(symDir, "exit.sock"))
	if lnSD, cSD, err := OpenListener(symDirTarget); err == nil {
		cSD()
		_ = lnSD.Close()
		t.Fatalf("expected OpenListener to refuse symlink parent directory")
	}
}

func TestDNSRebindingBoundInterfaceDropAndDNSLeakGuard(t *testing.T) {
	v4Bind, _ := ParseBindIP("10.2.0.2")
	dnsSrv, _ := ParseDNSServer("10.2.0.1:53")
	pol := mustPolicy(t, PolicyConfig{
		Mode:            ModeInternet,
		BindIP:          v4Bind,
		ExtraHardBlocks: []netip.Addr{dnsSrv.Addr()},
	})

	// 1. DNS-leak guard: bound (--bind-ip or --bind-interface) WITHOUT --dns-server
	// MUST refuse ATYP=0x03 domain requests fail-closed (never falls back to system ISP DNS).
	unboundDNS := &SafeDialer{
		Policy:       pol,
		ResolveIface: mockUpIface("utun5", 17),
		DialTimeout:  2 * time.Second,
	}
	if c, err := unboundDNS.DialDomain(context.Background(), "example.com", 443); !errors.Is(err, ErrPolicyBlocked) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("expected ErrPolicyBlocked for domain request when bound without --dns-server, got %v", err)
	}

	// 2. VPN tunnel drop: when ResolveIface reports interface down, BOTH DialLiteral and
	// DialDomain MUST fail closed with ErrBindInterfaceDown (zero DNS/TCP dials attempted).
	var dialAttempted atomic.Bool
	downDialer := &SafeDialer{
		Policy:        pol,
		BindInterface: "utun5",
		DNSServer:     dnsSrv,
		ResolveIface: func(_ string, _ netip.Addr) (BoundInterface, error) {
			return BoundInterface{}, fmt.Errorf("%w: utun5 down", ErrBindInterfaceDown)
		},
		Resolver: &mockResolver{
			fn: func(_ context.Context, _, _ string, _ int) ([]netip.Addr, error) {
				t.Errorf("resolver must NOT be called when VPN interface is down")
				return nil, errors.New("should not resolve")
			},
		},
		RawDial: func(_ context.Context, _, _ string, _ netip.Addr, _ *BoundInterface) (net.Conn, error) {
			dialAttempted.Store(true)
			return nil, errors.New("should not dial")
		},
	}
	if _, err := downDialer.DialDomain(context.Background(), "example.com", 443); !errors.Is(err, ErrBindInterfaceDown) {
		t.Fatalf("expected ErrBindInterfaceDown on DialDomain when VPN is down, got %v", err)
	}
	if _, err := downDialer.DialLiteral(context.Background(), netip.MustParseAddr("1.1.1.1"), 443); !errors.Is(err, ErrBindInterfaceDown) {
		t.Fatalf("expected ErrBindInterfaceDown on DialLiteral when VPN is down, got %v", err)
	}
	if dialAttempted.Load() {
		t.Errorf("RawDial must never be called when bound interface is down")
	}

	// 3. DNS rebinding: mock resolver returns public IP on call 1, 127.0.0.1 on call 2.
	// SafeDialer MUST resolve ONCE, lock to ip4, pass pinned BoundInterface, and dial IP literal directly.
	res := &mockResolver{
		fn: func(_ context.Context, _ string, _ string, call int) ([]netip.Addr, error) {
			if call == 1 {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	}

	var dialedNetwork, dialedAddr string
	var dialedBind netip.Addr
	var dialedIface *BoundInterface

	dialer := &SafeDialer{
		Policy:        pol,
		BindInterface: "utun5",
		DNSServer:     dnsSrv,
		ResolveIface:  mockUpIface("utun5", 17),
		Resolver:      res,
		DialTimeout:   2 * time.Second,
		RawDial: func(_ context.Context, network, addr string, bindIP netip.Addr, bi *BoundInterface) (net.Conn, error) {
			dialedNetwork = network
			dialedAddr = addr
			dialedBind = bindIP
			dialedIface = bi
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}

	conn, err := dialer.DialDomain(context.Background(), "rebind.example.com", 443)
	if err != nil {
		t.Fatalf("DialDomain failed: %v", err)
	}
	_ = conn.Close()

	if res.callCount() != 1 {
		t.Errorf("expected exactly 1 DNS resolution, got %d", res.callCount())
	}
	if nets := res.seenNetworks(); len(nets) != 1 || nets[0] != "ip4" {
		t.Errorf("expected DNS lookup family [ip4] under IPv4 --bind-ip, got %v", nets)
	}
	if dialedNetwork != "tcp4" || dialedAddr != "93.184.216.34:443" {
		t.Errorf("expected direct tcp4 IP-literal dial to 93.184.216.34:443, got %s %s", dialedNetwork, dialedAddr)
	}
	if dialedBind != v4Bind {
		t.Errorf("expected bindIP %s, got %s", v4Bind, dialedBind)
	}
	if dialedIface == nil || dialedIface.Name != "utun5" || dialedIface.Index != 17 {
		t.Errorf("expected pinned BoundInterface utun5/17, got %+v", dialedIface)
	}

	// Second request (after rebind to 127.0.0.1) MUST be rejected before any dial!
	dialCalled := false
	dialer.RawDial = func(_ context.Context, _, _ string, _ netip.Addr, _ *BoundInterface) (net.Conn, error) {
		dialCalled = true
		return nil, errors.New("should never dial")
	}
	if c, err := dialer.DialDomain(context.Background(), "rebind.example.com", 443); !errors.Is(err, ErrPolicyBlocked) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("expected ErrPolicyBlocked after rebind to 127.0.0.1, got %v", err)
	}
	if dialCalled {
		t.Errorf("RawDial must never be called when resolved IP is blocked")
	}

	// 4. Mixed DNS answer ([93.184.216.34, 169.254.169.254]) MUST fail closed.
	dialer.Resolver = &mockResolver{
		fn: func(_ context.Context, _, _ string, _ int) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("169.254.169.254"),
			}, nil
		},
	}
	if c, err := dialer.DialDomain(context.Background(), "mixed.example.com", 80); !errors.Is(err, ErrPolicyBlocked) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("expected ErrPolicyBlocked on mixed public+IMDS DNS answer, got %v", err)
	}
	if dialCalled {
		t.Errorf("RawDial must never be called on mixed DNS answer")
	}
}

func TestPinnedDNSServerActuallyQueried(t *testing.T) {
	// Spin up a minimal local UDP DNS responder returning 93.184.216.34 for A queries,
	// and verify SafeDialer.resolverFor() queries ONLY our configured --dns-server.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	defer pc.Close()

	var dnsHits atomic.Int32
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			dnsHits.Add(1)
			// Parse end of QNAME to find QTYPE and question end (ignoring any EDNS0 OPT record).
			qEnd := 12
			for qEnd < n && buf[qEnd] != 0 {
				qEnd += int(buf[qEnd]) + 1
			}
			if qEnd+5 > n {
				continue
			}
			qType := binary.BigEndian.Uint16(buf[qEnd+1 : qEnd+3])
			questionEnd := qEnd + 5

			resp := make([]byte, 0, questionEnd+16)
			resp = append(resp, buf[:questionEnd]...)
			resp[2] = 0x81 // QR=1, RD=1
			resp[3] = 0x80 // RA=1, RCODE=0
			resp[4], resp[5] = 0x00, 0x01
			resp[6], resp[7] = 0x00, 0x00 // ANCOUNT=0 default (NODATA for AAAA)
			resp[8], resp[9] = 0x00, 0x00
			resp[10], resp[11] = 0x00, 0x00 // ARCOUNT=0
			if qType == 1 {                 // TYPE A
				resp[7] = 0x01
				resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184, 216, 34)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	dnsAP := netip.MustParseAddrPort(pc.LocalAddr().String())
	pol := mustPolicy(t, PolicyConfig{Mode: ModeInternet})
	dialer := &SafeDialer{
		Policy:      pol,
		DNSServer:   dnsAP,
		DialTimeout: 2 * time.Second,
		RawDial: func(_ context.Context, network, addr string, _ netip.Addr, _ *BoundInterface) (net.Conn, error) {
			if network != "tcp4" || addr != "93.184.216.34:443" {
				return nil, fmt.Errorf("unexpected dial %s %s", network, addr)
			}
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}

	c, err := dialer.DialDomain(context.Background(), "pinned-dns-check.invalid", 443)
	if err != nil {
		t.Fatalf("DialDomain with pinned DNS server failed: %v", err)
	}
	_ = c.Close()
	if dnsHits.Load() < 1 {
		t.Fatalf("expected pinned DNS server to receive query, got %d hits", dnsHits.Load())
	}
}

func TestSOCKS5ProtocolEndToEndAndRestrictions(t *testing.T) {
	var dialCount atomic.Int32
	v4Bind := netip.MustParseAddr("10.2.0.2")
	dnsSrv := netip.MustParseAddrPort("10.2.0.1:53")
	pol := mustPolicy(t, PolicyConfig{
		Mode:            ModeInternet,
		BindIP:          v4Bind,
		ExtraHardBlocks: []netip.Addr{dnsSrv.Addr()},
	})

	dialer := &SafeDialer{
		Policy:        pol,
		BindInterface: "utun5",
		DNSServer:     dnsSrv,
		ResolveIface:  mockUpIface("utun5", 17),
		DialTimeout:   2 * time.Second,
		Resolver: &mockResolver{
			fn: func(_ context.Context, network, host string, _ int) ([]netip.Addr, error) {
				if network != "ip4" {
					return nil, fmt.Errorf("unexpected network %s", network)
				}
				switch host {
				case "echo.example.com":
					return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
				case "evil-imds.example.com":
					return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
				case "evil-nat64.example.com":
					return []netip.Addr{netip.MustParseAddr("64:ff9b::7f00:1")}, nil
				case "evil-lan.example.com":
					return []netip.Addr{netip.MustParseAddr("192.168.1.1")}, nil
				default:
					return nil, errors.New("nxdomain")
				}
			},
		},
		RawDial: func(_ context.Context, _ string, _ string, _ netip.Addr, _ *BoundInterface) (net.Conn, error) {
			dialCount.Add(1)
			clientSide, serverSide := net.Pipe()
			go func() {
				defer serverSide.Close()
				_, _ = io.Copy(serverSide, serverSide)
			}()
			return clientSide, nil
		},
	}

	var logBuf bytes.Buffer
	srv := NewServer(ServerConfig{
		Dialer:           dialer,
		MaxConns:         8,
		HandshakeTimeout: 2 * time.Second,
		IdleTimeout:      5 * time.Second,
		Verbose:          false,
		Logger:           log.New(&logBuf, "", 0),
	})

	sockPath := filepath.Join(shortTempDir(t), "run", "exit.sock")
	target, err := ParseListenTarget(sockPath)
	if err != nil {
		t.Fatalf("ParseListenTarget: %v", err)
	}
	ln, _ := startTestServer(t, srv, target)

	// 1. Reject non-NOAUTH greeting with 0xFF.
	{
		c, err := net.Dial("unix", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_, _ = c.Write([]byte{0x05, 0x01, 0x02})
		var resp [2]byte
		if _, err := io.ReadFull(c, resp[:]); err != nil {
			t.Fatalf("read auth reject: %v", err)
		}
		_ = c.Close()
		if resp != [2]byte{0x05, 0xFF} {
			t.Fatalf("expected [0x05 0xFF] auth reject, got %x", resp)
		}
	}

	// 2. Reject BIND (0x02) and UDP ASSOCIATE (0x03) with 0x07.
	for _, cmd := range []byte{0x02, 0x03} {
		c, rep := socks5Request(t, "unix", ln.Addr().String(), cmd, atypIPv4, []byte{1, 1, 1, 1}, 80)
		_ = c.Close()
		if rep != repCommandNotSupported {
			t.Errorf("cmd=0x%02x expected reply 0x07, got 0x%02x", cmd, rep)
		}
	}

	// 3. Reject port 0 AND port 25 (SMTP) with 0x02.
	for _, port := range []uint16{0, 25} {
		c, rep := socks5Request(t, "unix", ln.Addr().String(), cmdConnect, atypIPv4, []byte{1, 1, 1, 1}, port)
		_ = c.Close()
		if rep != repNotAllowedByRuleset {
			t.Errorf("port=%d expected reply 0x02, got 0x%02x", port, rep)
		}
	}

	// 4. Reject blocked literals (loopback, IMDS, LAN, host own IP, VPN gateway, NAT64, ::7f00:1, ::ffff:0:7f00:1, public IPv6 under IPv4 bind) with 0x02.
	blockedLiterals := []struct {
		atyp byte
		addr []byte
	}{
		{atypIPv4, netip.MustParseAddr("127.0.0.1").AsSlice()},
		{atypIPv4, netip.MustParseAddr("169.254.169.254").AsSlice()},
		{atypIPv4, netip.MustParseAddr("192.168.1.1").AsSlice()},
		{atypIPv4, netip.MustParseAddr("192.168.1.50").AsSlice()},
		{atypIPv4, netip.MustParseAddr("10.2.0.1").AsSlice()},
		{atypIPv6, netip.MustParseAddr("::1").AsSlice()},
		{atypIPv6, netip.MustParseAddr("::ffff:127.0.0.1").AsSlice()},
		{atypIPv6, netip.MustParseAddr("::7f00:1").AsSlice()},
		{atypIPv6, netip.MustParseAddr("::ffff:0:7f00:1").AsSlice()},
		{atypIPv6, netip.MustParseAddr("64:ff9b::7f00:1").AsSlice()},
		{atypIPv6, netip.MustParseAddr("2606:4700:4700::1111").AsSlice()},
	}
	for _, tc := range blockedLiterals {
		c, rep := socks5Request(t, "unix", ln.Addr().String(), cmdConnect, tc.atyp, tc.addr, 80)
		_ = c.Close()
		if rep != repNotAllowedByRuleset {
			t.Errorf("atyp=0x%02x addr=%x expected reply 0x02, got 0x%02x", tc.atyp, tc.addr, rep)
		}
	}

	// 5. Reject domains resolving to IMDS, NAT64 loopback, or LAN with 0x02.
	for _, host := range []string{"evil-imds.example.com", "evil-nat64.example.com", "evil-lan.example.com"} {
		dst := append([]byte{byte(len(host))}, []byte(host)...)
		c, rep := socks5Request(t, "unix", ln.Addr().String(), cmdConnect, atypDomain, dst, 443)
		_ = c.Close()
		if rep != repNotAllowedByRuleset {
			t.Errorf("host=%s expected reply 0x02, got 0x%02x", host, rep)
		}
	}

	if dialCount.Load() != 0 {
		t.Fatalf("expected 0 dials for blocked requests, got %d", dialCount.Load())
	}

	// 6. Happy-path public domain CONNECT relays payload cleanly and logs nothing sensitive.
	host := "echo.example.com"
	dst := append([]byte{byte(len(host))}, []byte(host)...)
	c, rep := socks5Request(t, "unix", ln.Addr().String(), cmdConnect, atypDomain, dst, 443)
	if rep != repSucceeded {
		_ = c.Close()
		t.Fatalf("expected 0x00 succeeded for echo.example.com, got 0x%02x", rep)
	}
	msg := []byte("secret-payload-never-logged")
	if _, err := c.Write(msg); err != nil {
		_ = c.Close()
		t.Fatalf("write relay payload: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		_ = c.Close()
		t.Fatalf("read relay payload: %v", err)
	}
	_ = c.Close()
	if !bytes.Equal(got, msg) {
		t.Fatalf("relay mismatch: got %q want %q", got, msg)
	}
	if dialCount.Load() != 1 {
		t.Fatalf("expected 1 dial total, got %d", dialCount.Load())
	}
	if logBuf.Len() != 0 {
		t.Errorf("default non-verbose mode must log zero domain/IP/payload entries, got %q", logBuf.String())
	}
}

func TestMaxConnsEnforcement(t *testing.T) {
	pol := mustPolicy(t, PolicyConfig{Mode: ModeInternet})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	entered := make(chan struct{}, 2)
	dialer := &SafeDialer{
		Policy:      pol,
		DialTimeout: 2 * time.Second,
		RawDial: func(_ context.Context, _, _ string, _ netip.Addr, _ *BoundInterface) (net.Conn, error) {
			c1, c2 := net.Pipe()
			entered <- struct{}{}
			go func() {
				<-release
				_ = c2.Close()
			}()
			return c1, nil
		},
	}

	srv := NewServer(ServerConfig{
		Dialer:           dialer,
		MaxConns:         2,
		HandshakeTimeout: 2 * time.Second,
		IdleTimeout:      5 * time.Second,
	})
	target, _ := ParseListenTarget("127.0.0.1:0")
	ln, _ := startTestServer(t, srv, target)

	c1, rep1 := socks5Request(t, "tcp4", ln.Addr().String(), cmdConnect, atypIPv4, []byte{1, 1, 1, 1}, 443)
	defer c1.Close()
	if rep1 != repSucceeded {
		t.Fatalf("conn 1 failed: 0x%02x", rep1)
	}
	<-entered

	c2, rep2 := socks5Request(t, "tcp4", ln.Addr().String(), cmdConnect, atypIPv4, []byte{1, 1, 1, 1}, 443)
	defer c2.Close()
	if rep2 != repSucceeded {
		t.Fatalf("conn 2 failed: 0x%02x", rep2)
	}
	<-entered

	// 3rd connection MUST be closed immediately without accepting SOCKS5 handshake.
	c3, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial c3: %v", err)
	}
	defer c3.Close()
	_ = c3.SetDeadline(time.Now().Add(500 * time.Millisecond))
	_, _ = c3.Write([]byte{0x05, 0x01, 0x00})
	var buf [2]byte
	if _, err := io.ReadFull(c3, buf[:]); err == nil {
		t.Fatalf("expected 3rd connection beyond MaxConns=2 to be refused, got reply %x", buf)
	}
}

func TestRelayActiveOneWayStreamNotTruncatedAndIdleTornDown(t *testing.T) {
	// Regression test for #6874: active one-way download (upstream writes 45 x 1 KiB
	// every 20ms = ~900ms while client writes nothing and never half-closes) MUST NOT
	// be cut off by a 300ms idle timeout.
	clientLocal, clientRelay := net.Pipe()
	upstreamRelay, upstreamRemote := net.Pipe()
	defer clientLocal.Close()
	defer upstreamRemote.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		defer clientRelay.Close()
		defer upstreamRelay.Close()
		relay(ctx, clientRelay, upstreamRelay, 300*time.Millisecond)
	}()

	const (
		chunks    = 45
		chunkSize = 1024
		totalWant = chunks * chunkSize
	)
	chunk := bytes.Repeat([]byte("A"), chunkSize)

	writeErr := make(chan error, 1)
	go func() {
		defer upstreamRemote.Close()
		for i := 0; i < chunks; i++ {
			if _, err := upstreamRemote.Write(chunk); err != nil {
				writeErr <- err
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		writeErr <- nil
	}()

	got, readErr := io.ReadAll(clientLocal)
	if readErr != nil {
		t.Fatalf("client read error: %v", readErr)
	}
	if wErr := <-writeErr; wErr != nil {
		t.Fatalf("upstream write error: %v", wErr)
	}
	if len(got) != totalWant {
		t.Fatalf("one-way stream truncated: received %d of %d bytes", len(got), totalWant)
	}
	_ = clientLocal.Close()
	select {
	case <-relayDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("relay did not exit after stream finished")
	}

	// Subtest 2: when BOTH sides are truly idle, relay MUST tear down promptly.
	cLocal2, cRelay2 := net.Pipe()
	uRelay2, uRemote2 := net.Pipe()
	defer cLocal2.Close()
	defer uRemote2.Close()

	idleDone := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(idleDone)
		relay(ctx, cRelay2, uRelay2, 150*time.Millisecond)
	}()

	select {
	case <-idleDone:
		elapsed := time.Since(start)
		if elapsed < 120*time.Millisecond {
			t.Fatalf("idle relay exited too early (%s)", elapsed)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("truly idle relay was not torn down within 1s (idle=150ms)")
	}
}

func TestPolicyRefreshesHostIPOnPrivateDestinationMiss(t *testing.T) {
	// Verify a newly assigned DHCP LAN IP on the exit host is caught immediately
	// even inside the 10s cache TTL when checking a private destination.
	var mu sync.Mutex
	localIPs := []netip.Addr{netip.MustParseAddr("192.168.1.50")}

	pol := mustPolicy(t, PolicyConfig{
		Mode:          ModeLAN,
		LocalCacheTTL: 10 * time.Minute,
		LocalAddrsFn: func() ([]netip.Addr, error) {
			mu.Lock()
			defer mu.Unlock()
			out := make([]netip.Addr, len(localIPs))
			copy(out, localIPs)
			return out, nil
		},
	})

	// Initially 192.168.1.99 is another LAN host -> allowed in --mode lan.
	if _, err := pol.CheckAddr(netip.MustParseAddr("192.168.1.99")); err != nil {
		t.Fatalf("expected 192.168.1.99 allowed before DHCP assignment: %v", err)
	}

	// Host acquires 192.168.1.99 on a local interface -> must be blocked immediately!
	mu.Lock()
	localIPs = append(localIPs, netip.MustParseAddr("192.168.1.99"))
	mu.Unlock()

	if _, err := pol.CheckAddr(netip.MustParseAddr("192.168.1.99")); !errors.Is(err, ErrPolicyBlocked) {
		t.Fatalf("expected newly assigned host LAN IP 192.168.1.99 to be blocked immediately, got %v", err)
	}
}
