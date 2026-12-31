package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const version = "0.1.0"

type multiStringFlag []string

func (f *multiStringFlag) String() string {
	return fmt.Sprint([]string(*f))
}

func (f *multiStringFlag) Set(value string) error {
	*f = append(*f, value)
	return nil
}

func main() {
	var (
		listenRaw        string
		modeRaw          string
		bindIPRaw        string
		bindIfaceRaw     string
		dnsServerRaw     string
		allowCIDRsRaw    multiStringFlag
		allowPortsRaw    multiStringFlag
		maxConns         int
		dialTimeout      time.Duration
		idleTimeout      time.Duration
		handshakeTimeout time.Duration
		verbose          bool
		showVersion      bool
	)

	flag.StringVar(&listenRaw, "listen", "", "Unix socket path (0600 inside 0700 dir) or loopback TCP (127.0.0.1:<port> or [::1]:<port>)")
	flag.StringVar(&modeRaw, "mode", string(ModeInternet), "Egress mode: 'internet' (public IPs only) or 'lan' (public + RFC1918/ULA)")
	flag.StringVar(&bindIPRaw, "bind-ip", "", "Optional local egress IP to bind outbound dials (locks IP family and pins active interface via IP_BOUND_IF/SO_BINDTODEVICE)")
	flag.StringVar(&bindIfaceRaw, "bind-interface", "", "Optional egress network interface to pin sockets to via IP_BOUND_IF/SO_BINDTODEVICE (fails closed if down)")
	flag.StringVar(&dnsServerRaw, "dns-server", "", "Optional literal <ip>:<port> DNS server dialed over the bound interface/IP (required for ATYP=0x03 domains when bound)")
	flag.Var(&allowCIDRsRaw, "allow-cidr", "Additional allowed destination CIDR (repeatable; never overrides hard blocks like loopback, host IPs, or IMDS)")
	flag.Var(&allowPortsRaw, "allow-port", "Explicitly permit a default-blocked outbound port (e.g. --allow-port 25; repeatable)")
	flag.IntVar(&maxConns, "max-conns", 128, "Maximum concurrent connections (1..16384)")
	flag.DurationVar(&dialTimeout, "dial-timeout", 10*time.Second, "Timeout for DNS resolution and upstream TCP connect")
	flag.DurationVar(&idleTimeout, "idle-timeout", 5*time.Minute, "Idle timeout for established TCP tunnels")
	flag.DurationVar(&handshakeTimeout, "handshake-timeout", 5*time.Second, "Deadline for SOCKS5 handshake")
	flag.BoolVar(&verbose, "verbose", false, "Log sanitized connection rejection codes (never domains, IPs, or payloads)")
	flag.BoolVar(&showVersion, "version", false, "Print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Printf("hogman-exit %s\n", version)
		return
	}

	logger := log.New(os.Stderr, "[hogman-exit] ", log.LstdFlags)

	if maxConns < 1 || maxConns > 16384 {
		logger.Fatalf("invalid --max-conns %d (must be 1..16384)", maxConns)
	}
	if dialTimeout <= 0 || dialTimeout > 2*time.Minute {
		logger.Fatalf("invalid --dial-timeout %s (must be >0 and <=2m)", dialTimeout)
	}
	if idleTimeout <= 0 || idleTimeout > 24*time.Hour {
		logger.Fatalf("invalid --idle-timeout %s (must be >0 and <=24h)", idleTimeout)
	}
	if handshakeTimeout <= 0 || handshakeTimeout > time.Minute {
		logger.Fatalf("invalid --handshake-timeout %s (must be >0 and <=1m)", handshakeTimeout)
	}

	target, err := ParseListenTarget(listenRaw)
	if err != nil {
		logger.Fatalf("listen config error: %v", err)
	}
	mode, err := ParseMode(modeRaw)
	if err != nil {
		logger.Fatalf("mode config error: %v", err)
	}
	bindIP, err := ParseBindIP(bindIPRaw)
	if err != nil {
		logger.Fatalf("bind-ip config error: %v", err)
	}
	bindIface, err := ParseBindInterface(bindIfaceRaw)
	if err != nil {
		logger.Fatalf("bind-interface config error: %v", err)
	}
	dnsServer, err := ParseDNSServer(dnsServerRaw)
	if err != nil {
		logger.Fatalf("dns-server config error: %v", err)
	}

	if bindIP.IsValid() && dnsServer.IsValid() && bindIP.Is4() != dnsServer.Addr().Is4() {
		logger.Fatalf("config error: --bind-ip (%s) and --dns-server (%s) must use the same IP family", bindIP, dnsServer)
	}

	allowCIDRs := make([]netip.Prefix, 0, len(allowCIDRsRaw))
	for _, raw := range allowCIDRsRaw {
		p, err := ParseAllowCIDR(raw)
		if err != nil {
			logger.Fatalf("allow-cidr config error: %v", err)
		}
		allowCIDRs = append(allowCIDRs, p)
	}

	allowPorts := make([]uint16, 0, len(allowPortsRaw))
	for _, raw := range allowPortsRaw {
		port, err := ParsePort(raw)
		if err != nil {
			logger.Fatalf("allow-port config error: %v", err)
		}
		allowPorts = append(allowPorts, port)
	}

	var extraHardBlocks []netip.Addr
	if dnsServer.IsValid() {
		extraHardBlocks = append(extraHardBlocks, dnsServer.Addr())
	}

	policy, err := NewPolicy(PolicyConfig{
		Mode:            mode,
		AllowCIDRs:      allowCIDRs,
		AllowPorts:      allowPorts,
		BindIP:          bindIP,
		ExtraHardBlocks: extraHardBlocks,
	})
	if err != nil {
		logger.Fatalf("policy error: %v", err)
	}

	ln, cleanup, err := OpenListener(target)
	if err != nil {
		logger.Fatalf("failed to bind listener: %v", err)
	}
	defer cleanup()

	dialer := &SafeDialer{
		Policy:        policy,
		BindInterface: bindIface,
		DNSServer:     dnsServer,
		DialTimeout:   dialTimeout,
	}

	if dialer.IsBound() {
		if bi, ifaceErr := DefaultResolveInterface(bindIface, bindIP); ifaceErr != nil {
			logger.Printf("WARNING: egress interface not currently ready (%v); all dials will fail closed until it is UP", ifaceErr)
		} else {
			logger.Printf("egress interface pinned to %s (index=%d)", bi.Name, bi.Index)
		}
		if !dnsServer.IsValid() {
			logger.Printf("NOTE: --dns-server not set while bound; ATYP=0x03 domain requests will fail closed (0x02) to prevent ISP DNS leaks")
		}
	}

	bindDesc := "none"
	if bindIP.IsValid() {
		if bindIP.Is4() {
			bindDesc = "ipv4-locked"
		} else {
			bindDesc = "ipv6-locked"
		}
	} else if bindIface != "" {
		bindDesc = "iface-pinned"
	}
	dnsDesc := "system"
	if dnsServer.IsValid() {
		dnsDesc = "pinned"
	} else if dialer.IsBound() {
		dnsDesc = "refused-for-domains"
	}

	logger.Printf("hogman-exit v%s listening on %s (%s) mode=%s allow_cidrs=%d bind=%s dns=%s max_conns=%d",
		version, ln.Addr().String(), target.Network, policy.Mode, len(policy.AllowCIDRs), bindDesc, dnsDesc, maxConns)

	srv := NewServer(ServerConfig{
		Dialer:           dialer,
		MaxConns:         maxConns,
		HandshakeTimeout: handshakeTimeout,
		IdleTimeout:      idleTimeout,
		Verbose:          verbose,
		Logger:           logger,
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := srv.Serve(ctx, ln); err != nil {
		logger.Fatalf("server exited with error: %v", err)
	}
	logger.Printf("shutdown complete")
}
