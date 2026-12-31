package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	socks5Version = 0x05

	authMethodNoAuth     = 0x00
	authMethodNoAccepted = 0xFF

	cmdConnect = 0x01

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSucceeded               = 0x00
	repGeneralFailure          = 0x01
	repNotAllowedByRuleset     = 0x02
	repNetworkUnreachable      = 0x03
	repHostUnreachable         = 0x04
	repConnectionRefused       = 0x05
	repTTLExpired              = 0x06
	repCommandNotSupported     = 0x07
	repAddressTypeNotSupported = 0x08
)

// ServerConfig configures the hardened SOCKS5 server.
type ServerConfig struct {
	Dialer           *SafeDialer
	MaxConns         int
	HandshakeTimeout time.Duration
	IdleTimeout      time.Duration
	Verbose          bool
	Logger           *log.Logger
}

// Server is a minimal RFC 1928 SOCKS5 TCP CONNECT-only proxy.
type Server struct {
	cfg    ServerConfig
	sem    chan struct{}
	wg     sync.WaitGroup
	active atomic.Int64
}

// NewServer creates a Server with safe defaults.
func NewServer(cfg ServerConfig) *Server {
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 128
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 5 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	return &Server{
		cfg: cfg,
		sem: make(chan struct{}, cfg.MaxConns),
	}
}

// ActiveConns returns the current number of active client connections.
func (s *Server) ActiveConns() int64 {
	return s.active.Load()
}

// Serve accepts connections until ln is closed or ctx is cancelled,
// then waits for active handlers to finish.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var tempDelay time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				s.wg.Wait()
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if tempDelay == 0 {
					tempDelay = 5 * time.Millisecond
				} else {
					tempDelay *= 2
					if tempDelay > 200*time.Millisecond {
						tempDelay = 200 * time.Millisecond
					}
				}
				time.Sleep(tempDelay)
				continue
			}
			s.wg.Wait()
			return err
		}
		tempDelay = 0

		// Non-blocking connection cap: refuse immediately without spawning goroutines.
		select {
		case s.sem <- struct{}{}:
		default:
			_ = conn.Close()
			if s.cfg.Verbose && s.cfg.Logger != nil {
				s.cfg.Logger.Printf("rejected connection: max_conns=%d reached", s.cfg.MaxConns)
			}
			continue
		}

		s.active.Add(1)
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.active.Add(-1)
			defer func() { <-s.sem }()
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *Server) handleConn(ctx context.Context, client net.Conn) {
	defer client.Close()

	// Strict handshake deadline covering greeting + method selection + CONNECT request.
	_ = client.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))

	// 1. Greeting: [VER=0x05, NMETHODS, METHODS...]
	var header [2]byte
	if _, err := io.ReadFull(client, header[:]); err != nil {
		return
	}
	if header[0] != socks5Version || header[1] == 0 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	noAuthOffered := false
	for _, m := range methods {
		if m == authMethodNoAuth {
			noAuthOffered = true
			break
		}
	}
	if !noAuthOffered {
		_, _ = client.Write([]byte{socks5Version, authMethodNoAccepted})
		return
	}
	if _, err := client.Write([]byte{socks5Version, authMethodNoAuth}); err != nil {
		return
	}

	// 2. Request: [VER=0x05, CMD, RSV=0x00, ATYP, DST.ADDR, DST.PORT]
	var req [4]byte
	if _, err := io.ReadFull(client, req[:]); err != nil {
		return
	}
	if req[0] != socks5Version || req[2] != 0x00 {
		_ = writeReply(client, repGeneralFailure)
		return
	}
	if req[1] != cmdConnect {
		_ = writeReply(client, repCommandNotSupported)
		return
	}

	var (
		atyp    = req[3]
		dstIP   netip.Addr
		dstHost string
		portBuf [2]byte
	)

	switch atyp {
	case atypIPv4:
		var ip4 [4]byte
		if _, err := io.ReadFull(client, ip4[:]); err != nil {
			return
		}
		dstIP = netip.AddrFrom4(ip4)
	case atypIPv6:
		var ip6 [16]byte
		if _, err := io.ReadFull(client, ip6[:]); err != nil {
			return
		}
		dstIP = netip.AddrFrom16(ip6)
	case atypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(client, lenBuf[:]); err != nil {
			return
		}
		if lenBuf[0] == 0 {
			_ = writeReply(client, repNotAllowedByRuleset)
			return
		}
		domainBytes := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(client, domainBytes); err != nil {
			return
		}
		dstHost = string(domainBytes)
	default:
		_ = writeReply(client, repAddressTypeNotSupported)
		return
	}

	if _, err := io.ReadFull(client, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	if port == 0 {
		_ = writeReply(client, repNotAllowedByRuleset)
		return
	}

	// Clear handshake deadline before dialing (dialer enforces its own DialTimeout).
	_ = client.SetDeadline(time.Time{})

	// 3. Policy check + safe egress dial (never logs domain or destination IP).
	var (
		upstream net.Conn
		dialErr  error
	)
	if atyp == atypDomain {
		upstream, dialErr = s.cfg.Dialer.DialDomain(ctx, dstHost, port)
	} else {
		upstream, dialErr = s.cfg.Dialer.DialLiteral(ctx, dstIP, port)
	}
	if dialErr != nil {
		rep := mapDialErrorToReply(dialErr)
		_ = client.SetWriteDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
		_ = writeReply(client, rep)
		if s.cfg.Verbose && s.cfg.Logger != nil {
			s.cfg.Logger.Printf("connect rejected reply=0x%02x", rep)
		}
		return
	}
	defer upstream.Close()

	// 4. Send RFC 1928 success reply with zeroed BND.ADDR/BND.PORT (avoids leaking host interface IPs).
	_ = client.SetWriteDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
	if err := writeReply(client, repSucceeded); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})

	// 5. Bidirectional TCP relay with idle timeout and graceful context cancellation.
	relay(ctx, client, upstream, s.cfg.IdleTimeout)
}

func writeReply(w io.Writer, rep byte) error {
	// VER=5, REP, RSV=0, ATYP=IPv4, BND.ADDR=0.0.0.0, BND.PORT=0
	pkt := [10]byte{socks5Version, rep, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0}
	_, err := w.Write(pkt[:])
	return err
}

func mapDialErrorToReply(err error) byte {
	if errors.Is(err, ErrPolicyBlocked) {
		return repNotAllowedByRuleset
	}
	if errors.Is(err, ErrBindInterfaceDown) {
		return repNetworkUnreachable
	}
	if errors.Is(err, ErrHostUnreachable) {
		return repHostUnreachable
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return repTTLExpired
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return repTTLExpired
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return repConnectionRefused
	}
	if errors.Is(err, syscall.ENETUNREACH) {
		return repNetworkUnreachable
	}
	if errors.Is(err, syscall.EHOSTUNREACH) {
		return repHostUnreachable
	}
	return repGeneralFailure
}

// activityReader bumps a shared atomic last-activity timestamp whenever bytes flow.
type activityReader struct {
	r    io.Reader
	last *atomic.Int64
}

func (a *activityReader) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if n > 0 {
		a.last.Store(time.Now().UnixNano())
	}
	return n, err
}

type closeWriter interface {
	CloseWrite() error
}

// relay bidirectionally copies bytes between client and upstream.
// Idle timeout triggers ONLY when neither direction has transferred any bytes
// for idleTimeout (so active one-way downloads/streams are never truncated).
func relay(ctx context.Context, client, upstream net.Conn, idleTimeout time.Duration) {
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	done := make(chan struct{})
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = client.SetDeadline(time.Now())
			_ = upstream.SetDeadline(time.Now())
			_ = client.Close()
			_ = upstream.Close()
		})
	}

	// Single watchdog goroutine handles both context cancellation and shared bidirectional idle timeout.
	go func() {
		if idleTimeout <= 0 {
			select {
			case <-ctx.Done():
				closeBoth()
			case <-done:
			}
			return
		}
		timer := time.NewTimer(idleTimeout)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				closeBoth()
				return
			case <-done:
				return
			case <-timer.C:
				elapsed := time.Since(time.Unix(0, lastActivity.Load()))
				if elapsed >= idleTimeout {
					closeBoth()
					return
				}
				timer.Reset(idleTimeout - elapsed)
			}
		}
	}()

	cr := &activityReader{r: client, last: &lastActivity}
	ur := &activityReader{r: upstream, last: &lastActivity}

	var wg sync.WaitGroup
	wg.Add(2)

	copyDir := func(dst net.Conn, src io.Reader, rawSrc net.Conn) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		_, err := io.CopyBuffer(dst, src, buf)
		if err == nil {
			if cw, ok := dst.(closeWriter); ok {
				_ = cw.CloseWrite()
				return
			}
		}
		// On error (or non-half-closeable conn), wake the peer direction promptly.
		_ = dst.SetDeadline(time.Now())
		_ = rawSrc.SetDeadline(time.Now())
	}

	go copyDir(upstream, cr, client)
	go copyDir(client, ur, upstream)
	wg.Wait()
	close(done)
}
