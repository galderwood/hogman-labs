//go:build unix

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

const (
	sshHandshakeTimeout  = 10 * time.Second
	keepaliveInterval    = 60 * time.Second
	keepaliveMaxMissed   = 3
	forwardDialTimeout   = 5 * time.Second
	defaultKillGraceTime = 3 * time.Second
	defaultPTYDrainIdle  = 1 * time.Second
	defaultPTYDrainMax   = 30 * time.Second
)

// ServerOptions lets tests override timing parameters cleanly without changing production defaults.
type ServerOptions struct {
	KillGrace         time.Duration
	KeepaliveInterval time.Duration
	PTYDrainIdle      time.Duration
	PTYDrainMax       time.Duration
	NowFn             func() time.Time
	NonceCache        *NonceCache
}

type SSHServer struct {
	cfg           *Config
	hostSigner    ssh.Signer
	pins          *MemberPinStore
	audit         *AuditLogger
	nonces        *NonceCache
	opts          ServerOptions
	effectiveUser string
	homeDir       string
	userShell     string

	pendingSem chan struct{}
	connSem    chan struct{}
	sessionSem chan struct{}

	peerMu     sync.Mutex
	peerCounts map[string]int
}

func NewSSHServer(cfg *Config, opts ServerOptions) (*SSHServer, error) {
	if opts.KillGrace <= 0 {
		opts.KillGrace = defaultKillGraceTime
	}
	if opts.KeepaliveInterval <= 0 {
		opts.KeepaliveInterval = keepaliveInterval
	}
	if opts.PTYDrainIdle <= 0 {
		opts.PTYDrainIdle = defaultPTYDrainIdle
	}
	if opts.PTYDrainMax <= 0 {
		opts.PTYDrainMax = defaultPTYDrainMax
	}
	if opts.NowFn == nil {
		opts.NowFn = time.Now
	}
	if opts.NonceCache == nil {
		opts.NonceCache = NewNonceCache(DefaultMaxNonceEntries)
	}

	hostKeyBytes, err := openPrivateFileNoFollow(cfg.HostKey, 64*1024)
	if err != nil {
		return nil, fmt.Errorf("load host_key %q: %w", cfg.HostKey, err)
	}
	signer, err := ssh.ParsePrivateKey(hostKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("parse host_key %q: %w", cfg.HostKey, err)
	}
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return nil, fmt.Errorf("host_key %q must be Ed25519 (got %s)", cfg.HostKey, signer.PublicKey().Type())
	}

	pins, err := NewMemberPinStore(cfg.MemberPins)
	if err != nil {
		return nil, err
	}
	audit, err := NewAuditLogger(cfg.AuditLog)
	if err != nil {
		return nil, err
	}

	u, err := user.Current()
	if err != nil {
		return nil, fmt.Errorf("lookup current user: %w", err)
	}
	shellPath := resolveUserShell(u.Username)

	return &SSHServer{
		cfg:           cfg,
		hostSigner:    signer,
		pins:          pins,
		audit:         audit,
		nonces:        opts.NonceCache,
		opts:          opts,
		effectiveUser: u.Username,
		homeDir:       u.HomeDir,
		userShell:     shellPath,
		pendingSem:    make(chan struct{}, cfg.MaxPendingHandshakes),
		connSem:       make(chan struct{}, cfg.MaxConns),
		sessionSem:    make(chan struct{}, cfg.MaxSessions),
		peerCounts:    make(map[string]int),
	}, nil
}

func resolveUserShell(username string) string {
	if s := strings.TrimSpace(os.Getenv("SHELL")); s != "" && filepath.IsAbs(s) {
		if info, err := os.Stat(s); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return s
		}
	}
	for _, cand := range []string{"/bin/zsh", "/bin/bash", "/bin/sh"} {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand
		}
	}
	return "/bin/sh"
}

func openHardenedUnixListener(sockPath string) (net.Listener, func(), error) {
	cleanPath, err := validateUnixSocketPath(sockPath)
	if err != nil {
		return nil, nil, err
	}
	if err := ensurePrivateDir(filepath.Dir(cleanPath)); err != nil {
		return nil, nil, err
	}

	if info, err := os.Lstat(cleanPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, nil, fmt.Errorf("refusing to bind Unix socket over symlink %q", cleanPath)
		}
		if info.Mode()&os.ModeSocket == 0 {
			return nil, nil, fmt.Errorf("refusing to remove non-socket file %q", cleanPath)
		}
		if probe, dialErr := net.DialTimeout("unix", cleanPath, 100*time.Millisecond); dialErr == nil {
			_ = probe.Close()
			return nil, nil, fmt.Errorf("refusing to replace active Unix socket %q", cleanPath)
		}
		if err := os.Remove(cleanPath); err != nil {
			return nil, nil, fmt.Errorf("remove stale socket %q: %w", cleanPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("lstat socket %q: %w", cleanPath, err)
	}

	ln, err := net.Listen("unix", cleanPath)
	if err != nil {
		return nil, nil, fmt.Errorf("listen unix %q: %w", cleanPath, err)
	}
	if err := os.Chmod(cleanPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(cleanPath)
		return nil, nil, fmt.Errorf("chmod 0600 %q: %w", cleanPath, err)
	}
	info, err := os.Lstat(cleanPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		_ = ln.Close()
		_ = os.Remove(cleanPath)
		return nil, nil, fmt.Errorf("socket permission verification failed for %q", cleanPath)
	}

	cleanup := func() {
		_ = ln.Close()
		if st, err := os.Lstat(cleanPath); err == nil && st.Mode()&os.ModeSocket != 0 {
			_ = os.Remove(cleanPath)
		}
	}
	return ln, cleanup, nil
}

// Serve accepts connections on ln until ctx is canceled, draining active goroutines cleanly.
func (s *SSHServer) Serve(ctx context.Context, ln net.Listener) error {
	// Reset process umask to 0022 for spawned child sessions. Every hogman-ssh state/config/audit
	// file is created with explicit 0600/0700 modes inside verified 0700 directories.
	unix.Umask(0o022)

	var wg sync.WaitGroup
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *SSHServer) acquirePeerSlot(peerID string) bool {
	select {
	case s.connSem <- struct{}{}:
	default:
		return false
	}
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if s.peerCounts[peerID] >= s.cfg.MaxConnsPerPeer {
		<-s.connSem
		return false
	}
	s.peerCounts[peerID]++
	return true
}

func (s *SSHServer) releasePeerSlot(peerID string) {
	s.peerMu.Lock()
	if s.peerCounts[peerID] <= 1 {
		delete(s.peerCounts, peerID)
	} else {
		s.peerCounts[peerID]--
	}
	s.peerMu.Unlock()
	<-s.connSem
}

func (s *SSHServer) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	// 1. Verify SO_PEERCRED / LOCAL_PEERCRED UID == own UID immediately on Accept.
	if err := verifyPeerCredUID(conn); err != nil {
		s.audit.LogRejected("uid-mismatch", AuditEvent{
			Event:  "rejected",
			Reason: "peercred_uid_mismatch",
		})
		return
	}

	// 2. Separate pre-auth handshake semaphore so unauthorized peers cannot starve authorized sessions.
	select {
	case s.pendingSem <- struct{}{}:
	default:
		s.audit.LogRejected("pending-full", AuditEvent{
			Event:  "rejected",
			Reason: "max_pending_handshakes_reached",
		})
		return
	}
	pendingReleased := false
	releasePending := func() {
		if !pendingReleased {
			pendingReleased = true
			<-s.pendingSem
		}
	}
	defer releasePending()

	// 3. Read & verify HGPI\x01 Authenticate-then-Parse preamble + nonce replay check.
	id, err := ReadAndVerifyPreamble(conn, s.cfg.PeerIdentityKey, s.nonces, s.opts.NowFn)
	if err != nil {
		s.audit.LogRejected("preamble-fail", AuditEvent{
			Event:  "rejected",
			Reason: "preamble_invalid: " + err.Error(),
		})
		return
	}

	// 4. Authorize against allowed_group_ids, expected_service, allowed rules, and member_id TOFU pins.
	_, err = s.cfg.Authorize(id, s.pins)
	if err != nil {
		reason := "unauthorized"
		if errors.Is(err, ErrMemberPinMismatch) {
			reason = "member_pin_mismatch"
		}
		s.audit.LogRejected(id.PeerID, s.baseAuditEvent(id, "rejected", reason))
		return
	}

	// 5. Acquire authenticated connection + per-peer cap before ssh.NewServerConn.
	if !s.acquirePeerSlot(id.PeerID) {
		s.audit.LogRejected(id.PeerID, s.baseAuditEvent(id, "rejected", "max_conns_reached"))
		return
	}
	defer s.releasePeerSlot(id.PeerID)

	// 6. SSH server handshake under strict 10s deadline with curated modern crypto only.
	if err := conn.SetDeadline(s.opts.NowFn().Add(sshHandshakeTimeout)); err != nil {
		return
	}

	var requestedUser string
	sshCfg := &ssh.ServerConfig{
		Config: ssh.Config{
			KeyExchanges: []string{
				ssh.KeyExchangeMLKEM768X25519,
				ssh.KeyExchangeCurve25519,
			},
			Ciphers: []string{
				ssh.CipherChaCha20Poly1305,
				ssh.CipherAES256GCM,
				ssh.CipherAES128GCM,
			},
			MACs: []string{
				ssh.HMACSHA256ETM,
				ssh.HMACSHA512ETM,
			},
		},
		NoClientAuth:  true,
		MaxAuthTries:  2,
		ServerVersion: "SSH-2.0-hogman-ssh",
		NoClientAuthCallback: func(meta ssh.ConnMetadata) (*ssh.Permissions, error) {
			reqUser := strings.TrimSpace(meta.User())
			requestedUser = reqUser
			if strings.EqualFold(reqUser, "root") {
				s.audit.LogRejected(id.PeerID, AuditEvent{
					Event:         "rejected",
					GroupID:       id.GroupID,
					Pen:           id.Pen,
					Service:       id.Service,
					Handle:        derefStr(id.Handle),
					Device:        derefStr(id.Device),
					PeerID:        id.PeerID,
					MemberID:      derefStr(id.MemberID),
					RequestedUser: reqUser,
					EffectiveUser: s.effectiveUser,
					Reason:        "root_user_forbidden",
				})
				return nil, errors.New("root login is not permitted on unprivileged hogman-ssh")
			}
			return &ssh.Permissions{}, nil
		},
		BannerCallback: func(meta ssh.ConnMetadata) string {
			reqUser := strings.TrimSpace(meta.User())
			if reqUser != "" && reqUser != s.effectiveUser && !strings.EqualFold(reqUser, "root") {
				return fmt.Sprintf("hogman-ssh: connected as host user %q (requested %q)\r\n", s.effectiveUser, reqUser)
			}
			return ""
		},
	}
	sshCfg.AddHostKey(s.hostSigner)

	sshConn, chans, reqs, err := ssh.NewServerConn(conn, sshCfg)
	if err != nil {
		s.audit.LogRejected(id.PeerID, s.baseAuditEvent(id, "ssh_handshake_failed", err.Error()))
		return
	}
	// Clear handshake deadline immediately so active interactive sessions never time out at 10s.
	_ = conn.SetDeadline(time.Time{})
	releasePending()

	connStart := s.opts.NowFn()
	evStart := s.baseAuditEvent(id, "conn_open", "")
	evStart.RequestedUser = requestedUser
	evStart.EffectiveUser = s.effectiveUser
	s.audit.Log(evStart)

	connCtx, cancelConn := context.WithCancel(ctx)
	defer cancelConn()

	// Watch transport disconnect (including Layer-0 hogman kick / revocation closing the UDS).
	go func() {
		_ = sshConn.Wait()
		cancelConn()
	}()
	go func() {
		<-connCtx.Done()
		_ = sshConn.Close()
	}()

	// Periodic SSH keepalives (beats hogman-hostd's 30m stream idle timeout and detects dead peers).
	go s.runKeepalives(connCtx, sshConn)

	// Explicitly service global requests: accept keepalive, reject & audit tcpip-forward / streamlocal.
	go s.handleGlobalRequests(connCtx, id, requestedUser, reqs)

	fwdSem := make(chan struct{}, s.cfg.MaxForwardsPerConn)
	var chanWG sync.WaitGroup
	for newChan := range chans {
		switch newChan.ChannelType() {
		case "session":
			chanWG.Add(1)
			go func(nc ssh.NewChannel) {
				defer chanWG.Done()
				s.handleSessionChannel(connCtx, id, requestedUser, nc)
			}(newChan)
		case "direct-tcpip":
			chanWG.Add(1)
			go func(nc ssh.NewChannel) {
				defer chanWG.Done()
				s.handleDirectTCPIP(connCtx, id, requestedUser, nc, fwdSem)
			}(newChan)
		default:
			_ = newChan.Reject(ssh.UnknownChannelType, "channel type not permitted")
			ev := s.baseAuditEvent(id, "channel_rejected", "unsupported_channel: "+newChan.ChannelType())
			ev.RequestedUser = requestedUser
			ev.EffectiveUser = s.effectiveUser
			s.audit.LogRejected(id.PeerID, ev)
		}
	}

	cancelConn()
	chanWG.Wait()

	evEnd := s.baseAuditEvent(id, "conn_close", "")
	evEnd.RequestedUser = requestedUser
	evEnd.EffectiveUser = s.effectiveUser
	evEnd.DurationMS = s.opts.NowFn().Sub(connStart).Milliseconds()
	s.audit.Log(evEnd)
}

func (s *SSHServer) runKeepalives(ctx context.Context, sshConn *ssh.ServerConn) {
	ticker := time.NewTicker(s.opts.KeepaliveInterval)
	defer ticker.Stop()
	missed := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			done := make(chan error, 1)
			go func() {
				_, _, err := sshConn.SendRequest("keepalive@openssh.com", true, nil)
				done <- err
			}()
			select {
			case <-ctx.Done():
				return
			case err := <-done:
				if err != nil {
					missed++
					if missed >= keepaliveMaxMissed {
						_ = sshConn.Close()
						return
					}
				} else {
					missed = 0
				}
			case <-time.After(15 * time.Second):
				missed++
				if missed >= keepaliveMaxMissed {
					_ = sshConn.Close()
					return
				}
			}
		}
	}
}

func (s *SSHServer) handleGlobalRequests(ctx context.Context, id PeerIdentity, reqUser string, reqs <-chan *ssh.Request) {
	for req := range reqs {
		switch req.Type {
		case "keepalive@openssh.com":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		case "tcpip-forward", "cancel-tcpip-forward", "streamlocal-forward@openssh.com", "cancel-streamlocal-forward@openssh.com":
			ev := s.baseAuditEvent(id, "global_request_rejected", req.Type)
			ev.RequestedUser = reqUser
			ev.EffectiveUser = s.effectiveUser
			s.audit.LogRejected(id.PeerID, ev)
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// isAllowedEnvKey strictly permits only safe terminal/locale env vars.
func isAllowedEnvKey(k string) bool {
	switch k {
	case "TERM", "LANG", "COLORTERM":
		return true
	}
	if strings.HasPrefix(k, "LC_") && len(k) > 3 && len(k) <= 32 {
		for _, r := range k[3:] {
			if !((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
				return false
			}
		}
		return true
	}
	return false
}

func (s *SSHServer) buildChildEnv(extra map[string]string) []string {
	defaultPath := "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
	if runtime.GOOS == "darwin" {
		defaultPath = "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
	}
	envMap := map[string]string{
		"HOME":    s.homeDir,
		"USER":    s.effectiveUser,
		"LOGNAME": s.effectiveUser,
		"SHELL":   s.userShell,
		"PATH":    defaultPath,
		"LANG":    "en_US.UTF-8",
	}
	for k, v := range extra {
		if isAllowedEnvKey(k) && !strings.ContainsRune(v, '\x00') && len(v) <= 256 {
			envMap[k] = v
		}
	}
	out := make([]string, 0, len(envMap))
	for k, v := range envMap {
		out = append(out, k+"="+v)
	}
	return out
}

func (s *SSHServer) handleSessionChannel(ctx context.Context, id PeerIdentity, reqUser string, nc ssh.NewChannel) {
	select {
	case s.sessionSem <- struct{}{}:
		defer func() { <-s.sessionSem }()
	default:
		_ = nc.Reject(ssh.ResourceShortage, "max_sessions reached")
		return
	}

	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()

	env := make(map[string]string)
	var usePTY bool
	var ptyCols uint32 = 80
	var ptyRows uint32 = 24
	var ptmx *os.File
	var ptmxMu sync.Mutex
	var sessWG sync.WaitGroup
	defer sessWG.Wait()
	started := false

	for req := range reqs {
		switch req.Type {
		case "env":
			var p struct {
				Name  string
				Value string
			}
			if !started && ssh.Unmarshal(req.Payload, &p) == nil && isAllowedEnvKey(p.Name) {
				env[p.Name] = p.Value
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
			} else if req.WantReply {
				_ = req.Reply(false, nil)
			}

		case "pty-req":
			if started || usePTY {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			var p struct {
				Term     string
				Cols     uint32
				Rows     uint32
				WidthPx  uint32
				HeightPx uint32
				Modes    string
			}
			if err := ssh.Unmarshal(req.Payload, &p); err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			if p.Term != "" && len(p.Term) <= 64 && !strings.ContainsRune(p.Term, '\x00') {
				env["TERM"] = p.Term
			}
			usePTY = true
			ptyCols = p.Cols
			ptyRows = p.Rows
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		case "window-change":
			var p struct {
				Cols     uint32
				Rows     uint32
				WidthPx  uint32
				HeightPx uint32
			}
			if ssh.Unmarshal(req.Payload, &p) == nil {
				ptyCols = p.Cols
				ptyRows = p.Rows
				ptmxMu.Lock()
				if ptmx != nil {
					setWinsize(ptmx, p.Cols, p.Rows)
				}
				ptmxMu.Unlock()
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		case "x11-req", "auth-agent-req@openssh.com":
			ev := s.baseAuditEvent(id, "request_rejected", req.Type)
			ev.RequestedUser = reqUser
			ev.EffectiveUser = s.effectiveUser
			s.audit.LogRejected(id.PeerID, ev)
			if req.WantReply {
				_ = req.Reply(false, nil)
			}

		case "shell":
			if started {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			started = true
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			sessWG.Add(1)
			go func() {
				defer sessWG.Done()
				defer ch.Close()
				s.runShellOrExec(ctx, id, reqUser, ch, "shell", "", usePTY, ptyCols, ptyRows, env, &ptmxMu, &ptmx)
			}()

		case "exec":
			if started {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			var p struct {
				Command string
			}
			if err := ssh.Unmarshal(req.Payload, &p); err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			started = true
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			sessWG.Add(1)
			go func(cmdStr string) {
				defer sessWG.Done()
				defer ch.Close()
				s.runShellOrExec(ctx, id, reqUser, ch, "exec", cmdStr, usePTY, ptyCols, ptyRows, env, &ptmxMu, &ptmx)
			}(p.Command)

		case "subsystem":
			if started {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			var p struct {
				Name string
			}
			if err := ssh.Unmarshal(req.Payload, &p); err != nil || p.Name != "sftp" {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			started = true
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			sessWG.Add(1)
			go func() {
				defer sessWG.Done()
				defer ch.Close()
				s.runSFTP(ctx, id, reqUser, ch)
			}()

		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func (s *SSHServer) runShellOrExec(
	ctx context.Context,
	id PeerIdentity,
	reqUser string,
	ch ssh.Channel,
	sessionType string,
	command string,
	usePTY bool,
	cols, rows uint32,
	env map[string]string,
	ptmxMu *sync.Mutex,
	ptmxRef **os.File,
) {
	start := s.opts.NowFn()
	evOpen := s.baseAuditEvent(id, "session_start", "")
	evOpen.RequestedUser = reqUser
	evOpen.EffectiveUser = s.effectiveUser
	evOpen.SessionType = sessionType
	s.audit.Log(evOpen)

	var cmd *exec.Cmd
	if sessionType == "shell" {
		cmd = exec.Command(s.userShell, "-l")
	} else {
		cmd = exec.Command(s.userShell, "-c", command)
	}
	cmd.Dir = s.homeDir
	cmd.Env = s.buildChildEnv(env)

	exitCode := 1
	defer func() {
		evClose := s.baseAuditEvent(id, "session_end", "")
		evClose.RequestedUser = reqUser
		evClose.EffectiveUser = s.effectiveUser
		evClose.SessionType = sessionType
		evClose.DurationMS = s.opts.NowFn().Sub(start).Milliseconds()
		ec := exitCode
		evClose.ExitCode = &ec
		s.audit.Log(evClose)
	}()

	if usePTY {
		ptmx, pts, err := openPTY()
		if err != nil {
			_, _ = io.WriteString(ch.Stderr(), "hogman-ssh: pty open failed\r\n")
			sendExitStatus(ch, 1)
			return
		}
		setWinsize(ptmx, cols, rows)

		cmd.Stdin = pts
		cmd.Stdout = pts
		cmd.Stderr = pts
		// PTY sessions MUST set Setsid+Setctty (never Setsid+Setpgid which returns EPERM).
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Setsid:  true,
			Setctty: true,
			Ctty:    0,
		}

		if err := cmd.Start(); err != nil {
			_ = pts.Close()
			_ = ptmx.Close()
			_, _ = io.WriteString(ch.Stderr(), "hogman-ssh: start failed\r\n")
			sendExitStatus(ch, 1)
			return
		}
		// Close slave PTY FD in parent immediately after Start so master sees EOF on child exit.
		_ = pts.Close()

		ptmxMu.Lock()
		*ptmxRef = ptmx
		ptmxMu.Unlock()
		defer func() {
			ptmxMu.Lock()
			*ptmxRef = nil
			ptmxMu.Unlock()
			_ = ptmx.Close()
		}()

		childPID := cmd.Process.Pid
		var lastProgress atomic.Int64
		lastProgress.Store(time.Now().UnixNano())
		outDone := make(chan struct{})
		go func() {
			defer close(outDone)
			buf := make([]byte, 8*1024)
			for {
				n, rErr := ptmx.Read(buf)
				if n > 0 {
					lastProgress.Store(time.Now().UnixNano())
					written := 0
					for written < n {
						w, wErr := ch.Write(buf[written:n])
						if w > 0 {
							written += w
							lastProgress.Store(time.Now().UnixNano())
						}
						if wErr != nil {
							return
						}
					}
				}
				if rErr != nil {
					return
				}
			}
		}()
		go func() {
			_, _ = io.Copy(ptmx, ch)
		}()

		// Kill entire session (sid == childPID) BEFORE reaping cmd.Wait() if transport drops.
		var killed atomic.Bool
		doneWait := make(chan struct{})
		killDone := make(chan struct{})
		go func() {
			defer close(killDone)
			select {
			case <-ctx.Done():
				if killed.CompareAndSwap(false, true) {
					killSessionProcesses(childPID, true, ptmx, s.opts.KillGrace)
				}
				_ = ptmx.Close()
			case <-doneWait:
			}
		}()

		waitErr := cmd.Wait()
		close(doneWait)
		<-killDone
		// Guarantee session kill if transport canceled right as cmd.Wait() returned.
		if ctx.Err() != nil && killed.CompareAndSwap(false, true) {
			killSessionProcesses(childPID, true, ptmx, s.opts.KillGrace)
		}
		// Idle-based PTY output drain on clean exit (never truncate active output on a fixed
		// short timer, while still bounding an idle background child holding the slave PTY open).
		if ctx.Err() == nil {
			drainStart := time.Now()
			lastProgress.Store(drainStart.UnixNano())
			tick := time.NewTicker(25 * time.Millisecond)
			for draining := true; draining; {
				select {
				case <-outDone:
					draining = false
				case <-ctx.Done():
					draining = false
				case now := <-tick.C:
					if now.Sub(drainStart) >= s.opts.PTYDrainMax {
						draining = false
					} else if now.Sub(time.Unix(0, lastProgress.Load())) >= s.opts.PTYDrainIdle {
						draining = false
					}
				}
			}
			tick.Stop()
		}
		_ = ptmx.Close()
		<-outDone

		exitCode = extractExitCode(waitErr)
		sendExitStatus(ch, exitCode)
		return
	}

	// Non-PTY exec / shell: Setpgid only (never kill hogman-ssh's own session ID!).
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		sendExitStatus(ch, 1)
		return
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdinPipe.Close()
		sendExitStatus(ch, 1)
		return
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		_ = stdinPipe.Close()
		_ = stdoutPipe.Close()
		sendExitStatus(ch, 1)
		return
	}

	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		_ = stdoutPipe.Close()
		_ = stderrPipe.Close()
		sendExitStatus(ch, 1)
		return
	}

	childPID := cmd.Process.Pid
	// On SSH_MSG_CHANNEL_EOF, close child stdin pipe only so stdout/stderr still drain cleanly.
	go func() {
		_, _ = io.Copy(stdinPipe, ch)
		_ = stdinPipe.Close()
	}()

	var ioWG sync.WaitGroup
	ioWG.Add(2)
	go func() {
		defer ioWG.Done()
		_, _ = io.Copy(ch, stdoutPipe)
	}()
	go func() {
		defer ioWG.Done()
		_, _ = io.Copy(ch.Stderr(), stderrPipe)
	}()

	doneWait := make(chan struct{})
	killDone := make(chan struct{})
	go func() {
		defer close(killDone)
		select {
		case <-ctx.Done():
			killSessionProcesses(childPID, false, nil, s.opts.KillGrace)
		case <-doneWait:
		}
	}()

	// Drain stdout/stderr before cmd.Wait() (per os/exec StdoutPipe contract).
	ioWG.Wait()
	waitErr := cmd.Wait()
	close(doneWait)
	<-killDone

	exitCode = extractExitCode(waitErr)
	sendExitStatus(ch, exitCode)
}

func (s *SSHServer) runSFTP(ctx context.Context, id PeerIdentity, reqUser string, ch ssh.Channel) {
	start := s.opts.NowFn()
	evOpen := s.baseAuditEvent(id, "session_start", "")
	evOpen.RequestedUser = reqUser
	evOpen.EffectiveUser = s.effectiveUser
	evOpen.SessionType = "sftp"
	s.audit.Log(evOpen)

	srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(s.homeDir))
	if err != nil {
		sendExitStatus(ch, 1)
		return
	}

	done := make(chan struct{})
	cancelDone := make(chan struct{})
	go func() {
		defer close(cancelDone)
		select {
		case <-ctx.Done():
			_ = srv.Close()
		case <-done:
		}
	}()

	serveErr := srv.Serve()
	close(done)
	<-cancelDone

	exitCode := 0
	if serveErr != nil && !errors.Is(serveErr, io.EOF) {
		exitCode = 1
	}
	// Send exit-status BEFORE closing srv (pkg/sftp's srv.Close closes the underlying ssh.Channel;
	// OpenSSH 9+ SFTP-mode scp exits 1 if exit-status=0 is not received before channel close).
	sendExitStatus(ch, exitCode)
	_ = srv.Close()

	evClose := s.baseAuditEvent(id, "session_end", "")
	evClose.RequestedUser = reqUser
	evClose.EffectiveUser = s.effectiveUser
	evClose.SessionType = "sftp"
	evClose.DurationMS = s.opts.NowFn().Sub(start).Milliseconds()
	ec := exitCode
	evClose.ExitCode = &ec
	s.audit.Log(evClose)
}

// validateLoopbackForwardTarget permits ONLY literal 127.0.0.1, literal ::1, or exact
// "localhost" (dialed directly as 127.0.0.1 with zero DNS lookup). Rejects IPv4-mapped IPv6,
// zone IDs, 0.0.0.0, ::, 127.0.0.2+, LAN/IMDS/public IPs, hostnames, and invalid ports.
func validateLoopbackForwardTarget(destAddr string, destPort uint32) (network, dialAddr string, err error) {
	if destPort == 0 || destPort > 65535 {
		return "", "", fmt.Errorf("invalid forward port %d", destPort)
	}
	if strings.EqualFold(destAddr, "localhost") {
		return "tcp4", fmt.Sprintf("127.0.0.1:%d", destPort), nil
	}
	addr, err := netip.ParseAddr(destAddr)
	if err != nil {
		return "", "", fmt.Errorf("non-literal forward target %q rejected", destAddr)
	}
	if addr.Zone() != "" || addr.Is4In6() {
		return "", "", fmt.Errorf("mapped or zoned forward target %q rejected", destAddr)
	}
	if addr == netip.MustParseAddr("127.0.0.1") {
		return "tcp4", fmt.Sprintf("127.0.0.1:%d", destPort), nil
	}
	if addr == netip.MustParseAddr("::1") {
		return "tcp6", fmt.Sprintf("[::1]:%d", destPort), nil
	}
	return "", "", fmt.Errorf("non-loopback forward target %q rejected", destAddr)
}

func (s *SSHServer) handleDirectTCPIP(ctx context.Context, id PeerIdentity, reqUser string, nc ssh.NewChannel, fwdSem chan struct{}) {
	if !s.cfg.AllowLoopbackForward {
		_ = nc.Reject(ssh.Prohibited, "tcp forwarding disabled")
		ev := s.baseAuditEvent(id, "forward_rejected", "forwarding_disabled")
		ev.RequestedUser = reqUser
		ev.EffectiveUser = s.effectiveUser
		s.audit.LogRejected(id.PeerID, ev)
		return
	}

	var payload struct {
		DestAddr   string
		DestPort   uint32
		OriginAddr string
		OriginPort uint32
	}
	if err := ssh.Unmarshal(nc.ExtraData(), &payload); err != nil {
		_ = nc.Reject(ssh.Prohibited, "invalid direct-tcpip payload")
		return
	}

	network, dialAddr, err := validateLoopbackForwardTarget(payload.DestAddr, payload.DestPort)
	if err != nil {
		_ = nc.Reject(ssh.Prohibited, err.Error())
		ev := s.baseAuditEvent(id, "forward_rejected", err.Error())
		ev.RequestedUser = reqUser
		ev.EffectiveUser = s.effectiveUser
		ev.Target = fmt.Sprintf("%s:%d", payload.DestAddr, payload.DestPort)
		s.audit.LogRejected(id.PeerID, ev)
		return
	}

	select {
	case fwdSem <- struct{}{}:
		defer func() { <-fwdSem }()
	default:
		_ = nc.Reject(ssh.ResourceShortage, "max_forwards_per_conn reached")
		return
	}

	dialCtx, cancelDial := context.WithTimeout(ctx, forwardDialTimeout)
	defer cancelDial()
	var d net.Dialer
	targetConn, err := d.DialContext(dialCtx, network, dialAddr)
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	defer targetConn.Close()

	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	go ssh.DiscardRequests(reqs)

	start := s.opts.NowFn()
	evOpen := s.baseAuditEvent(id, "session_start", "")
	evOpen.RequestedUser = reqUser
	evOpen.EffectiveUser = s.effectiveUser
	evOpen.SessionType = "forward"
	evOpen.Target = dialAddr
	s.audit.Log(evOpen)

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = targetConn.Close()
			_ = ch.Close()
		case <-done:
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(targetConn, ch)
		if tc, ok := targetConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(ch, targetConn)
		_ = ch.CloseWrite()
	}()
	wg.Wait()
	close(done)

	evClose := s.baseAuditEvent(id, "session_end", "")
	evClose.RequestedUser = reqUser
	evClose.EffectiveUser = s.effectiveUser
	evClose.SessionType = "forward"
	evClose.Target = dialAddr
	evClose.DurationMS = s.opts.NowFn().Sub(start).Milliseconds()
	s.audit.Log(evClose)
}

func (s *SSHServer) baseAuditEvent(id PeerIdentity, event, reason string) AuditEvent {
	return AuditEvent{
		Event:    event,
		GroupID:  id.GroupID,
		Pen:      id.Pen,
		Service:  id.Service,
		Handle:   derefStr(id.Handle),
		Device:   derefStr(id.Device),
		PeerID:   id.PeerID,
		MemberID: derefStr(id.MemberID),
		Reason:   reason,
	}
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func sendExitStatus(ch ssh.Channel, code int) {
	if code < 0 {
		code = 1
	}
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], uint32(code))
	_, _ = ch.SendRequest("exit-status", false, payload[:])
}

func extractExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return 1
}

// InitHost creates ~/.hogman-ssh (0700), ~/.hogman-ssh/run (0700), peer_identity.key (0600, 32B),
// host_ed25519_key (0600), and template config.toml (0600). With rotateKey=true, atomically rotates
// peer_identity.key without touching host_ed25519_key or config.toml.
func InitHost(baseDir string, rotateKey bool) (keyPath, hostKeyPath, cfgPath, sockPath string, err error) {
	cleanBase, err := validateCleanAbsPath("base dir", baseDir)
	if err != nil {
		return "", "", "", "", err
	}
	runDir := filepath.Join(cleanBase, "run")
	sockPath, err = validateUnixSocketPath(filepath.Join(runDir, "hogman-ssh.sock"))
	if err != nil {
		return "", "", "", "", err
	}
	keyPath = filepath.Join(runDir, "peer_identity.key")
	hostKeyPath = filepath.Join(cleanBase, "host_ed25519_key")
	cfgPath = filepath.Join(cleanBase, "config.toml")

	if err := ensurePrivateDir(cleanBase); err != nil {
		return "", "", "", "", err
	}
	if err := ensurePrivateDir(runDir); err != nil {
		return "", "", "", "", err
	}

	rawKey := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, rawKey); err != nil {
		return "", "", "", "", fmt.Errorf("generate peer_identity.key: %w", err)
	}
	if rotateKey {
		if err := writeAtomicFile0600(keyPath, rawKey, false); err != nil {
			return "", "", "", "", fmt.Errorf("rotate peer_identity.key: %w", err)
		}
		return keyPath, hostKeyPath, cfgPath, sockPath, nil
	}

	if _, err := os.Lstat(keyPath); errors.Is(err, os.ErrNotExist) {
		if err := writeAtomicFile0600(keyPath, rawKey, true); err != nil {
			return "", "", "", "", fmt.Errorf("create peer_identity.key: %w", err)
		}
	} else if err == nil {
		if _, err := readPeerIdentityKey(keyPath); err != nil {
			return "", "", "", "", fmt.Errorf("existing peer_identity.key invalid: %w", err)
		}
	} else {
		return "", "", "", "", err
	}

	if _, err := os.Lstat(hostKeyPath); errors.Is(err, os.ErrNotExist) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return "", "", "", "", fmt.Errorf("generate ed25519 host key: %w", err)
		}
		pemBlock, err := ssh.MarshalPrivateKey(priv, "hogman-ssh host key")
		if err != nil {
			return "", "", "", "", fmt.Errorf("marshal ed25519 host key: %w", err)
		}
		if err := writeAtomicFile0600(hostKeyPath, pem.EncodeToMemory(pemBlock), true); err != nil {
			return "", "", "", "", fmt.Errorf("write host_ed25519_key: %w", err)
		}
	} else if err != nil {
		return "", "", "", "", err
	}

	if _, err := os.Lstat(cfgPath); errors.Is(err, os.ErrNotExist) {
		tmpl := fmt.Sprintf(`# hogman-ssh host configuration (mode 0600)
socket = %q
peer_identity_key = %q
host_key = %q
audit_log = %q
member_pins = %q

# Required: 64-hex pen group_id(s) from 'hogman status --json'
allowed_group_ids = []

# Optional: pin to a specific listener service slug (e.g. "home-server")
# expected_service = "home-server"

# Required: explicit allowed users/devices (@alice, @alice/laptop, member:<32-hex>, peer:<64-hex>).
# Empty list fails closed. Never accepts "all" or wildcards.
allowed = []

allow_loopback_forward = true
max_pending_handshakes = 32
max_conns = 16
max_conns_per_peer = 4
max_sessions = 32
max_forwards_per_conn = 64
`, sockPath, keyPath, hostKeyPath, filepath.Join(cleanBase, "audit.log"), filepath.Join(cleanBase, "member_pins.json"))
		if err := writeAtomicFile0600(cfgPath, []byte(tmpl), true); err != nil {
			return "", "", "", "", fmt.Errorf("write config.toml template: %w", err)
		}
	} else if err != nil {
		return "", "", "", "", err
	}

	return keyPath, hostKeyPath, cfgPath, sockPath, nil
}

func runInitHost(args []string) error {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("init-host", flag.ContinueOnError)
	baseDir := fs.String("dir", filepath.Join(homeDir, ".hogman-ssh"), "Base directory for hogman-ssh state (outside ~/.hogman)")
	rotateKey := fs.Bool("rotate-key", false, "Atomically rotate peer_identity.key without modifying host_ed25519_key or config.toml")
	if err := fs.Parse(args); err != nil {
		return err
	}
	expBase, err := expandUserHomePath(*baseDir, homeDir)
	if err != nil {
		return err
	}
	keyPath, hostKeyPath, cfgPath, sockPath, err := InitHost(expBase, *rotateKey)
	if err != nil {
		return err
	}
	if *rotateKey {
		fmt.Printf("Rotated peer_identity_key: %s\n", keyPath)
		fmt.Println("Both hogman-daemon and hogman-ssh serve pick up the new key on the next connection with no restart.")
		return nil
	}
	fmt.Printf("Initialized hogman-ssh host state:\n  config:   %s\n  key:      %s\n  host_key: %s\n  socket:   %s\n\n", cfgPath, keyPath, hostKeyPath, sockPath)
	fmt.Println("Next steps:")
	fmt.Printf("  1. Edit %s and set allowed_group_ids and allowed (e.g. [\"@alice\"]).\n", cfgPath)
	fmt.Println("  2. Add this block to ~/.config/hogman/hogman.toml and run 'hogman apply':")
	fmt.Println()
	fmt.Println("[services.ssh]")
	fmt.Printf("exec = [\"{home}/.local/bin/hogman-ssh\", \"serve\", \"--config\", %q]\n\n", cfgPath)
	fmt.Println("[pens.<your-pen>.listeners.<this-host-slug>]")
	fmt.Printf("target = %q\n", sockPath)
	fmt.Printf("peer_identity_key = %q\n", keyPath)
	fmt.Println("allow = \"all\"")
	fmt.Println("direct_only = false")
	return nil
}

func runServe(args []string) error {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgFlag := fs.String("config", filepath.Join(homeDir, ".hogman-ssh", "config.toml"), "Path to hogman-ssh config.toml (mode 0600)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfgPath, err := expandUserHomePath(*cfgFlag, homeDir)
	if err != nil {
		return err
	}
	data, err := openPrivateFileNoFollow(cfgPath, 256*1024)
	if err != nil {
		return fmt.Errorf("load config %q: %w", cfgPath, err)
	}
	cfg, err := ParseConfigBytes(data, homeDir)
	if err != nil {
		return fmt.Errorf("invalid config %q: %w", cfgPath, err)
	}
	srv, err := NewSSHServer(cfg, ServerOptions{})
	if err != nil {
		return err
	}
	ln, cleanup, err := openHardenedUnixListener(cfg.Socket)
	if err != nil {
		return err
	}
	defer cleanup()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	fmt.Fprintf(os.Stderr, "hogman-ssh serve listening on %s (user=%s, groups=%d, rules=%d)\n",
		cfg.Socket, srv.effectiveUser, len(cfg.AllowedGroupIDs), len(cfg.Allowed))
	return srv.Serve(ctx, ln)
}
