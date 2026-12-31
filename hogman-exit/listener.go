package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ListenTarget describes a validated listener specification.
type ListenTarget struct {
	Network string // "unix", "tcp4", or "tcp6"
	Address string
}

// ParseListenTarget validates --listen strictly fail-closed.
// Only an absolute Unix domain socket path OR literal loopback TCP
// (127.0.0.1:<port> or [::1]:<port>) is accepted.
func ParseListenTarget(raw string) (ListenTarget, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ListenTarget{}, errors.New("--listen is required")
	}
	if strings.ContainsRune(s, '\x00') {
		return ListenTarget{}, errors.New("--listen contains NUL byte")
	}

	if strings.HasPrefix(s, "/") {
		// Reject any ".." path traversal segments before cleaning.
		for _, seg := range strings.Split(s, "/") {
			if seg == ".." {
				return ListenTarget{}, fmt.Errorf("--listen Unix path %q must not contain '..' segments", raw)
			}
		}
		cleaned := filepath.Clean(s)
		if cleaned == "/" {
			return ListenTarget{}, errors.New("--listen Unix path cannot be root directory")
		}
		// macOS sun_path is 104 bytes; Linux is 108 bytes. Leave room for NUL terminator.
		if len(cleaned) >= 103 {
			return ListenTarget{}, fmt.Errorf("--listen Unix path is too long (%d bytes; max 102)", len(cleaned))
		}
		return ListenTarget{Network: "unix", Address: cleaned}, nil
	}

	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return ListenTarget{}, fmt.Errorf("invalid --listen %q: expected absolute Unix socket path or 127.0.0.1:<port> / [::1]:<port>", raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return ListenTarget{}, fmt.Errorf("invalid --listen port %q", portStr)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return ListenTarget{}, fmt.Errorf("invalid --listen host %q: must be literal 127.0.0.1 or ::1 (no hostnames)", host)
	}
	if addr.Zone() != "" {
		return ListenTarget{}, fmt.Errorf("invalid --listen host %q: zone IDs are not supported", host)
	}
	if addr == netip.MustParseAddr("127.0.0.1") {
		return ListenTarget{Network: "tcp4", Address: net.JoinHostPort("127.0.0.1", portStr)}, nil
	}
	if addr == netip.MustParseAddr("::1") {
		return ListenTarget{Network: "tcp6", Address: net.JoinHostPort("::1", portStr)}, nil
	}
	return ListenTarget{}, fmt.Errorf("refusing non-loopback --listen address %q (only 127.0.0.1, [::1], or an absolute Unix socket path is allowed)", raw)
}

// OpenListener binds a hardened Unix socket (0600 inside 0700 non-symlink dir)
// or strict loopback TCP listener. Returns the listener and a cleanup func.
func OpenListener(target ListenTarget) (net.Listener, func(), error) {
	if target.Network != "unix" {
		ln, err := net.Listen(target.Network, target.Address)
		if err != nil {
			return nil, nil, err
		}
		return ln, func() { _ = ln.Close() }, nil
	}

	sockPath := target.Address
	if err := ensurePrivateUnixDir(filepath.Dir(sockPath)); err != nil {
		return nil, nil, err
	}

	// Refuse to follow or unlink symlinks or non-socket files at sockPath.
	if info, err := os.Lstat(sockPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, nil, fmt.Errorf("refusing to bind Unix socket over symlink %q", sockPath)
		}
		if info.Mode()&os.ModeSocket == 0 {
			return nil, nil, fmt.Errorf("refusing to remove non-socket file at %q", sockPath)
		}
		// Refuse to clobber an actively listening socket; only remove stale sockets.
		if probe, dialErr := net.DialTimeout("unix", sockPath, 100*time.Millisecond); dialErr == nil {
			_ = probe.Close()
			return nil, nil, fmt.Errorf("refusing to replace active Unix socket %q", sockPath)
		}
		if err := os.Remove(sockPath); err != nil {
			return nil, nil, fmt.Errorf("removing stale socket %q: %w", sockPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("stat socket path %q: %w", sockPath, err)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, nil, fmt.Errorf("listening on unix %q: %w", sockPath, err)
	}
	// Restrict socket file permissions to owner-only 0600 inside the 0700 parent dir.
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, nil, fmt.Errorf("chmod 0600 on %q: %w", sockPath, err)
	}

	// Verify final socket is not a symlink and has expected mode.
	info, err := os.Lstat(sockPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, nil, fmt.Errorf("socket permission verification failed for %q", sockPath)
	}

	cleanup := func() {
		_ = ln.Close()
		if st, err := os.Lstat(sockPath); err == nil && st.Mode()&os.ModeSocket != 0 {
			_ = os.Remove(sockPath)
		}
	}
	return ln, cleanup, nil
}

// ensurePrivateUnixDir validates that dir (and existing parent path components up to dir)
// is not a symlink and ensures dir exists as an owner-only 0700 directory.
func ensurePrivateUnixDir(dir string) error {
	cleanDir := filepath.Clean(dir)
	if cleanDir == "/" {
		return errors.New("refusing to place Unix socket directly in /")
	}

	// Check existing components for symlinks on the leaf dir itself.
	if info, err := os.Lstat(cleanDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing Unix socket parent symlink %q", cleanDir)
		}
		if !info.IsDir() {
			return fmt.Errorf("Unix socket parent %q is not a directory", cleanDir)
		}
		if err := verifyDirOwnerAndPerms(cleanDir, info); err != nil {
			return err
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat socket parent %q: %w", cleanDir, err)
	}

	// Walk up to find the nearest existing ancestor; refuse if that ancestor is a symlink
	// or non-directory, then create each missing child component one by one with mode 0700.
	var missing []string
	cur := cleanDir
	for {
		info, err := os.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing Unix socket creation under symlink ancestor %q", cur)
			}
			if !info.IsDir() {
				return fmt.Errorf("Unix socket ancestor %q is not a directory", cur)
			}
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat socket ancestor %q: %w", cur, err)
		}
		missing = append(missing, cur)
		next := filepath.Dir(cur)
		if next == cur {
			return fmt.Errorf("cannot locate existing ancestor for %q", cleanDir)
		}
		cur = next
	}

	for i := len(missing) - 1; i >= 0; i-- {
		seg := missing[i]
		if err := os.Mkdir(seg, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("creating socket parent dir %q: %w", seg, err)
		}
		if err := os.Chmod(seg, 0o700); err != nil {
			return fmt.Errorf("chmod 0700 on socket parent dir %q: %w", seg, err)
		}
	}
	info, err := os.Lstat(cleanDir)
	if err != nil {
		return fmt.Errorf("re-stat socket parent dir %q: %w", cleanDir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("socket parent %q changed unexpectedly", cleanDir)
	}
	return verifyDirOwnerAndPerms(cleanDir, info)
}
