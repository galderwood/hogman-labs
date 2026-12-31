//go:build unix

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const maxUnixSocketPathLen = 102

// validateUnixSocketPath checks that raw is a clean absolute Unix socket path
// with no NUL bytes, no ".." segments, not "/", and <= 102 bytes (macOS sun_path limit).
func validateUnixSocketPath(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("unix socket path is required")
	}
	if strings.ContainsRune(s, '\x00') {
		return "", errors.New("unix socket path contains NUL byte")
	}
	if !strings.HasPrefix(s, "/") {
		return "", fmt.Errorf("unix socket path %q must be an absolute path (do not use unix:// prefix)", raw)
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return "", fmt.Errorf("unix socket path %q must not contain '..' segments", raw)
		}
	}
	cleaned := filepath.Clean(s)
	if cleaned == "/" {
		return "", errors.New("unix socket path cannot be /")
	}
	if len(cleaned) > maxUnixSocketPathLen {
		return "", fmt.Errorf("unix socket path %q is too long (%d bytes; max %d)", cleaned, len(cleaned), maxUnixSocketPathLen)
	}
	return cleaned, nil
}

// validateCleanAbsPath validates an absolute filesystem path with no NUL or ".." segments.
func validateCleanAbsPath(label, raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("%s is required", label)
	}
	if strings.ContainsRune(s, '\x00') {
		return "", fmt.Errorf("%s contains NUL byte", label)
	}
	if !strings.HasPrefix(s, "/") {
		return "", fmt.Errorf("%s %q must be an absolute path", label, raw)
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%s %q must not contain '..' segments", label, raw)
		}
	}
	cleaned := filepath.Clean(s)
	if cleaned == "/" {
		return "", fmt.Errorf("%s cannot be /", label)
	}
	return cleaned, nil
}

// verifyDirOwnerAndPerms checks that dir is a real directory owned by the
// current effective UID with mode 0700 (no group/other bits).
func verifyDirOwnerAndPerms(dir string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("opening private dir %q (no-follow): %w", dir, err)
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("fstat private dir %q: %w", dir, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%q is not a directory", dir)
	}
	uid := uint32(os.Geteuid())
	if st.Uid != uid {
		return fmt.Errorf("directory %q is owned by uid %d (expected %d)", dir, st.Uid, uid)
	}
	perm := st.Mode & 0o777
	if perm&0o077 != 0 {
		return fmt.Errorf("directory %q has mode %04o (must be owner-only 0700)", dir, perm)
	}
	return nil
}

// ensurePrivateDir ensures dir exists as a non-symlink 0700 directory owned by current UID.
func ensurePrivateDir(dir string) error {
	cleanDir, err := validateCleanAbsPath("directory", dir)
	if err != nil {
		return err
	}
	if info, err := os.Lstat(cleanDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink directory %q", cleanDir)
		}
		if !info.IsDir() {
			return fmt.Errorf("%q is not a directory", cleanDir)
		}
		return verifyDirOwnerAndPerms(cleanDir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("lstat %q: %w", cleanDir, err)
	}

	var missing []string
	cur := cleanDir
	for {
		info, err := os.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing to create private dir under symlink ancestor %q", cur)
			}
			if !info.IsDir() {
				return fmt.Errorf("ancestor %q is not a directory", cur)
			}
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("lstat ancestor %q: %w", cur, err)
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
			return fmt.Errorf("mkdir %q: %w", seg, err)
		}
		if err := os.Chmod(seg, 0o700); err != nil {
			return fmt.Errorf("chmod 0700 %q: %w", seg, err)
		}
	}
	return verifyDirOwnerAndPerms(cleanDir)
}

// openPrivateFileNoFollow verifies the parent directory is 0700 owned by current UID,
// opens path with O_NOFOLLOW, verifies regular file + UID + no group/other perms + size <= maxBytes,
// and reads its contents from that exact file descriptor.
func openPrivateFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	cleanPath, err := validateCleanAbsPath("file", path)
	if err != nil {
		return nil, err
	}
	if err := verifyDirOwnerAndPerms(filepath.Dir(cleanPath)); err != nil {
		return nil, err
	}
	fd, err := unix.Open(cleanPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open private file %q: %w", cleanPath, err)
	}
	f := os.NewFile(uintptr(fd), cleanPath)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("fstat %q: %w", cleanPath, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("%q is not a regular file", cleanPath)
	}
	uid := uint32(os.Geteuid())
	if st.Uid != uid {
		return nil, fmt.Errorf("file %q is owned by uid %d (expected %d)", cleanPath, st.Uid, uid)
	}
	perm := st.Mode & 0o777
	if perm&0o077 != 0 {
		return nil, fmt.Errorf("file %q has mode %04o (must be owner-only 0600)", cleanPath, perm)
	}
	if st.Size > maxBytes {
		return nil, fmt.Errorf("file %q exceeds max size (%d > %d)", cleanPath, st.Size, maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading %q: %w", cleanPath, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q grew past max size (%d)", cleanPath, maxBytes)
	}
	return data, nil
}

// readPeerIdentityKey strictly validates and reads the exact 32-byte HMAC key.
func readPeerIdentityKey(path string) ([]byte, error) {
	data, err := openPrivateFileNoFollow(path, 64)
	if err != nil {
		return nil, err
	}
	if len(data) != 32 {
		return nil, fmt.Errorf("peer_identity_key %q must be exactly 32 bytes (got %d)", path, len(data))
	}
	return data, nil
}

// writeAtomicFile0600 writes data to path with mode 0600 inside a verified 0700 parent dir.
// When exclusive is true, it fails if path already exists (using O_CREAT|O_EXCL|O_NOFOLLOW).
func writeAtomicFile0600(path string, data []byte, exclusive bool) error {
	cleanPath, err := validateCleanAbsPath("file", path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(cleanPath)
	if err := verifyDirOwnerAndPerms(dir); err != nil {
		return err
	}

	if exclusive {
		fd, err := unix.Open(cleanPath, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err != nil {
			return fmt.Errorf("create exclusive %q: %w", cleanPath, err)
		}
		f := os.NewFile(uintptr(fd), cleanPath)
		if err := unix.Fchmod(fd, 0o600); err != nil {
			_ = f.Close()
			_ = os.Remove(cleanPath)
			return fmt.Errorf("fchmod 0600 %q: %w", cleanPath, err)
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(cleanPath)
			return fmt.Errorf("write %q: %w", cleanPath, err)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(cleanPath)
			return fmt.Errorf("fsync %q: %w", cleanPath, err)
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(cleanPath)
			return err
		}
		syncDirBestEffort(dir)
		return nil
	}

	if info, err := os.Lstat(cleanPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %q", cleanPath)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular file %q", cleanPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("lstat %q: %w", cleanPath, err)
	}

	var tmpPath string
	var f *os.File
	for attempt := 0; attempt < 16; attempt++ {
		rnd, err := randomHex(8)
		if err != nil {
			return err
		}
		cand := filepath.Join(dir, "."+filepath.Base(cleanPath)+".tmp."+rnd)
		fd, err := unix.Open(cand, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if err != nil {
			return fmt.Errorf("creating temp file in %q: %w", dir, err)
		}
		if err := unix.Fchmod(fd, 0o600); err != nil {
			_ = unix.Close(fd)
			_ = os.Remove(cand)
			return fmt.Errorf("fchmod temp file: %w", err)
		}
		tmpPath = cand
		f = os.NewFile(uintptr(fd), cand)
		break
	}
	if f == nil {
		return fmt.Errorf("failed to allocate temp file in %q", dir)
	}

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("fsync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, cleanPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("atomic rename %q -> %q: %w", tmpPath, cleanPath, err)
	}
	syncDirBestEffort(dir)
	return nil
}

func syncDirBestEffort(dir string) {
	if fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); err == nil {
		_ = unix.Fsync(fd)
		_ = unix.Close(fd)
	}
}
