//go:build unix

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	defaultAuditMaxBytes    = 10 << 20 // 10 MiB per file (x2 with .1 backup = 20 MiB cap)
	rejectAuditWindow       = 60 * time.Second
	rejectAuditMaxPerWindow = 5
	rejectAuditMaxTracked   = 4096
)

type AuditEvent struct {
	TS            string `json:"ts"`
	Event         string `json:"event"`
	GroupID       string `json:"group_id,omitempty"`
	Pen           string `json:"pen,omitempty"`
	Service       string `json:"service,omitempty"`
	Handle        string `json:"handle,omitempty"`
	Device        string `json:"device,omitempty"`
	PeerID        string `json:"peer_id,omitempty"`
	MemberID      string `json:"member_id,omitempty"`
	RequestedUser string `json:"requested_user,omitempty"`
	EffectiveUser string `json:"effective_user,omitempty"`
	SessionType   string `json:"session_type,omitempty"`
	Target        string `json:"target,omitempty"`
	DurationMS    int64  `json:"duration_ms,omitempty"`
	ExitCode      *int   `json:"exit_code,omitempty"`
	Reason        string `json:"reason,omitempty"`
	Suppressed    int    `json:"suppressed,omitempty"`
}

type rejectBucket struct {
	windowStart time.Time
	emitted     int
	suppressed  int
}

// AuditLogger writes hardened 0600 JSONL audit records with mutex-serialized rotation
// and per-peer rejection rate-limiting to resist log-rollover DoS.
type AuditLogger struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	nowFn    func() time.Time
	rejects  map[string]*rejectBucket
}

func NewAuditLogger(path string) (*AuditLogger, error) {
	return newAuditLoggerWithLimit(path, defaultAuditMaxBytes, time.Now)
}

func newAuditLoggerWithLimit(path string, maxBytes int64, nowFn func() time.Time) (*AuditLogger, error) {
	cleanPath, err := validateCleanAbsPath("audit_log", path)
	if err != nil {
		return nil, err
	}
	if err := verifyDirOwnerAndPerms(filepath.Dir(cleanPath)); err != nil {
		return nil, err
	}
	if maxBytes <= 0 {
		maxBytes = defaultAuditMaxBytes
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	l := &AuditLogger{
		path:     cleanPath,
		maxBytes: maxBytes,
		nowFn:    nowFn,
		rejects:  make(map[string]*rejectBucket),
	}
	// Verify existing file or pre-create 0600 file on startup.
	f, err := l.openAppendLocked()
	if err != nil {
		return nil, err
	}
	_ = f.Close()
	return l, nil
}

func (l *AuditLogger) openAppendLocked() (*os.File, error) {
	if err := verifyDirOwnerAndPerms(filepath.Dir(l.path)); err != nil {
		return nil, err
	}
	fd, err := unix.Open(l.path, unix.O_WRONLY|unix.O_CREAT|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log %q: %w", l.path, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("fstat audit log %q: %w", l.path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("audit log %q is not a regular file", l.path)
	}
	uid := uint32(os.Geteuid())
	if st.Uid != uid {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("audit log %q is owned by uid %d (expected %d)", l.path, st.Uid, uid)
	}
	if st.Mode&0o077 != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("audit log %q has mode %04o (must be 0600)", l.path, st.Mode&0o777)
	}
	return os.NewFile(uintptr(fd), l.path), nil
}

func (l *AuditLogger) Log(ev AuditEvent) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.writeLocked(ev)
}

// LogRejected rate-limits repeated rejection events per peerKey so an unauthorized
// peer cannot flood and roll over legitimate session history.
func (l *AuditLogger) LogRejected(peerKey string, ev AuditEvent) {
	if l == nil {
		return
	}
	if peerKey == "" {
		peerKey = "unknown"
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFn()
	b, ok := l.rejects[peerKey]
	if !ok {
		if len(l.rejects) >= rejectAuditMaxTracked {
			for k, v := range l.rejects {
				if now.Sub(v.windowStart) >= rejectAuditWindow {
					delete(l.rejects, k)
				}
			}
			if len(l.rejects) >= rejectAuditMaxTracked {
				// Bound memory even under randomized peerKey flood.
				peerKey = "_overflow"
				b, ok = l.rejects[peerKey]
			}
		}
		if !ok {
			b = &rejectBucket{windowStart: now}
			l.rejects[peerKey] = b
		}
	}

	if now.Sub(b.windowStart) >= rejectAuditWindow {
		if b.suppressed > 0 {
			ev.Suppressed = b.suppressed
		}
		b.windowStart = now
		b.emitted = 0
		b.suppressed = 0
	}
	if b.emitted >= rejectAuditMaxPerWindow {
		b.suppressed++
		return
	}
	b.emitted++
	l.writeLocked(ev)
}

func (l *AuditLogger) writeLocked(ev AuditEvent) {
	if ev.TS == "" {
		ev.TS = l.nowFn().UTC().Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	line = append(line, '\n')

	f, err := l.openAppendLocked()
	if err != nil {
		return
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err == nil && st.Size+int64(len(line)) > l.maxBytes {
		_ = f.Close()
		backup := l.path + ".1"
		if info, err := os.Lstat(backup); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return
		}
		_ = os.Rename(l.path, backup)
		f, err = l.openAppendLocked()
		if err != nil {
			return
		}
	}
	_, _ = f.Write(line)
	_ = f.Close()
}
