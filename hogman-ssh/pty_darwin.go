//go:build darwin

package main

import (
	"bytes"
	"fmt"
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func openPTY() (ptmx *os.File, pts *os.File, err error) {
	mfd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}
	cleanupMaster := true
	defer func() {
		if cleanupMaster {
			_ = unix.Close(mfd)
		}
	}()

	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(mfd), uintptr(unix.TIOCPTYGRANT), 0); errno != 0 {
		return nil, nil, fmt.Errorf("TIOCPTYGRANT: %w", errno)
	}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(mfd), uintptr(unix.TIOCPTYUNLK), 0); errno != 0 {
		return nil, nil, fmt.Errorf("TIOCPTYUNLK: %w", errno)
	}

	var nameBuf [128]byte
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(mfd), uintptr(unix.TIOCPTYGNAME), uintptr(unsafe.Pointer(&nameBuf[0]))); errno != 0 {
		return nil, nil, fmt.Errorf("TIOCPTYGNAME: %w", errno)
	}
	idx := bytes.IndexByte(nameBuf[:], 0)
	if idx <= 0 {
		return nil, nil, fmt.Errorf("TIOCPTYGNAME returned empty path")
	}
	slavePath := string(nameBuf[:idx])

	sfd, err := unix.Open(slavePath, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open slave pty %q: %w", slavePath, err)
	}
	cleanupMaster = false
	return os.NewFile(uintptr(mfd), "/dev/ptmx"), os.NewFile(uintptr(sfd), slavePath), nil
}

func setWinsize(ptmx *os.File, cols, rows uint32) {
	if ptmx == nil {
		return
	}
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}
	if cols > 65535 {
		cols = 65535
	}
	if rows > 65535 {
		rows = 65535
	}
	ws := &unix.Winsize{
		Row: uint16(rows),
		Col: uint16(cols),
	}
	_ = unix.IoctlSetWinsize(int(ptmx.Fd()), unix.TIOCSWINSZ, ws)
}

func listSessionPIDs(targetSID int) (pids []int, pgids []int) {
	myUID := uint32(os.Geteuid())
	selfPID := os.Getpid()
	kps, err := unix.SysctlKinfoProcSlice("kern.proc.all", 0)
	if err != nil {
		return nil, nil
	}
	pgidSet := make(map[int]struct{})
	for i := range kps {
		kp := &kps[i]
		pid := int(kp.Proc.P_pid)
		if pid <= 1 || pid == selfPID {
			continue
		}
		if kp.Eproc.Ucred.Uid != myUID && kp.Eproc.Pcred.P_ruid != myUID {
			continue
		}
		sid, err := unix.Getsid(pid)
		if err != nil || sid != targetSID {
			continue
		}
		pids = append(pids, pid)
		pg := int(kp.Eproc.Pgid)
		if pg > 1 && pg != selfPID {
			pgidSet[pg] = struct{}{}
		}
	}
	for pg := range pgidSet {
		pgids = append(pgids, pg)
	}
	return pids, pgids
}

func killSessionProcesses(childPID int, isSessionLeader bool, ptmx *os.File, grace time.Duration) {
	if childPID <= 1 {
		return
	}
	if grace <= 0 {
		grace = 3 * time.Second
	}

	// Phase 1: send SIGHUP to foreground pgid (if PTY), child's pgid, and all session PIDs/PGIDs.
	if ptmx != nil {
		if fgPgid, err := unix.IoctlGetInt(int(ptmx.Fd()), unix.TIOCGPGRP); err == nil && fgPgid > 1 && fgPgid != os.Getpid() {
			_ = syscall.Kill(-fgPgid, syscall.SIGHUP)
		}
	}
	_ = syscall.Kill(-childPID, syscall.SIGHUP)
	_ = syscall.Kill(childPID, syscall.SIGHUP)

	if isSessionLeader {
		pids, pgids := listSessionPIDs(childPID)
		for _, pg := range pgids {
			_ = syscall.Kill(-pg, syscall.SIGHUP)
		}
		for _, p := range pids {
			_ = syscall.Kill(p, syscall.SIGHUP)
		}
	}

	// Wait up to grace for session processes to exit cleanly.
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if isSessionLeader {
			pids, _ := listSessionPIDs(childPID)
			if len(pids) == 0 && !processAlive(childPID) {
				return
			}
		} else {
			if !processGroupAlive(childPID) && !processAlive(childPID) {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Phase 2: SIGKILL every surviving process in the session / process group.
	if ptmx != nil {
		if fgPgid, err := unix.IoctlGetInt(int(ptmx.Fd()), unix.TIOCGPGRP); err == nil && fgPgid > 1 && fgPgid != os.Getpid() {
			_ = syscall.Kill(-fgPgid, syscall.SIGKILL)
		}
	}
	if isSessionLeader {
		pids, pgids := listSessionPIDs(childPID)
		for _, pg := range pgids {
			_ = syscall.Kill(-pg, syscall.SIGKILL)
		}
		for _, p := range pids {
			_ = syscall.Kill(p, syscall.SIGKILL)
		}
	}
	_ = syscall.Kill(-childPID, syscall.SIGKILL)
	_ = syscall.Kill(childPID, syscall.SIGKILL)
}

func processAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}

func processGroupAlive(pgid int) bool {
	return syscall.Kill(-pgid, 0) == nil
}
