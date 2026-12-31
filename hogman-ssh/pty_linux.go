//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

	var unlock int32 = 0
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(mfd), uintptr(unix.TIOCSPTLCK), uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		return nil, nil, fmt.Errorf("TIOCSPTLCK: %w", errno)
	}

	var ptyNum uint32
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(mfd), uintptr(unix.TIOCGPTN), uintptr(unsafe.Pointer(&ptyNum))); errno != 0 {
		return nil, nil, fmt.Errorf("TIOCGPTN: %w", errno)
	}
	slavePath := fmt.Sprintf("/dev/pts/%d", ptyNum)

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
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, nil
	}
	pgidSet := make(map[int]struct{})
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == selfPID {
			continue
		}
		procDir := filepath.Join("/proc", e.Name())
		var st unix.Stat_t
		if err := unix.Stat(procDir, &st); err != nil || st.Uid != myUID {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(procDir, "stat"))
		if err != nil {
			continue
		}
		s := string(raw)
		rparen := strings.LastIndexByte(s, ')')
		if rparen < 0 || rparen+2 >= len(s) {
			continue
		}
		fields := strings.Fields(s[rparen+2:])
		// fields[0]=state, [1]=ppid, [2]=pgrp, [3]=session
		if len(fields) < 4 {
			continue
		}
		pgrp, err1 := strconv.Atoi(fields[2])
		sid, err2 := strconv.Atoi(fields[3])
		if err1 != nil || err2 != nil || sid != targetSID {
			continue
		}
		pids = append(pids, pid)
		if pgrp > 1 && pgrp != selfPID {
			pgidSet[pgrp] = struct{}{}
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
