//go:build darwin

package main

import (
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// verifyPeerCredUID checks LOCAL_PEERCRED on a connected Unix domain socket
// and requires the connecting process's effective UID to match our own UID.
func verifyPeerCredUID(conn net.Conn) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("connection is not a Unix domain socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return fmt.Errorf("syscall conn: %w", err)
	}
	var peerUID uint32
	var ctlErr error
	if err := raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err != nil {
			ctlErr = fmt.Errorf("LOCAL_PEERCRED: %w", err)
			return
		}
		peerUID = cred.Uid
	}); err != nil {
		return fmt.Errorf("control LOCAL_PEERCRED: %w", err)
	}
	if ctlErr != nil {
		return ctlErr
	}
	myUID := uint32(os.Geteuid())
	if peerUID != myUID {
		return fmt.Errorf("peer UID mismatch: got %d, expected %d", peerUID, myUID)
	}
	return nil
}
