//go:build linux

package main

import (
	"fmt"
	"syscall"
)

func bindSocketToInterface(_ string, _ int, ifaceName string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = syscall.BindToDevice(int(fd), ifaceName)
		})
		if err != nil {
			return fmt.Errorf("bind interface control error: %w", err)
		}
		if sockErr != nil {
			return fmt.Errorf("SO_BINDTODEVICE(%q): %w", ifaceName, sockErr)
		}
		return nil
	}
}
