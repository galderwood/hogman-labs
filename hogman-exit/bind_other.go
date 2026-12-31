//go:build !darwin && !linux

package main

import (
	"fmt"
	"syscall"
)

func bindSocketToInterface(_ string, _ int, ifaceName string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, _ syscall.RawConn) error {
		return fmt.Errorf("interface binding (%q) is only supported on macOS and Linux", ifaceName)
	}
}
