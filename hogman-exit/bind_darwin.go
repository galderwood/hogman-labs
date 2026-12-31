//go:build darwin

package main

import (
	"fmt"
	"strings"
	"syscall"
)

const (
	darwinIPBoundIF   = 25  // IP_BOUND_IF (<netinet/in.h>)
	darwinIPv6BoundIF = 125 // IPV6_BOUND_IF (<netinet6/in6.h>)
)

func bindSocketToInterface(network string, ifaceIndex int, _ string) func(network, address string, c syscall.RawConn) error {
	return func(ctrlNet, _ string, c syscall.RawConn) error {
		effectiveNet := ctrlNet
		if effectiveNet == "" {
			effectiveNet = network
		}
		var sockErr error
		err := c.Control(func(fd uintptr) {
			switch {
			case strings.HasSuffix(effectiveNet, "6"):
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, darwinIPv6BoundIF, ifaceIndex)
			default:
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, darwinIPBoundIF, ifaceIndex)
			}
		})
		if err != nil {
			return fmt.Errorf("bind interface control error: %w", err)
		}
		if sockErr != nil {
			return fmt.Errorf("IP_BOUND_IF(index=%d, net=%s): %w", ifaceIndex, effectiveNet, sockErr)
		}
		return nil
	}
}
