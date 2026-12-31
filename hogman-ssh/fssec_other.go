//go:build !unix

package main

import (
	"fmt"
	"net"
)

var errHostUnsupported = fmt.Errorf("hogman-ssh host server (serve / init-host) is supported on macOS and Linux only")

func verifyPeerCredUID(_ net.Conn) error {
	return errHostUnsupported
}

func validateUnixSocketPath(_ string) (string, error) {
	return "", errHostUnsupported
}

func validateCleanAbsPath(_, _ string) (string, error) {
	return "", errHostUnsupported
}

func openPrivateFileNoFollow(_ string, _ int64) ([]byte, error) {
	return nil, errHostUnsupported
}

func readPeerIdentityKey(_ string) ([]byte, error) {
	return nil, errHostUnsupported
}

func writeAtomicFile0600(_ string, _ []byte, _ bool) error {
	return errHostUnsupported
}

func runInitHost(_ []string) error {
	return errHostUnsupported
}

func runServe(_ []string) error {
	return errHostUnsupported
}
