//go:build !unix

package main

import (
	"fmt"
	"os"
)

func verifyDirOwnerAndPerms(dir string, _ os.FileInfo) error {
	return fmt.Errorf("Unix domain sockets are not supported on this platform (%q); use 127.0.0.1:<port> or [::1]:<port>", dir)
}
