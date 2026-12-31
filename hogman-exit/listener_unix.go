//go:build unix

package main

import (
	"fmt"
	"os"
	"syscall"
)

func verifyDirOwnerAndPerms(dir string, info os.FileInfo) error {
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("socket parent directory %q has mode %04o (must be owner-only 0700; run 'chmod 0700 %s')", dir, info.Mode().Perm(), dir)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		uid := uint32(os.Geteuid())
		if st.Uid != uid {
			return fmt.Errorf("socket parent directory %q is owned by uid %d (expected %d)", dir, st.Uid, uid)
		}
	}
	return nil
}
