//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func execHogmanConnectStdio(hogmanBin string, args []string) error {
	argv := append([]string{hogmanBin}, args...)
	return syscall.Exec(hogmanBin, argv, os.Environ())
}

func writeSSHConfigFiles(sshAddonDir, addonCfgPath, sshDir, userCfgPath, backupPath string, snippet []byte) error {
	if err := ensurePrivateDir(sshAddonDir); err != nil {
		return fmt.Errorf("prepare %s: %w", sshAddonDir, err)
	}
	if err := writeAtomicFile0600(addonCfgPath, snippet, false); err != nil {
		return fmt.Errorf("write %s: %w", addonCfgPath, err)
	}
	if err := ensurePrivateDir(sshDir); err != nil {
		return fmt.Errorf("verify %s: %w", sshDir, err)
	}

	var existing []byte
	if info, err := os.Lstat(userCfgPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to edit symlinked %q", userCfgPath)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to edit non-regular %q", userCfgPath)
		}
		if info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("refusing to edit group/world-writable %q (mode %04o)", userCfgPath, info.Mode().Perm())
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
			return fmt.Errorf("refusing to edit %q owned by uid %d", userCfgPath, st.Uid)
		}
		existing, err = os.ReadFile(userCfgPath)
		if err != nil {
			return fmt.Errorf("read %q: %w", userCfgPath, err)
		}
		// Save one-time O_CREAT|O_EXCL|O_NOFOLLOW backup without clobbering an existing backup.
		if _, bErr := os.Lstat(backupPath); errors.Is(bErr, os.ErrNotExist) {
			if err := writeAtomicFile0600(backupPath, existing, true); err != nil {
				return fmt.Errorf("create backup %q: %w", backupPath, err)
			}
		} else if bErr == nil {
			if bInfo, _ := os.Lstat(backupPath); bInfo != nil && bInfo.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing symlinked backup path %q", backupPath)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("lstat %q: %w", userCfgPath, err)
	}

	updated := InsertManagedInclude(existing)
	return writeAtomicFile0600(userCfgPath, updated, false)
}

func removeSSHConfigFiles(sshDir, userCfgPath, addonCfgPath string) (bool, error) {
	removed := false
	if info, err := os.Lstat(userCfgPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("refusing to edit symlinked %q", userCfgPath)
		}
		if !info.Mode().IsRegular() {
			return false, fmt.Errorf("refusing to edit non-regular %q", userCfgPath)
		}
		if err := verifyDirOwnerAndPerms(sshDir); err != nil {
			return false, err
		}
		existing, err := os.ReadFile(userCfgPath)
		if err != nil {
			return false, err
		}
		updated, didRemove := RemoveManagedInclude(existing)
		if didRemove {
			if err := writeAtomicFile0600(userCfgPath, updated, false); err != nil {
				return false, err
			}
			removed = true
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}

	if info, err := os.Lstat(addonCfgPath); err == nil && info.Mode().IsRegular() {
		_ = os.Remove(addonCfgPath)
	}
	return removed, nil
}
