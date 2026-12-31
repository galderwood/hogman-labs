//go:build !unix

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
)

func execHogmanConnectStdio(hogmanBin string, args []string) error {
	cmd := exec.Command(hogmanBin, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		return err
	}
	return nil
}

func writeSSHConfigFiles(sshAddonDir, addonCfgPath, sshDir, userCfgPath, backupPath string, snippet []byte) error {
	if err := os.MkdirAll(sshAddonDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(addonCfgPath, snippet, 0o600); err != nil {
		return err
	}
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return err
	}
	var existing []byte
	if info, err := os.Lstat(userCfgPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to edit symlinked %q", userCfgPath)
		}
		existing, err = os.ReadFile(userCfgPath)
		if err != nil {
			return err
		}
		if _, bErr := os.Lstat(backupPath); errors.Is(bErr, os.ErrNotExist) {
			if err := os.WriteFile(backupPath, existing, 0o600); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	updated := InsertManagedInclude(existing)
	return os.WriteFile(userCfgPath, updated, 0o600)
}

func removeSSHConfigFiles(_, userCfgPath, addonCfgPath string) (bool, error) {
	removed := false
	if info, err := os.Lstat(userCfgPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("refusing to edit symlinked %q", userCfgPath)
		}
		existing, err := os.ReadFile(userCfgPath)
		if err != nil {
			return false, err
		}
		updated, didRemove := RemoveManagedInclude(existing)
		if didRemove {
			if err := os.WriteFile(userCfgPath, updated, 0o600); err != nil {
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
