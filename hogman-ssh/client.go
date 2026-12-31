package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"unicode"
)

const (
	managedBlockBegin = "# BEGIN hogman-ssh managed block"
	managedBlockEnd   = "# END hogman-ssh managed block"
	utf8BOM           = "\xEF\xBB\xBF"
)

var reOpenSSHVersion = regexp.MustCompile(`OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)`)

type ParsedHost struct {
	User    string // optional, only allowed in direct mode
	Service string
	Pen     string // empty if bare <service>.hogman
}

// ParseProxyHost strictly parses <service>.hogman or <service>.<pen>.hogman.
func ParseProxyHost(raw string) (ParsedHost, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return ParsedHost{}, fmt.Errorf("invalid hogman SSH host %q", raw)
	}
	if !strings.HasSuffix(raw, ".hogman") {
		return ParsedHost{}, fmt.Errorf("host %q must end with .hogman", raw)
	}
	stem := strings.TrimSuffix(raw, ".hogman")
	parts := strings.Split(stem, ".")
	switch len(parts) {
	case 1:
		if !isValidSlug(parts[0]) {
			return ParsedHost{}, fmt.Errorf("invalid service slug %q in host %q", parts[0], raw)
		}
		return ParsedHost{Service: parts[0]}, nil
	case 2:
		if !isValidSlug(parts[0]) {
			return ParsedHost{}, fmt.Errorf("invalid service slug %q in host %q", parts[0], raw)
		}
		if !isValidSlug(parts[1]) {
			return ParsedHost{}, fmt.Errorf("invalid pen slug %q in host %q", parts[1], raw)
		}
		return ParsedHost{Service: parts[0], Pen: parts[1]}, nil
	default:
		return ParsedHost{}, fmt.Errorf("invalid host %q: expected <service>.hogman or <service>.<pen>.hogman", raw)
	}
}

// ParseDirectTarget parses [user@]<service>[.<pen>][.hogman] for zero-setup direct mode.
func ParseDirectTarget(raw string) (ParsedHost, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return ParsedHost{}, fmt.Errorf("invalid target %q", raw)
	}
	if strings.HasPrefix(raw, "-") {
		return ParsedHost{}, fmt.Errorf("target %q cannot start with '-'", raw)
	}
	var usr string
	hostPart := raw
	if at := strings.IndexByte(raw, '@'); at >= 0 {
		usr = raw[:at]
		hostPart = raw[at+1:]
		if strings.ContainsRune(hostPart, '@') {
			return ParsedHost{}, fmt.Errorf("invalid target %q: multiple '@' characters", raw)
		}
		if !isValidSSHUser(usr) {
			return ParsedHost{}, fmt.Errorf("invalid SSH username %q", usr)
		}
	}
	if !strings.HasSuffix(hostPart, ".hogman") {
		hostPart += ".hogman"
	}
	ph, err := ParseProxyHost(hostPart)
	if err != nil {
		return ParsedHost{}, err
	}
	ph.User = usr
	return ph, nil
}

func isValidSSHUser(u string) bool {
	if len(u) == 0 || len(u) > 64 || strings.HasPrefix(u, "-") {
		return false
	}
	for _, r := range u {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// ParseOpenSSHVersion parses stderr/stdout of `ssh -V` and checks major/minor >= 9.6 using integer comparison.
func ParseOpenSSHVersion(output string) (major, minor int, ok bool, err error) {
	m := reOpenSSHVersion.FindStringSubmatch(output)
	if len(m) != 3 {
		return 0, 0, false, fmt.Errorf("could not parse OpenSSH version from %q", strings.TrimSpace(output))
	}
	major, err = strconv.Atoi(m[1])
	if err != nil {
		return 0, 0, false, err
	}
	minor, err = strconv.Atoi(m[2])
	if err != nil {
		return 0, 0, false, err
	}
	return major, minor, major > 9 || (major == 9 && minor >= 6), nil
}

func CheckLocalOpenSSHVersion() (major, minor int, ok bool, raw string, err error) {
	cmd := exec.Command("ssh", "-V")
	out, runErr := cmd.CombinedOutput()
	raw = strings.TrimSpace(string(out))
	if runErr != nil && raw == "" {
		return 0, 0, false, "", fmt.Errorf("run 'ssh -V': %w", runErr)
	}
	major, minor, ok, err = ParseOpenSSHVersion(raw)
	return major, minor, ok, raw, err
}

// ValidateProxyBinaryPath rejects characters that could cause shell injection or
// parser ambiguity in OpenSSH ProxyCommand across POSIX shells, csh/tcsh, or Windows cmd.exe.
func ValidateProxyBinaryPath(binPath, goos string) error {
	if binPath == "" {
		return errors.New("binary path is empty")
	}
	if strings.ContainsRune(binPath, '\x00') {
		return errors.New("binary path contains NUL byte")
	}
	for _, r := range binPath {
		if unicode.IsControl(r) || r == '\n' || r == '\r' {
			return fmt.Errorf("binary path %q contains control/newline character", binPath)
		}
	}
	if goos == "windows" {
		for _, bad := range []rune{'"', '%', '&', '|', '<', '>', '^', '!'} {
			if strings.ContainsRune(binPath, bad) {
				return fmt.Errorf("Windows binary path %q contains disallowed shell metacharacter %q", binPath, bad)
			}
		}
		return nil
	}
	if !strings.HasPrefix(binPath, "/") {
		return fmt.Errorf("Unix binary path %q must be absolute", binPath)
	}
	for _, bad := range []rune{'\'', '\\', '!', '$', '`', '"', ';', '&', '|', '<', '>', '(', ')'} {
		if strings.ContainsRune(binPath, bad) {
			return fmt.Errorf("Unix binary path %q contains disallowed shell metacharacter %q", binPath, bad)
		}
	}
	for _, r := range binPath {
		if unicode.IsSpace(r) {
			return fmt.Errorf("Unix binary path %q must not contain whitespace", binPath)
		}
	}
	return nil
}

// FormatProxyCommand returns the quoted OpenSSH ProxyCommand value for the target OS.
func FormatProxyCommand(binPath, goos string) (string, error) {
	if err := ValidateProxyBinaryPath(binPath, goos); err != nil {
		return "", err
	}
	if goos == "windows" {
		return fmt.Sprintf(`"%s" proxy -- "%%h"`, binPath), nil
	}
	return fmt.Sprintf(`'%s' proxy -- '%%h'`, binPath), nil
}

// RenderSSHConfigSnippet renders ~/.hogman-ssh/ssh_config with strictly minimal safe directives
// (never Weakening StrictHostKeyChecking or UserKnownHostsFile).
func RenderSSHConfigSnippet(binPath, goos string) (string, error) {
	pc, err := FormatProxyCommand(binPath, goos)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Host *.hogman\n  ProxyCommand %s\n  CanonicalizeHostname no\n  ProxyJump none\n", pc), nil
}

// FormatIncludeBlock returns the managed Include block inserted at the top of ~/.ssh/config.
// Unquoted `Include ~/.hogman-ssh/ssh_config` survives spaces and single quotes in $HOME
// because OpenSSH tokenizes whitespace before expanding `~`.
func FormatIncludeBlock(eol string) string {
	return managedBlockBegin + eol +
		"Include ~/.hogman-ssh/ssh_config" + eol +
		managedBlockEnd + eol
}

// InsertManagedInclude idempotently inserts or updates the managed block at the top of ~/.ssh/config,
// preserving any leading UTF-8 BOM and existing CRLF vs LF line endings.
func InsertManagedInclude(existing []byte) []byte {
	s := string(existing)
	hasBOM := strings.HasPrefix(s, utf8BOM)
	if hasBOM {
		s = strings.TrimPrefix(s, utf8BOM)
	}
	eol := "\n"
	if strings.Contains(s, "\r\n") {
		eol = "\r\n"
	}

	cleaned, _ := stripManagedBlock(s)
	cleaned = strings.TrimLeft(cleaned, "\r\n")
	block := FormatIncludeBlock(eol)

	var out strings.Builder
	if hasBOM {
		out.WriteString(utf8BOM)
	}
	out.WriteString(block)
	if cleaned != "" {
		out.WriteString(eol)
		out.WriteString(cleaned)
		if !strings.HasSuffix(cleaned, "\n") {
			out.WriteString(eol)
		}
	}
	return []byte(out.String())
}

// RemoveManagedInclude strips ONLY the managed block from ~/.ssh/config, preserving BOM and EOL.
func RemoveManagedInclude(existing []byte) ([]byte, bool) {
	s := string(existing)
	hasBOM := strings.HasPrefix(s, utf8BOM)
	if hasBOM {
		s = strings.TrimPrefix(s, utf8BOM)
	}
	cleaned, removed := stripManagedBlock(s)
	if !removed {
		return existing, false
	}
	var out strings.Builder
	if hasBOM {
		out.WriteString(utf8BOM)
	}
	out.WriteString(cleaned)
	return []byte(out.String()), true
}

func stripManagedBlock(s string) (string, bool) {
	lines := strings.SplitAfter(s, "\n")
	var out strings.Builder
	inBlock := false
	removed := false
	skipBlankAfter := false
	for _, line := range lines {
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == managedBlockBegin {
			inBlock = true
			removed = true
			continue
		}
		if inBlock {
			if trimmed == managedBlockEnd {
				inBlock = false
				skipBlankAfter = true
			}
			continue
		}
		if skipBlankAfter {
			skipBlankAfter = false
			if trimmed == "" {
				continue
			}
		}
		out.WriteString(line)
	}
	return out.String(), removed
}

func hasManagedBlock(data []byte) bool {
	s := strings.TrimPrefix(string(data), utf8BOM)
	hasBegin := false
	for _, line := range strings.Split(s, "\n") {
		trimmed := strings.TrimRight(line, "\r")
		if trimmed == managedBlockBegin {
			hasBegin = true
		} else if hasBegin && trimmed == managedBlockEnd {
			return true
		}
	}
	return false
}

func resolveHogmanBin() (string, error) {
	if envBin := strings.TrimSpace(os.Getenv("HOGMAN_BIN")); envBin != "" {
		return envBin, nil
	}
	p, err := exec.LookPath("hogman")
	if err != nil {
		return "", fmt.Errorf("hogman binary not found in PATH (or set HOGMAN_BIN): %w", err)
	}
	return p, nil
}

func resolveSelfBin() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve hogman-ssh executable path: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err == nil && resolved != "" {
		exe = resolved
	}
	return exe, nil
}

type hogmanStatusOutput struct {
	DefaultPen *string `json:"default_pen"`
	Pens       []struct {
		PenSlug string `json:"pen_slug"`
		Status  string `json:"status"`
	} `json:"pens"`
}

func resolvePenForDirect(hogmanBin, explicitPen string) (string, error) {
	if explicitPen != "" {
		return explicitPen, nil
	}
	cmd := exec.Command(hogmanBin, "status", "--json")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("run '%s status --json' to resolve default pen (or specify <service>.<pen>): %w", hogmanBin, err)
	}
	var st hogmanStatusOutput
	if err := json.Unmarshal(out, &st); err != nil {
		return "", fmt.Errorf("parse 'hogman status --json': %w", err)
	}
	if st.DefaultPen != nil && isValidSlug(*st.DefaultPen) {
		return *st.DefaultPen, nil
	}
	var active []string
	for _, p := range st.Pens {
		if p.Status == "active" && isValidSlug(p.PenSlug) {
			active = append(active, p.PenSlug)
		}
	}
	if len(active) == 1 {
		return active[0], nil
	}
	if len(active) == 0 {
		return "", errors.New("no active hogman pens found (join a pen first)")
	}
	return "", fmt.Errorf("multiple active pens found (%s); specify <service>.<pen> or set a default pen with 'hogman pen use <slug>'", strings.Join(active, ", "))
}

// runProxy implements `hogman-ssh proxy -- <host>`.
func runProxy(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	rem := fs.Args()
	if len(rem) != 1 {
		return errors.New("usage: hogman-ssh proxy -- <service>[.<pen>].hogman")
	}
	ph, err := ParseProxyHost(rem[0])
	if err != nil {
		return err
	}
	hogmanBin, err := resolveHogmanBin()
	if err != nil {
		return err
	}
	cmdArgs := []string{"connect", "--stdio"}
	if ph.Pen != "" {
		cmdArgs = append(cmdArgs, "--pen", ph.Pen)
	}
	cmdArgs = append(cmdArgs, "--", ph.Service)
	return execHogmanConnectStdio(hogmanBin, cmdArgs)
}

// SetupSSHConfig writes ~/.hogman-ssh/ssh_config and updates ~/.ssh/config safely.
func SetupSSHConfig(homeDir, selfBin, goos string) error {
	snippet, err := RenderSSHConfigSnippet(selfBin, goos)
	if err != nil {
		return err
	}
	sshAddonDir := filepath.Join(homeDir, ".hogman-ssh")
	sshDir := filepath.Join(homeDir, ".ssh")
	addonCfgPath := filepath.Join(sshAddonDir, "ssh_config")
	userCfgPath := filepath.Join(sshDir, "config")
	backupPath := filepath.Join(sshDir, "config.hogman-ssh.bak")

	if err := writeSSHConfigFiles(sshAddonDir, addonCfgPath, sshDir, userCfgPath, backupPath, []byte(snippet)); err != nil {
		return err
	}
	return nil
}

// UninstallSSHConfig removes the managed block from ~/.ssh/config and deletes ~/.hogman-ssh/ssh_config.
func UninstallSSHConfig(homeDir string) (bool, error) {
	sshDir := filepath.Join(homeDir, ".ssh")
	userCfgPath := filepath.Join(sshDir, "config")
	addonCfgPath := filepath.Join(homeDir, ".hogman-ssh", "ssh_config")
	return removeSSHConfigFiles(sshDir, userCfgPath, addonCfgPath)
}

func runSetup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	printOnly := fs.Bool("print", false, "Print the ssh_config snippet without modifying ~/.ssh/config")
	statusOnly := fs.Bool("status", false, "Check whether ~/.ssh/config has the hogman-ssh Include block")
	uninstall := fs.Bool("uninstall", false, "Remove the hogman-ssh managed Include block from ~/.ssh/config")
	if err := fs.Parse(args); err != nil {
		return err
	}

	homeDir, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	selfBin, err := resolveSelfBin()
	if err != nil {
		return err
	}

	if *printOnly {
		snippet, err := RenderSSHConfigSnippet(selfBin, runtime.GOOS)
		if err != nil {
			return err
		}
		fmt.Printf("# Save as ~/.hogman-ssh/ssh_config (mode 0600) and add to top of ~/.ssh/config:\n")
		fmt.Printf("#   Include ~/.hogman-ssh/ssh_config\n\n%s", snippet)
		return nil
	}

	if *statusOnly {
		userCfgPath := filepath.Join(homeDir, ".ssh", "config")
		data, err := os.ReadFile(userCfgPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				fmt.Println("hogman-ssh OpenSSH integration: not installed (~/.ssh/config does not exist)")
				return nil
			}
			return err
		}
		if hasManagedBlock(data) {
			fmt.Println("hogman-ssh OpenSSH integration: installed")
		} else {
			fmt.Println("hogman-ssh OpenSSH integration: not installed")
		}
		return nil
	}

	if *uninstall {
		removed, err := UninstallSSHConfig(homeDir)
		if err != nil {
			return err
		}
		if removed {
			fmt.Println("Removed hogman-ssh managed block from ~/.ssh/config.")
		} else {
			fmt.Println("hogman-ssh managed block was not present in ~/.ssh/config.")
		}
		return nil
	}

	// CVE-2023-51385 gate: refuse wildcard Host *.hogman installation on OpenSSH < 9.6.
	major, minor, ok, rawVer, err := CheckLocalOpenSSHVersion()
	if err != nil {
		return fmt.Errorf("cannot verify OpenSSH version (%w); use 'hogman-ssh setup --print' or direct 'hogman-ssh <host>'", err)
	}
	if !ok {
		return fmt.Errorf("refusing wildcard Host *.hogman setup on OpenSSH %d.%d (%s): requires OpenSSH >= 9.6 (CVE-2023-51385). Use direct 'hogman-ssh <host>' (zero setup, safe on any OpenSSH) or upgrade OpenSSH", major, minor, rawVer)
	}

	if err := SetupSSHConfig(homeDir, selfBin, runtime.GOOS); err != nil {
		return fmt.Errorf("%w (hint: use 'hogman-ssh setup --print' to manage ~/.ssh/config manually)", err)
	}
	fmt.Printf("Installed hogman-ssh OpenSSH integration (OpenSSH %d.%d verified).\n", major, minor)
	fmt.Println("You can now run: ssh <host>.hogman, scp, rsync, or VS Code / Cursor Remote-SSH.")
	return nil
}

// BuildDirectSSHArgs validates direct-mode CLI arguments and builds the exact `ssh` argv
// without touching ~/.ssh/config, pinning ProxyJump=none, CanonicalizeHostname=no, and
// canonical <service>.<resolved-pen>.hogman for collision-free known_hosts entries.
func BuildDirectSSHArgs(args []string, selfBin, goos string, resolvePen func(explicit string) (string, error)) ([]string, error) {
	var sshFlags []string
	var explicitPen string
	var targetRaw string
	var remoteCmd []string

	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			remoteCmd = append(remoteCmd, args[i:]...)
			break
		}
		if targetRaw == "" && strings.HasPrefix(a, "-") {
			switch a {
			case "-N", "-t", "-T", "-v", "-vv", "-vvv":
				sshFlags = append(sshFlags, a)
				i++
			case "-L", "-l", "-p":
				if i+1 >= len(args) {
					return nil, fmt.Errorf("flag %s requires an argument", a)
				}
				val := args[i+1]
				if a == "-l" {
					if !isValidSSHUser(val) {
						return nil, fmt.Errorf("invalid -l username %q", val)
					}
					if strings.EqualFold(val, "root") {
						return nil, errors.New("root login is not permitted on unprivileged hogman-ssh")
					}
				}
				sshFlags = append(sshFlags, a, val)
				i += 2
			case "--pen":
				if i+1 >= len(args) {
					return nil, errors.New("--pen requires a pen slug")
				}
				explicitPen = args[i+1]
				if !isValidSlug(explicitPen) {
					return nil, fmt.Errorf("invalid --pen slug %q", explicitPen)
				}
				i += 2
			default:
				return nil, fmt.Errorf("unsupported flag %q before target (put remote command flags after '--')", a)
			}
			continue
		}
		if targetRaw == "" {
			targetRaw = a
			i++
			continue
		}
		// Remaining positional args after target are remote command tokens.
		remoteCmd = append(remoteCmd, args[i:]...)
		break
	}

	if targetRaw == "" {
		return nil, errors.New("usage: hogman-ssh [flags] <host>[.<pen>] [-- <command...>]")
	}
	ph, err := ParseDirectTarget(targetRaw)
	if err != nil {
		return nil, err
	}
	if ph.User != "" && strings.EqualFold(ph.User, "root") {
		return nil, errors.New("root login is not permitted on unprivileged hogman-ssh")
	}
	if ph.Pen != "" && explicitPen != "" && ph.Pen != explicitPen {
		return nil, fmt.Errorf("conflicting pens: target specifies %q while --pen specifies %q", ph.Pen, explicitPen)
	}
	penIn := ph.Pen
	if penIn == "" {
		penIn = explicitPen
	}
	resolvedPen, err := resolvePen(penIn)
	if err != nil {
		return nil, err
	}
	if !isValidSlug(resolvedPen) {
		return nil, fmt.Errorf("invalid resolved pen slug %q", resolvedPen)
	}

	proxyCmd, err := FormatProxyCommand(selfBin, goos)
	if err != nil {
		return nil, err
	}

	dest := fmt.Sprintf("%s.%s.hogman", ph.Service, resolvedPen)
	if ph.User != "" {
		dest = ph.User + "@" + dest
	}

	argv := []string{
		"-o", "ProxyCommand=" + proxyCmd,
		"-o", "ProxyJump=none",
		"-o", "CanonicalizeHostname=no",
	}
	argv = append(argv, sshFlags...)
	argv = append(argv, "--", dest)
	argv = append(argv, remoteCmd...)
	return argv, nil
}

func runDirect(args []string) error {
	selfBin, err := resolveSelfBin()
	if err != nil {
		return err
	}
	hogmanBin, err := resolveHogmanBin()
	if err != nil {
		return err
	}
	argv, err := BuildDirectSSHArgs(args, selfBin, runtime.GOOS, func(explicit string) (string, error) {
		return resolvePenForDirect(hogmanBin, explicit)
	})
	if err != nil {
		return err
	}
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		return fmt.Errorf("ssh binary not found in PATH: %w", err)
	}
	cmd := exec.Command(sshBin, argv...)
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

var _ = bytes.Compare
