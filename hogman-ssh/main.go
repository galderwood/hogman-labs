package main

import (
	"fmt"
	"os"
)

const usageText = `hogman-ssh — keyless single-user SSH over Hogman

Usage:
  hogman-ssh [flags] <host>[.<pen>] [-- <command...>]   Zero-setup SSH (never edits ~/.ssh/config)
  hogman-ssh setup [--print|--status|--uninstall]       Optional OpenSSH integration for 'ssh *.hogman', scp, rsync, Remote-SSH
  hogman-ssh proxy -- <host>[.<pen>].hogman             Internal OpenSSH ProxyCommand helper
  hogman-ssh init-host [--dir PATH] [--rotate-key]      Initialize host state (0700 dirs, 0600 keys, template config.toml)
  hogman-ssh serve [--config PATH]                      Run unprivileged keyless SSH server on a 0600 Unix socket
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usageText)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "-h", "--help", "help":
		fmt.Print(usageText)
		return
	case "init-host":
		err = runInitHost(os.Args[2:])
	case "serve":
		err = runServe(os.Args[2:])
	case "setup":
		err = runSetup(os.Args[2:])
	case "proxy":
		err = runProxy(os.Args[2:])
	default:
		err = runDirect(os.Args[1:])
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "hogman-ssh: %v\n", err)
		os.Exit(1)
	}
}
