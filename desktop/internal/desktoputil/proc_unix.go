//go:build !windows

package desktoputil

import "syscall"

// hideWindow puts the child into its own process group so that a terminated
// VPN kernel cannot take the desktop shell down with it.
func hideWindow() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}
