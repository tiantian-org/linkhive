//go:build windows

package desktoputil

import "syscall"

// hideWindow keeps spawned console processes from flashing a window.
func hideWindow() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true}
}
