//go:build windows

package hardid

import "syscall"

// hiddenSysProcAttr hides the console window of the helper process.
func hiddenSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true}
}
