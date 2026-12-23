//go:build !windows

package hardid

import "syscall"

// hiddenSysProcAttr does not change the process attributes outside Windows.
func hiddenSysProcAttr() *syscall.SysProcAttr {
	return nil
}
