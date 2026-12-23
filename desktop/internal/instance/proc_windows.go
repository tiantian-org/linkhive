//go:build windows

package instance

import (
	"os/exec"
	"strconv"
	"syscall"
)

// hideWindow keeps the console window of the VPN kernel hidden.
func hideWindow() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true}
}

// killProcessTree terminates the process and all of its children.
func killProcessTree(pid int) {
	if pid <= 0 {
		return
	}
	cmd := exec.Command("taskkill.exe", "/PID", strconv.Itoa(pid), "/T", "/F")
	cmd.SysProcAttr = hideWindow()
	_ = cmd.Run()
}

// exitInfoOf describes how the process ended. Windows does not report a
// signal, so only the exit code is available.
func exitInfoOf(cmd *exec.Cmd, err error) ExitInfo {
	info := ExitInfo{Err: err}
	if cmd.ProcessState != nil {
		info.Code = cmd.ProcessState.ExitCode()
	}
	return info
}
