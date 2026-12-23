//go:build !windows

package instance

import (
	"os/exec"
	"syscall"
)

// hideWindow puts the child into its own process group so that the whole
// group can be terminated later on.
func hideWindow() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

// killProcessTree sends SIGKILL to the whole process group of the child.
func killProcessTree(pid int) {
	if pid <= 0 {
		return
	}
	group, err := syscall.Getpgid(pid)
	if err != nil || group <= 0 {
		group = pid
	}
	_ = syscall.Kill(-group, syscall.SIGKILL)
}

// exitInfoOf describes how the process ended.
func exitInfoOf(cmd *exec.Cmd, err error) ExitInfo {
	info := ExitInfo{Err: err}
	if cmd.ProcessState != nil {
		info.Code = cmd.ProcessState.ExitCode()
		if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			info.Signal = status.Signal().String()
		}
	}
	return info
}
