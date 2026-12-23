package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// loginItemName is the value name of the Windows login item.
const loginItemName = "VPN Hub"

// applyLoginItem registers or removes the Windows login item.
//
// The Electron build used app.setLoginItemSettings with the arguments
// "--hidden --autostart"; the Windows registry equivalent is the Run key of
// the current user.
func (a *App) applyLoginItem() {
	if runtimeGOOS != "windows" {
		return
	}
	if a.store == nil {
		return
	}
	enabled := a.store.Settings().LaunchAtLogin
	if err := setWindowsLoginItem(enabled); err != nil {
		return
	}
}

// setWindowsLoginItem writes or removes the Run key of the current user.
func setWindowsLoginItem(enabled bool) error {
	return windowsLoginItem(enabled)
}

// windowsLoginItem is implemented per platform.
func windowsLoginItem(enabled bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	command := strconv.Quote(exe) + " --hidden --autostart"
	return writeRunKey(loginItemName, command, enabled)
}

// writeRunKey stores the auto start command in HKCU\...\Run.
func writeRunKey(name string, command string, enabled bool) error {
	return registryRunKey(name, command, enabled)
}

// commandLine renders the auto start command line.
func commandLine(exe string) string {
	if strings.Contains(exe, " ") {
		return strconv.Quote(exe)
	}
	return exe
}

// iconPath returns the application icon used by the shell and the installer.
func (a *App) iconPath() string {
	candidates := []string{
		filepath.Join("build", "windows", "icon.ico"),
		filepath.Join("build", "icon.png"),
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append([]string{
			filepath.Join(dir, "resources", "icon.png"),
		}, candidates...)
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return ""
}
