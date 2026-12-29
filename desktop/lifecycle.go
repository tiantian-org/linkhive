package main

import (
	"os"
	"path/filepath"
	"strings"
)

// loginItemName is the value name of the Windows login item.
const loginItemName = "VPN Hub"

// legacyLoginItemName is the Electron-era Run value that must be removed so old
// and new builds do not start side by side.
const legacyLoginItemName = "cn.zhaojiale.vpnhub"

// applyLoginItem registers or removes the Windows login item and clears any
// Electron-era auto start entry.
func (a *App) applyLoginItem() {
	if a.store == nil {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if runtimeGOOS == "darwin" {
		_ = applyLaunchAgentWith(exe, os.Getenv("VPN_HUB_ENABLE_LOGIN_ITEM"), launchAgentDir(), a.store.Settings().LaunchAtLogin)
		return
	}
	_ = applyLoginItemWith(exe, os.Getenv("VPN_HUB_ENABLE_LOGIN_ITEM"), runtimeGOOS, writeRunKey, a.store.Settings().LaunchAtLogin)
}

// loginItemCommand renders the Run key command without doubled backslashes.
func loginItemCommand(exe string) string {
	return commandLine(exe) + " --hidden --autostart"
}

// loginItemAllowed blocks Run key writes from dev/test executables unless
// VPN_HUB_ENABLE_LOGIN_ITEM is set.
func loginItemAllowed(exe string, env string, goos string) bool {
	if goos == "darwin" {
		lower := strings.ToLower(exe)
		if env != "" && env != "0" {
			return !strings.Contains(lower, "go-build")
		}
		return strings.Contains(lower, ".app/contents/macos/") &&
			!strings.Contains(lower, "go-build") &&
			!strings.Contains(lower, "/temp/") &&
			!strings.HasPrefix(lower, "/var/folders/") &&
			!strings.HasPrefix(lower, "/private/var/folders/") &&
			!strings.HasPrefix(lower, "/tmp/") &&
			!strings.HasPrefix(lower, "/private/tmp/")
	}
	if goos != "windows" {
		return false
	}
	if env != "" && env != "0" {
		return true
	}
	lower := strings.ToLower(exe)
	return !strings.Contains(lower, "go-build") &&
		!strings.Contains(lower, `\temp\`) &&
		!strings.Contains(lower, "/temp/") &&
		!strings.HasSuffix(lower, "_test.exe")
}

// applyLoginItemWith applies the Run key update via the provided writer.
func applyLoginItemWith(exe, env, goos string, write func(name, command string, enabled bool) error, launchAtLogin bool) error {
	if !loginItemAllowed(exe, env, goos) {
		return nil
	}
	if err := write(legacyLoginItemName, "", false); err != nil {
		return err
	}
	return write(loginItemName, loginItemCommand(exe), launchAtLogin)
}

// shouldStartHidden mirrors the Electron hidden-start formula.
func shouldStartHidden(args []string, startMinimized, launchAtLogin bool) bool {
	hasHidden, hasAutostart := false, false
	for _, arg := range args {
		switch arg {
		case "--hidden":
			hasHidden = true
		case "--autostart":
			hasAutostart = true
		}
	}
	return hasHidden || (startMinimized && launchAtLogin && hasAutostart)
}

// writeRunKey stores the auto start command in HKCU\...\Run.
func writeRunKey(name string, command string, enabled bool) error {
	return registryRunKey(name, command, enabled)
}

// commandLine renders the auto start command line.
func commandLine(exe string) string {
	if strings.Contains(exe, " ") {
		return `"` + exe + `"`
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
