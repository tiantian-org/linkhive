//go:build darwin

package main

import (
	"bytes"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"

	"github.com/tiantian-org/linkhive/desktop/internal/desktoputil"
)

// launchAgentLabel is the LaunchAgent label and plist base name.
const launchAgentLabel = appID

// launchAgentDir is ~/Library/LaunchAgents of the current user.
func launchAgentDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, "Library", "LaunchAgents")
}

// buildLaunchAgentPlist renders a LaunchAgent that runs the packaged app with
// --hidden --autostart at login.
func buildLaunchAgentPlist(exe string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>` + escapeXML(launchAgentLabel) + `</string>
  <key>ProgramArguments</key>
  <array><string>` + escapeXML(exe) + `</string><string>--hidden</string><string>--autostart</string></array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <false/>
</dict>
</plist>
`)
}

func escapeXML(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// applyLaunchAgentWith writes or removes the user LaunchAgent plist. dir and
// env allow tests to target a temporary directory without touching ~/Library.
func applyLaunchAgentWith(exe, env, dir string, enabled bool) error {
	if dir == "" || !loginItemAllowed(exe, env, "darwin") {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	plistPath := filepath.Join(dir, launchAgentLabel+".plist")
	if !enabled {
		if err := os.Remove(plistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	data := buildLaunchAgentPlist(exe)
	if err := desktoputil.WriteTextAtomic(plistPath, string(data)); err != nil {
		return err
	}
	return os.Chmod(plistPath, 0o644)
}

// registryRunKey is only called by the Windows Run-key path.
func registryRunKey(name string, command string, enabled bool) error {
	return errors.New("macOS 使用 LaunchAgent 实现开机自启")
}
