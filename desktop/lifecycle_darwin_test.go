//go:build darwin

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoginItemAllowedOnDarwin(t *testing.T) {
	if !loginItemAllowed("/Applications/VPN Hub.app/Contents/MacOS/VPNHub", "", "darwin") {
		t.Fatal("installed .app binary should be allowed")
	}
	for _, bad := range []string{
		"/tmp/VPN Hub.app/Contents/MacOS/VPNHub",
		"/private/tmp/VPN Hub.app/Contents/MacOS/VPNHub",
		"/var/folders/xx/T/go-build123/VPNHub",
		filepath.Join(os.TempDir(), "vpn-hub-test", "VPNHub"),
	} {
		if loginItemAllowed(bad, "", "darwin") {
			t.Fatalf("temp/dev binary must not register LaunchAgent: %s", bad)
		}
	}
}

func TestApplyLaunchAgentWithWritesAndRemovesInDir(t *testing.T) {
	dir := t.TempDir()
	exe := "/Applications/VPN Hub.app/Contents/MacOS/VPNHub"
	if err := applyLaunchAgentWith(exe, "", dir, true); err != nil {
		t.Fatal(err)
	}
	plistPath := filepath.Join(dir, launchAgentLabel+".plist")
	data, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "<string>"+exe+"</string><string>--hidden</string><string>--autostart</string>") ||
		!strings.Contains(text, "<key>Label</key>\n  <string>"+launchAgentLabel+"</string>") {
		t.Fatalf("unexpected plist: %s", text)
	}
	if err := applyLaunchAgentWith(exe, "", dir, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(plistPath); !os.IsNotExist(err) {
		t.Fatalf("plist should be removed when disabled, err=%v", err)
	}
}
