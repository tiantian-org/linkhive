package main

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/tiantian-org/linkhive/desktop/internal/config"
)

// bridgeInvokePattern extracts the "jsName: 'GoName'" pairs of the bridge.
var bridgeInvokePattern = regexp.MustCompile(`([A-Za-z0-9_]+):\s*'([A-Za-z0-9_]+)'`)

// bridgeMethods returns the Go method names the bridge expects.
func bridgeMethods(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("scripts", "hub-bridge.js"))
	if err != nil {
		t.Fatalf("read hub-bridge.js: %v", err)
	}
	source := string(raw)
	start := strings.Index(source, "const INVOKE_MAP = {")
	if start < 0 {
		t.Fatal("INVOKE_MAP not found in hub-bridge.js")
	}
	end := strings.Index(source[start:], "\n  };")
	if end < 0 {
		t.Fatal("INVOKE_MAP is not terminated")
	}
	block := source[start : start+end]

	methods := []string{}
	for _, match := range bridgeInvokePattern.FindAllStringSubmatch(block, -1) {
		methods = append(methods, match[2])
	}
	sort.Strings(methods)
	return methods
}

// appMethodNames returns the exported methods of App.
func appMethodNames(t *testing.T) map[string]bool {
	t.Helper()
	typ := reflect.TypeOf(&App{})
	names := map[string]bool{}
	for i := 0; i < typ.NumMethod(); i++ {
		names[typ.Method(i).Name] = true
	}
	return names
}

func TestAppExposesEveryBridgedMethod(t *testing.T) {
	expected := bridgeMethods(t)
	if len(expected) != 37 {
		t.Fatalf("expected 37 bridged methods, got %d", len(expected))
	}
	available := appMethodNames(t)
	for _, name := range expected {
		if !available[name] {
			t.Errorf("App is missing the bridged method %s", name)
		}
	}
}

func TestAppDoesNotExposeExtraPublicMethods(t *testing.T) {
	expected := map[string]bool{}
	for _, name := range bridgeMethods(t) {
		expected[name] = true
	}
	// The lifecycle hooks are not part of the renderer contract.
	allowed := map[string]bool{
		"startup": true, "domReady": true, "beforeClose": true,
		"shutdown": true, "onSecondInstance": true,
	}
	for name := range appMethodNames(t) {
		if expected[name] || allowed[name] {
			continue
		}
		t.Errorf("App exposes an unexpected public method %s", name)
	}
}

func TestParseServerInput(t *testing.T) {
	cases := []struct {
		raw    string
		port   int
		server string
		out    int
	}{
		{raw: "1.2.3.4", port: 443, server: "1.2.3.4", out: 443},
		{raw: "https://host/path", port: 0, server: "host", out: 443},
		{raw: "host:8443", port: 0, server: "host", out: 8443},
		{raw: "host:8443", port: 443, server: "host", out: 443},
		{raw: "[fe80::1]", port: 0, server: "fe80::1", out: 443},
		{raw: "[fe80::1]:9443", port: 0, server: "fe80::1", out: 9443},
		{raw: "  host  ", port: 443, server: "host", out: 443},
	}
	for _, tc := range cases {
		server, port := parseServerInput(tc.raw, tc.port)
		if server != tc.server || port != tc.out {
			t.Errorf("parseServerInput(%q, %d) = (%q, %d), want (%q, %d)",
				tc.raw, tc.port, server, port, tc.server, tc.out)
		}
	}
}

func TestAssignAutoPortsAvoidsConflicts(t *testing.T) {
	instances := []config.Instance{
		{ID: "a", SocksPort: 1080, HTTPPort: 8888, Forwards: []config.Forward{{Type: "tcp", LocalPort: 15432}}},
	}
	socks, http := assignAutoPorts(instances, "", 0, 0, nil)
	if socks == 1080 || http == 8888 {
		t.Fatalf("ports %d/%d collide with the existing instance", socks, http)
	}
	if socks == http {
		t.Fatalf("socks and http port must differ, got %d", socks)
	}

	// A desired port that is free is kept.
	socks, http = assignAutoPorts(instances, "", 1081, 8889, nil)
	if socks != 1081 || http != 8889 {
		t.Fatalf("ports = %d/%d, want 1081/8889", socks, http)
	}

	// Reserved ports are skipped.
	socks, _ = assignAutoPorts(instances, "", 0, 0, []int{1080})
	if socks == 1080 {
		t.Fatal("a reserved port must not be picked")
	}
}

func TestBeforeCloseHonoursCloseToTray(t *testing.T) {
	dir := t.TempDir()
	app := NewApp()
	app.dataDir = dir
	store := config.NewStore(dir, nil)
	if _, err := store.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	app.store = store

	store.UpdateSettings(map[string]any{"closeToTray": true})
	if !app.shouldHideOnClose() {
		t.Fatal("shouldHideOnClose must be true when closeToTray is enabled")
	}

	// Wails cannot recreate a destroyed native window while keeping the tray
	// alive, so closeToTray=false also hides to tray rather than killing VPNs.
	store.UpdateSettings(map[string]any{"closeToTray": false})
	if !app.shouldHideOnClose() {
		t.Fatal("shouldHideOnClose must keep the app running when closeToTray is disabled")
	}

	app.mu.Lock()
	app.quitting = true
	app.mu.Unlock()
	if app.shouldHideOnClose() {
		t.Fatal("shouldHideOnClose must be false while quitting")
	}
}

func TestStatusTextCoversEveryRuntimeStatus(t *testing.T) {
	for _, status := range []string{"stopped", "starting", "auth", "running", "stopping", "error"} {
		if _, ok := statusText[status]; !ok {
			t.Errorf("statusText is missing %q", status)
		}
	}
}
