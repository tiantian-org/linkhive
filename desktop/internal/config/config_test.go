package config

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/tiantian-org/linkhive/desktop/internal/secret"
)

// newTestStore creates a store in an isolated temporary directory.
func newTestStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	store := NewStore(dir, secret.NewWithDataDir(dir))
	if _, err := store.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	return store
}

func TestSecretsAreEncryptedAndStrippedFromPublicState(t *testing.T) {
	store := newTestStore(t)
	saved, err := store.SaveInstance(map[string]any{
		"name": "测试", "server": "1.2.3.4", "username": "u", "passwordEnc": "",
	})
	if err != nil {
		t.Fatalf("save instance: %v", err)
	}
	if err := store.SetSecret(saved.ID, "passwordEnc", "p@ss"); err != nil {
		t.Fatalf("set secret: %v", err)
	}

	stored := store.FindInstance(saved.ID)
	if stored == nil {
		t.Fatal("instance not found")
	}
	if stored.PasswordEnc == "p@ss" {
		t.Fatal("password must not be stored in clear text")
	}
	if got := store.GetSecret(saved.ID, "passwordEnc"); got != "p@ss" {
		t.Fatalf("secret = %q, want p@ss", got)
	}

	public := PublicInstanceOf(*stored)
	encoded, _ := json.Marshal(public)
	if strings.Contains(string(encoded), "passwordEnc") {
		t.Fatalf("public instance leaks the encrypted field: %s", encoded)
	}
	if !strings.Contains(string(encoded), `"hasPassword":true`) {
		t.Fatalf("public instance misses hasPassword: %s", encoded)
	}

	profile := store.ExportProfile()
	encodedProfile, _ := json.Marshal(profile)
	if strings.Contains(string(encodedProfile), "passwordEnc") {
		t.Fatalf("profile leaks the encrypted field: %s", encodedProfile)
	}
	if strings.Contains(string(encodedProfile), "p@ss") {
		t.Fatalf("profile leaks the password: %s", encodedProfile)
	}

	store.UpdateSettings(map[string]any{"mcpToken": "local-secret-token"})
	visible := store.PublicState(nil)
	settings, _ := visible["settings"].(map[string]any)
	if _, ok := settings["mcpToken"]; ok {
		t.Fatal("public settings must not expose mcpToken")
	}
	encodedState, _ := json.Marshal(visible)
	if strings.Contains(string(encodedState), "local-secret-token") {
		t.Fatalf("public state leaks the mcp token: %s", encodedState)
	}
}

func TestPortConflictsAreRejectedForEnabledInstances(t *testing.T) {
	a := NewInstance(map[string]any{
		"name": "a", "server": "1.1.1.1", "username": "u", "socksPort": 1080, "httpPort": 8888,
	})
	b := NewInstance(map[string]any{
		"name": "b", "server": "2.2.2.2", "username": "u", "socksPort": 1080, "httpPort": 8889,
	})
	errs, _ := ValidateInstance(b, []Instance{a}, true)
	if !containsSubstring(errs, "1080") {
		t.Fatalf("expected a port conflict error, got %v", errs)
	}

	b.Enabled = false
	errs, _ = ValidateInstance(b, []Instance{a}, true)
	if containsSubstring(errs, "1080") {
		t.Fatalf("disabled instances must not conflict, got %v", errs)
	}
}

func TestManualRuleProxyTypeIsNormalizedAndPreserved(t *testing.T) {
	normalized := NormalizeState(map[string]any{
		"manualRules": []any{
			map[string]any{"kind": "cidr", "value": "172.32.10.1", "targetId": "a", "proxyType": "socks5"},
			map[string]any{"kind": "cidr", "value": "10.0.0.1", "targetId": "a", "proxyType": "invalid"},
		},
	})
	if len(normalized.ManualRules) != 2 {
		t.Fatalf("expected 2 manual rules, got %d", len(normalized.ManualRules))
	}
	if normalized.ManualRules[0].ProxyType != "socks5" {
		t.Fatalf("proxyType = %q, want socks5", normalized.ManualRules[0].ProxyType)
	}
	if normalized.ManualRules[1].ProxyType != "http" {
		t.Fatalf("proxyType = %q, want http", normalized.ManualRules[1].ProxyType)
	}

	source := newTestStore(t)
	saved, err := source.SaveInstance(map[string]any{
		"name": "早诊早治", "server": "111.203.193.193", "username": "u",
		"socksPort": 1080, "httpPort": 8888,
	})
	if err != nil {
		t.Fatalf("save instance: %v", err)
	}
	source.SaveManualRules([]map[string]any{
		{"kind": "cidr", "value": "172.32.10.1", "targetId": saved.ID, "proxyType": "socks5"},
	})

	target := newTestStore(t)
	if _, err := target.ImportProfile(source.ExportProfile()); err != nil {
		t.Fatalf("import profile: %v", err)
	}
	rules := target.ManualRules()
	if len(rules) != 1 {
		t.Fatalf("expected 1 manual rule, got %d", len(rules))
	}
	if rules[0].ProxyType != "socks5" {
		t.Fatalf("proxyType = %q, want socks5", rules[0].ProxyType)
	}
	if rules[0].TargetID != saved.ID {
		// The imported instance gets a new id, so the rule must point at the
		// remapped instance.
		imported := target.Instances()
		if len(imported) != 1 || rules[0].TargetID != imported[0].ID {
			t.Fatalf("manual rule target = %q, want %q", rules[0].TargetID, imported[0].ID)
		}
	}
}

func TestInvalidServerAndRatesAreRejected(t *testing.T) {
	bad := NewInstance(map[string]any{"name": "x", "server": "https://host/path", "username": "u"})
	errs, _ := ValidateInstance(bad, nil, true)
	if len(errs) == 0 {
		t.Fatal("expected validation errors for a URL in the server field")
	}

	badCidr := NewInstance(map[string]any{
		"name": "y", "server": "1.2.3.4", "username": "u", "extraRoutes": []any{"300.1.1.0/24"},
	})
	errs, _ = ValidateInstance(badCidr, nil, true)
	if !containsSubstring(errs, "补充网段") {
		t.Fatalf("expected a CIDR error, got %v", errs)
	}
}

func TestForwardPortsCannotCollide(t *testing.T) {
	a := NewInstance(map[string]any{
		"name": "a", "server": "1.1.1.1", "username": "u", "socksPort": 1080, "httpPort": 8888,
		"forwards": []any{map[string]any{"type": "tcp", "localPort": 15432, "remote": "10.0.0.1:5432"}},
	})
	own := NewInstance(map[string]any{
		"name": "b", "server": "2.2.2.2", "username": "u", "socksPort": 1081, "httpPort": 8889,
		"forwards": []any{map[string]any{"type": "tcp", "localPort": 8889, "remote": "10.0.0.1:80"}},
	})
	errs, _ := ValidateInstance(own, []Instance{a}, true)
	if !containsSubstring(errs, "本实例的 HTTP 端口") {
		t.Fatalf("expected an own-proxy collision, got %v", errs)
	}

	udpOk := NewInstance(map[string]any{
		"name": "c", "server": "3.3.3.3", "username": "u", "socksPort": 1082, "httpPort": 8890,
		"forwards": []any{map[string]any{"type": "udp", "localPort": 8890, "remote": "10.0.0.1:53"}},
	})
	errs, _ = ValidateInstance(udpOk, []Instance{a}, true)
	if len(errs) != 0 {
		t.Fatalf("expected no errors for a UDP forward, got %v", errs)
	}

	otherProxy := NewInstance(map[string]any{
		"name": "d", "server": "4.4.4.4", "username": "u", "socksPort": 1083, "httpPort": 8891,
		"forwards": []any{map[string]any{"type": "tcp", "localPort": 1080, "remote": "10.0.0.1:80"}},
	})
	errs, _ = ValidateInstance(otherProxy, []Instance{a}, true)
	if !containsSubstring(errs, "SOCKS 端口") {
		t.Fatalf("expected a SOCKS port collision, got %v", errs)
	}

	proxyVsForward := NewInstance(map[string]any{
		"name": "e", "server": "5.5.5.5", "username": "u", "socksPort": 1084, "httpPort": 15432,
		"forwards": []any{},
	})
	errs, _ = ValidateInstance(proxyVsForward, []Instance{a}, true)
	if !containsSubstring(errs, "端口转发") {
		t.Fatalf("expected a forward collision, got %v", errs)
	}

	forwardVsForward := NewInstance(map[string]any{
		"name": "f", "server": "6.6.6.6", "username": "u", "socksPort": 1085, "httpPort": 8892,
		"forwards": []any{map[string]any{"type": "tcp", "localPort": 15432, "remote": "10.0.0.1:80"}},
	})
	errs, _ = ValidateInstance(forwardVsForward, []Instance{a}, true)
	if !containsSubstring(errs, "端口转发") {
		t.Fatalf("expected a forward collision, got %v", errs)
	}

	duplicate := NewInstance(map[string]any{
		"name": "g", "server": "7.7.7.7", "username": "u", "socksPort": 1086, "httpPort": 8893,
		"forwards": []any{
			map[string]any{"type": "tcp", "localPort": 20000, "remote": "10.0.0.1:80"},
			map[string]any{"type": "tcp", "localPort": 20000, "remote": "10.0.0.2:80"},
		},
	})
	errs, _ = ValidateInstance(duplicate, nil, true)
	if !containsSubstring(errs, "重复") {
		t.Fatalf("expected a duplicate forward error, got %v", errs)
	}
}

func TestLegacyProfileImportRemapsNamesAndKeepsSecretsEmpty(t *testing.T) {
	store := newTestStore(t)
	added, err := store.ImportProfile(Profile{
		Kind: ProfileKind,
		Instances: []ProfileInstance{{
			Name: "a", Server: "1.1.1.1", Username: "u", SocksPort: 1080, HTTPPort: 8888,
		}},
	})
	if err != nil {
		t.Fatalf("import profile: %v", err)
	}
	if added != 1 {
		t.Fatalf("added = %d, want 1", added)
	}
	instances := store.Instances()
	if len(instances) != 1 {
		t.Fatalf("expected 1 instance, got %d", len(instances))
	}
	if instances[0].PasswordEnc != "" {
		t.Fatal("imported instances must not carry credentials")
	}
	if got := store.GetSecret(instances[0].ID, "passwordEnc"); got != "" {
		t.Fatalf("secret = %q, want empty", got)
	}
}

func TestStorePersistsAcrossReload(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir, secret.NewWithDataDir(dir))
	if _, err := store.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	saved, err := store.SaveInstance(map[string]any{
		"name": "  持久化  ", "server": "1.2.3.4", "username": "u", "socksPort": 1080, "httpPort": 8888,
	})
	if err != nil {
		t.Fatalf("save instance: %v", err)
	}
	if err := store.SetSecret(saved.ID, "passwordEnc", "s3cret"); err != nil {
		t.Fatalf("set secret: %v", err)
	}
	store.UpdateSettings(map[string]any{"pacPort": 18092})

	reloaded := NewStore(dir, secret.NewWithDataDir(dir))
	if _, err := reloaded.Load(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := reloaded.Settings().PacPort; got != 18092 {
		t.Fatalf("pacPort = %d, want 18092", got)
	}
	if got := reloaded.GetSecret(saved.ID, "passwordEnc"); got != "s3cret" {
		t.Fatalf("secret = %q, want s3cret", got)
	}
}

func TestDeleteInstanceAlsoRemovesItsRules(t *testing.T) {
	store := newTestStore(t)
	saved, err := store.SaveInstance(map[string]any{
		"name": "a", "server": "1.1.1.1", "username": "u", "socksPort": 1080, "httpPort": 8888,
	})
	if err != nil {
		t.Fatalf("save instance: %v", err)
	}
	store.SaveManualRules([]map[string]any{
		{"kind": "cidr", "value": "172.32.10.1", "targetId": saved.ID},
	})
	if err := store.DeleteInstance(saved.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if len(store.ManualRules()) != 0 {
		t.Fatal("manual rules of a deleted instance must be removed")
	}
	if len(store.Instances()) != 0 {
		t.Fatal("instance was not deleted")
	}
}

func TestNormalizeInstanceAppliesDefaults(t *testing.T) {
	inst := NormalizeInstance(map[string]any{
		"name":        "  名字  ",
		"protocol":    "unknown",
		"server":      "  1.2.3.4  ",
		"serverPort":  "8443",
		"priority":    300,
		"notes":       strings.Repeat("x", 600),
	})
	if inst.Name != "名字" {
		t.Fatalf("name = %q", inst.Name)
	}
	if inst.Protocol != "easyconnect" {
		t.Fatalf("protocol = %q, want easyconnect", inst.Protocol)
	}
	if inst.Server != "1.2.3.4" {
		t.Fatalf("server = %q", inst.Server)
	}
	if inst.ServerPort != 8443 {
		t.Fatalf("serverPort = %d, want 8443", inst.ServerPort)
	}
	if inst.Priority != 100 {
		t.Fatalf("priority = %d, want 100", inst.Priority)
	}
	if len([]rune(inst.Notes)) != 500 {
		t.Fatalf("notes length = %d, want 500", len([]rune(inst.Notes)))
	}
	if inst.LoginDomain != "Radius" {
		t.Fatalf("loginDomain = %q, want Radius", inst.LoginDomain)
	}
}

// containsSubstring reports whether any of the messages contains needle.
func containsSubstring(messages []string, needle string) bool {
	for _, message := range messages {
		if strings.Contains(message, needle) {
			return true
		}
	}
	return false
}
