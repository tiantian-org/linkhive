package instance

import (
	"context"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/tiantian-org/linkhive/desktop/internal/config"
	"github.com/tiantian-org/linkhive/desktop/internal/secret"
)

func TestLeftoverCleanupScriptEscapesMarker(t *testing.T) {
	dataDir := filepath.Join(string(filepath.Separator)+"base", "O'Connor's apps", "VPN Hub")
	script := leftoverCleanupScript(dataDir)
	marker := strings.ReplaceAll(filepath.Join(dataDir, "generated"), `'`, `''`)
	if !strings.Contains(script, "'*"+marker+"*'") {
		t.Fatalf("script %q does not contain escaped marker '*%s*'", script, marker)
	}
	if !strings.Contains(script, `Name='linkhive.exe'`) || !strings.Contains(script, "Get-CimInstance Win32_Process") {
		t.Fatalf("script %q must filter Win32_Process for linkhive.exe", script)
	}
	if !strings.Contains(script, "Stop-Process") || !strings.Contains(script, "SilentlyContinue") {
		t.Fatalf("script %q must stop matched processes silently", script)
	}
}

func TestCleanupLeftoverInstancesRunsAsyncWithTimeout(t *testing.T) {
	if goruntime.GOOS != "windows" {
		t.Skip("PowerShell cleanup is Windows-only")
	}
	dir := t.TempDir()
	store := writeStore(t, dir, nil)
	called := make(chan struct{}, 1)
	scriptSeen := make(chan string, 1)
	m := NewManager(Deps{DataDir: filepath.Join(dir, "O'Neil"), Store: store})
	m.cleanupScriptFn = func(ctx context.Context, script string) error {
		scriptSeen <- script
		called <- struct{}{}
		deadline, ok := ctx.Deadline()
		if !ok {
			return nil
		}
		remaining := time.Until(deadline)
		if remaining <= 10*time.Second || remaining > 15*time.Second {
			scriptSeen <- ""
		}
		select {
		case <-time.After(250 * time.Millisecond):
		case <-ctx.Done():
		}
		return nil
	}

	start := time.Now()
	m.CleanupLeftoverInstances()
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("CleanupLeftoverInstances blocked caller for %v", elapsed)
	}
	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("cleanup script runner was not invoked asynchronously")
	}
	script := <-scriptSeen
	wantScript := leftoverCleanupScript(m.deps.DataDir)
	if script == "" || script != wantScript {
		t.Fatalf("cleanup script mismatch (or missing ctx deadline): got %q, want %q", script, wantScript)
	}
}

func TestSanitizeLogsRedactsStoredSecrets(t *testing.T) {
	dir := t.TempDir()
	store := config.NewStore(dir, secret.NewWithDataDir(dir))
	if _, err := store.Load(); err != nil {
		t.Fatalf("load store: %v", err)
	}
	inst, err := store.SaveInstance(map[string]any{
		"id": "log1", "name": "Logs", "server": "vpn.example.com", "enabled": true, "protocol": "easyconnect",
	})
	if err != nil {
		t.Fatalf("save instance: %v", err)
	}
	const password = "Sup3r-Private-Password-123"
	const totpSecret = "BASE32TOTPSECRET987654"
	const twfidSecret = "manual-twfid-token-abcdef"
	if err := store.SetSecret(inst.ID, "passwordEnc", password); err != nil {
		t.Fatalf("set password: %v", err)
	}
	if err := store.SetSecret(inst.ID, "totpSecretEnc", totpSecret); err != nil {
		t.Fatalf("set totp: %v", err)
	}
	if err := store.SetSecret(inst.ID, "twfidEnc", twfidSecret); err != nil {
		t.Fatalf("set twfid: %v", err)
	}

	logsDir := filepath.Join(dir, "custom-logs")
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		t.Fatalf("mkdir logs: %v", err)
	}
	logFile := filepath.Join(logsDir, "instance.log")
	original := "start " + password + " middle " + totpSecret + " and " + twfidSecret + " keep-this-line\n"
	if err := os.WriteFile(logFile, []byte(original), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}
	cleanFile := filepath.Join(logsDir, "clean.log")
	cleanContent := "nothing sensitive here\n"
	if err := os.WriteFile(cleanFile, []byte(cleanContent), 0o600); err != nil {
		t.Fatalf("write clean log: %v", err)
	}
	txtFile := filepath.Join(logsDir, "notes.txt")
	txtContent := "untouched " + password
	if err := os.WriteFile(txtFile, []byte(txtContent), 0o600); err != nil {
		t.Fatalf("write txt: %v", err)
	}

	m := NewManager(Deps{
		DataDir:     dir,
		LogPathBase: logsDir,
		Store:       store,
		Runner:      &fakeRunner{},
	})
	m.SanitizeLogs()

	got, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read sanitized log: %v", err)
	}
	for i, secret := range []string{password, totpSecret, twfidSecret} {
		if strings.Contains(string(got), secret) {
			t.Fatalf("sanitized log still contains stored secret index %d", i)
		}
	}
	if !strings.Contains(string(got), "keep-this-line") || !strings.Contains(string(got), "start ***") {
		t.Fatalf("sanitized log lost non-secret content or mask: %q", string(got))
	}

	txtGot, _ := os.ReadFile(txtFile)
	if string(txtGot) != txtContent {
		t.Fatalf("non-.log file was modified: %q", string(txtGot))
	}
	cleanGot, _ := os.ReadFile(cleanFile)
	if string(cleanGot) != cleanContent {
		t.Fatalf("clean .log file content changed: %q", string(cleanGot))
	}

	entries, _ := os.ReadDir(logsDir)
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp") {
			t.Fatalf("temporary file left behind after SanitizeLogs: %s", entry.Name())
		}
	}
}
