package desktoputil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnsureDirAndAtomicWrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "deeper")
	if err := EnsureDir(dir); err != nil {
		t.Fatalf("ensure dir: %v", err)
	}
	file := filepath.Join(dir, "config.json")
	if err := WriteJSONAtomic(file, map[string]any{"hello": "世界"}); err != nil {
		t.Fatalf("write: %v", err)
	}
	var out map[string]any
	if err := ReadJSON(file, &out); err != nil {
		t.Fatalf("read: %v", err)
	}
	if out["hello"] != "世界" {
		t.Fatalf("content = %v", out)
	}

	// A second write must replace the file completely.
	if err := WriteJSONAtomic(file, map[string]any{"hello": "again"}); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	out = map[string]any{}
	if err := ReadJSON(file, &out); err != nil {
		t.Fatalf("reread: %v", err)
	}
	if out["hello"] != "again" {
		t.Fatalf("content = %v", out)
	}

	// No temporary files must be left behind.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("temporary file left behind: %s", entry.Name())
		}
	}
}

func TestReadJSONReportsMissingFile(t *testing.T) {
	var out map[string]any
	if err := ReadJSON(filepath.Join(t.TempDir(), "missing.json"), &out); err == nil {
		t.Fatal("expected an error for a missing file")
	}
}

func TestRedactTextMasksSecrets(t *testing.T) {
	raw := "TWFID: cafebabecafebabe Server session ID: deadbeefdeadbeefdeadbeefdeadbeef"
	out := RedactText(raw, nil)
	if strings.Contains(out, "cafebabecafebabe") {
		t.Fatalf("TWFID leaked: %q", out)
	}
	if strings.Contains(out, "deadbeefdeadbeefdeadbeefdeadbeef") {
		t.Fatalf("session id leaked: %q", out)
	}
	if !strings.Contains(out, "TWFID: ***") {
		t.Fatalf("unexpected redaction result: %q", out)
	}
}

func TestRedactTextKeepsUsefulContent(t *testing.T) {
	out := RedactText("password auth success, 登录成功，连接 10.40.10.20 失败", nil)
	if !strings.Contains(out, "password auth success") {
		t.Fatalf("unexpected redaction result: %q", out)
	}
	if !strings.Contains(out, "10.40.10.20") {
		t.Fatalf("unexpected redaction result: %q", out)
	}
}

func TestRedactSensitiveMasksCredentialsAndAddresses(t *testing.T) {
	raw := "Update TWFID: 89abcdef01234567 cookie: abcdef123456 token=abcdef0123456789 mac 00:11:22:33:44:55 登录成功"
	out := RedactSensitive(raw, RedactOptions{Mask: "<已隐藏>"})
	for _, secret := range []string{"89abcdef01234567", "abcdef123456", "abcdef0123456789", "00:11:22:33:44:55"} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked: %q", secret, out)
		}
	}
	if !strings.Contains(out, "登录成功") {
		t.Fatalf("unexpected redaction result: %q", out)
	}
}

func TestRedactSensitiveReplacesHomeDir(t *testing.T) {
	out := RedactSensitive("path C:\\Users\\alice\\AppData", RedactOptions{HomeDir: "C:\\Users\\alice"})
	if strings.Contains(out, "alice") {
		t.Fatalf("home dir leaked: %q", out)
	}
	if !strings.Contains(out, HomePlaceholder) {
		t.Fatalf("unexpected redaction result: %q", out)
	}
}

func TestRedactSensitiveReplacesKnownSecrets(t *testing.T) {
	out := RedactSensitive("token value hunter2secret", RedactOptions{Secrets: []string{"hunter2secret"}})
	if strings.Contains(out, "hunter2secret") {
		t.Fatalf("secret leaked: %q", out)
	}
}

func TestAppendRotating(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "app.log")
	AppendRotating(file, "first\n", 10, 2)
	AppendRotating(file, "second\n", 10, 2)
	AppendRotating(file, "third\n", 10, 2)

	content, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(string(content), "third") {
		t.Fatalf("unexpected content: %q", content)
	}
	if _, err := os.Stat(file + ".1"); err != nil {
		t.Fatalf("expected a rotated file: %v", err)
	}
}

func TestShortError(t *testing.T) {
	if got := ShortError(nil); got != "" {
		t.Fatalf("short error = %q", got)
	}
	long := strings.Repeat("x", 600)
	got := ShortError(&testError{message: long})
	if len([]rune(got)) != 501 {
		t.Fatalf("short error length = %d", len([]rune(got)))
	}
}

func TestIsPortFreeAndListening(t *testing.T) {
	free, err := IsPortFree(0, "127.0.0.1")
	if err != nil {
		t.Fatalf("is port free: %v", err)
	}
	if !free {
		t.Fatal("expected port 0 to be free")
	}
	if IsPortListening(1, "127.0.0.1", 2000000000) {
		t.Fatal("expected port 1 to be closed")
	}
}

type testError struct {
	message string
}

func (e *testError) Error() string { return e.message }
