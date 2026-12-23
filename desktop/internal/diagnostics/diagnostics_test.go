package diagnostics

import (
	"strings"
	"testing"
)

func testState() map[string]any {
	return map[string]any{
		"appVersion":    "0.1.0",
		"binaryVersion": "1.3.1",
		"dataDir":       `C:\Users\alice\AppData\Roaming\VPN Hub`,
		"instances": []any{
			map[string]any{
				"id": "a", "name": "测试网关", "server": "1.2.3.4", "serverPort": 443,
				"protocol": "easyconnect", "username": "tester", "socksPort": 1080,
				"httpPort": 8888, "priority": 50, "extraRoutes": []any{}, "forwards": []any{},
			},
		},
		"runtime": map[string]any{
			"a": map[string]any{
				"status": "running", "lastAuth": "password+hid", "hasSession": true,
				"pid": 123, "error": "",
				"resources": map[string]any{"ranges": 4, "domains": 0, "fetchedAt": "2026-11-26T01:00:00Z"},
			},
		},
		"settings": map[string]any{
			"autoSystemProxy": true, "protectProxy": true, "restoreOnExit": true,
			"launchAtLogin": true, "autoConnect": true, "closeToTray": true,
			"debugLogs": false, "bindInterface": "", "extraDirect": []any{}, "pacPort": 18091,
		},
		"deviceProfile": map[string]any{
			"present": true, "source": "official-client-log", "updatedAt": "2026-11-26T00:00:00Z",
		},
		"proxy": map[string]any{
			"autoConfigUrl": "http://127.0.0.1:18091/routes.pac", "ours": true,
			"backupExists": true, "proxyServer": "127.0.0.1:7897",
		},
		"pac": map[string]any{
			"port":  18091,
			"rules": map[string]any{"ranges": 4, "domains": 0, "manualIp": 0, "manualDomain": 0},
			"bytes": 1024, "overlaps": []any{},
		},
		"adapters": []any{"Sangfor VNIC 10.0.0.2/32"},
	}
}

func TestDiagnosticsBundleIsStructuredAndRedacted(t *testing.T) {
	logs := map[string]string{
		"a": "password=hunter2 TWFID=0123456789abcdef hid=abcdef0123456789abcdef0123456789 mac 00:11:22:33:44:55 pNote=abcdef|00:11:22:33:44:55|aGVsbG8= 登录成功",
	}
	secrets := []string{"hunter2", "0123456789abcdef"}
	bundle := BuildBundle(BundleInput{
		State:   testState(),
		Logs:    logs,
		Secrets: secrets,
		Hint:    "GitLab 打不开",
		Env: Env{
			HomeDir: `C:\Users\alice`, Platform: "windows", Release: "10",
			Arch: "x64", Shell: "Wails 0.3.0", IsPackaged: true,
		},
	})

	for _, want := range []string{"VPN Hub 诊断包", "GitLab 打不开", "测试网关", "最近日志", "<用户目录>"} {
		if !strings.Contains(bundle.FullText, want) {
			t.Errorf("bundle is missing %q", want)
		}
	}
	for _, secret := range []string{
		"hunter2", "0123456789abcdef", "abcdef0123456789abcdef0123456789",
		"00:11:22:33:44:55", "aGVsbG8=", "alice",
	} {
		if strings.Contains(bundle.FullText, secret) {
			t.Errorf("bundle leaked %q", secret)
		}
	}
	if !strings.HasPrefix(bundle.Filename, "vpn-hub-diag-") {
		t.Fatalf("filename = %q", bundle.Filename)
	}
}

func TestRedactSensitiveKeepsHelpfulText(t *testing.T) {
	out := RedactSensitive("password auth success, 登录成功，连接 10.40.10.20 失败", nil, "")
	if !strings.Contains(out, "password auth success") {
		t.Fatalf("unexpected redaction: %q", out)
	}
	if !strings.Contains(out, "10.40.10.20") {
		t.Fatalf("unexpected redaction: %q", out)
	}
}

func TestRedactSensitiveMasksSessionTokensAndCookies(t *testing.T) {
	raw := "Update TWFID: 89abcdef01234567 Server session ID: 0a1b2c3d4e5f60718293a4b5c6d7e8f9 cookie: abcdef123456 token=abcdef0123456789 登录成功"
	out := RedactSensitive(raw, nil, "")
	for _, secret := range []string{
		"89abcdef01234567", "0a1b2c3d4e5f60718293a4b5c6d7e8f9", "abcdef123456", "abcdef0123456789",
	} {
		if strings.Contains(out, secret) {
			t.Errorf("secret %q leaked: %q", secret, out)
		}
	}
	if !strings.Contains(out, "登录成功") {
		t.Fatalf("unexpected redaction: %q", out)
	}
}

func TestBuildPromptUsesDefaultHint(t *testing.T) {
	prompt := BuildPrompt("")
	if !strings.Contains(prompt, "请根据诊断包判断是否有异常。") {
		t.Fatalf("unexpected prompt: %q", prompt)
	}
	if !strings.Contains(prompt, "不要索要密码") {
		t.Fatalf("prompt is missing the credential guidance")
	}
}
