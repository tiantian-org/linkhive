package secret

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCodecRoundTripAndLegacy(t *testing.T) {
	codec := New()
	got := codec.Encrypt("s3cret-密码")
	if got == "" || got == "s3cret-密码" {
		t.Fatalf("expected an encoded secret, got %q", got)
	}
	if back := codec.Decrypt(got); back != "s3cret-密码" {
		t.Fatalf("round trip mismatch: %q", back)
	}

	legacy := "plain:" + base64.StdEncoding.EncodeToString([]byte("old-pass"))
	if back := codec.Decrypt(legacy); back != "old-pass" {
		t.Fatalf("plain prefix failed: %q", back)
	}

	if back := codec.Decrypt("garbage"); back != "" {
		t.Fatalf("expected an empty result for bad input, got %q", back)
	}
	if back := codec.Decrypt(""); back != "" {
		t.Fatalf("expected an empty result for an empty input, got %q", back)
	}
	if back := codec.Decrypt("plain:not-base64!!"); back != "" {
		t.Fatalf("expected an empty result for broken base64, got %q", back)
	}
}

func TestEncryptUsesDPAPIOnWindows(t *testing.T) {
	codec := New()
	encrypted := codec.Encrypt("value")
	if strings.HasPrefix(encrypted, PrefixPlain) {
		t.Skip("DPAPI is unavailable on this platform")
	}
	if !strings.HasPrefix(encrypted, PrefixDPAPI) {
		t.Fatalf("expected a %s prefix, got %q", PrefixDPAPI, encrypted)
	}
}

func TestDecryptDPAPIPrefix(t *testing.T) {
	codec := New()
	encrypted := codec.Encrypt("dpapi-value")
	if !strings.HasPrefix(encrypted, PrefixDPAPI) {
		t.Skip("DPAPI is unavailable on this platform")
	}
	if back := codec.Decrypt(encrypted); back != "dpapi-value" {
		t.Fatalf("decrypt = %q", back)
	}
}

func TestDecryptElectronV1Blob(t *testing.T) {
	codec := New()
	// Electron's safeStorage on Windows produces a raw DPAPI blob. Wrapping it
	// in the v1: prefix must stay readable.
	blob, err := protect([]byte("electron-value"))
	if err != nil {
		t.Skipf("DPAPI is unavailable on this platform: %v", err)
	}
	stored := PrefixV1 + base64.StdEncoding.EncodeToString(blob)
	if back := codec.Decrypt(stored); back != "electron-value" {
		t.Fatalf("decrypt = %q", back)
	}
}

func TestDecryptV1WithCorruptedBlob(t *testing.T) {
	codec := New()
	stored := PrefixV1 + base64.StdEncoding.EncodeToString([]byte("not-a-dpapi-blob"))
	if back := codec.Decrypt(stored); back != "" {
		t.Fatalf("expected an empty result, got %q", back)
	}
}

func TestDefaultDataDirHonoursEnvironment(t *testing.T) {
	t.Setenv("VPN_HUB_DATA_DIR", "D:\\custom\\dir")
	if got := DefaultDataDir(); got != "D:\\custom\\dir" {
		t.Fatalf("data dir = %q", got)
	}
}

func TestDecryptRealElectronSample(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real configuration integration test")
	}
	path := os.Getenv("VPN_HUB_REAL_CONFIG")
	if path == "" {
		appData := os.Getenv("APPDATA")
		if appData == "" {
			t.Skip("no APPDATA available")
		}
		path = filepath.Join(appData, "VPN Hub", "config.json")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("no real configuration at %s", path)
	}
	var state struct {
		Instances []struct {
			PasswordEnc   string `json:"passwordEnc"`
			TOTPSecretEnc string `json:"totpSecretEnc"`
			TwfidEnc      string `json:"twfidEnc"`
		} `json:"instances"`
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	codec := NewWithDataDir(filepath.Dir(path))
	checked := 0
	for _, inst := range state.Instances {
		for _, field := range []string{inst.PasswordEnc, inst.TOTPSecretEnc, inst.TwfidEnc} {
			if field == "" {
				continue
			}
			checked++
			plain := codec.Decrypt(field)
			if plain == "" {
				t.Fatalf("failed to decrypt a stored %s secret from %s", fieldPrefix(field), path)
			}
			// Never print the secret itself.
			t.Logf("decrypted a %s secret of %d bytes", fieldPrefix(field), len(plain))
		}
	}
	if checked == 0 {
		t.Skip("the real configuration does not contain any encrypted secret")
	}
}

// fieldPrefix returns the storage prefix of an encrypted field.
func fieldPrefix(stored string) string {
	if index := strings.Index(stored, ":"); index > 0 {
		return stored[:index]
	}
	return "unknown"
}
