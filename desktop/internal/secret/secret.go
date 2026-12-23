// Package secret encrypts and decrypts the credentials stored in config.json.
//
// Three on-disk formats are supported:
//
//	plain:<base64 utf-8>  legacy fallback written by early Electron builds
//	v1:<base64>           Electron safeStorage blob (Windows DPAPI, or an
//	                      OSCrypt v10/v11 blob when the key lives in Local State)
//	dpapi:<base64>        native Windows DPAPI blob written by this application
//
// Decryption never fails loudly: an unreadable secret yields an empty string so
// that a broken entry can never prevent the desktop shell from starting.
package secret

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Prefixes of the supported on-disk formats.
const (
	PrefixPlain = "plain:"
	PrefixV1    = "v1:"
	PrefixDPAPI = "dpapi:"
)

// Codec encrypts and decrypts secrets for a single data directory.
type Codec struct {
	dataDir string
}

// New returns a codec bound to the default data directory.
func New() *Codec {
	return NewWithDataDir(DefaultDataDir())
}

// NewWithDataDir returns a codec bound to dataDir. The directory is only used
// to locate the Electron "Local State" file when decrypting v1: OSCrypt blobs.
func NewWithDataDir(dataDir string) *Codec {
	return &Codec{dataDir: dataDir}
}

// DefaultDataDir returns the directory that holds config.json. The
// VPN_HUB_DATA_DIR environment variable takes precedence, matching the
// convention used by the Electron build.
func DefaultDataDir() string {
	if custom := strings.TrimSpace(os.Getenv("VPN_HUB_DATA_DIR")); custom != "" {
		return custom
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "VPN Hub"
	}
	return filepath.Join(base, "VPN Hub")
}

// Encrypt encrypts plain and returns the stored representation. It falls back
// to the plain format when the platform key store is unavailable.
func (c *Codec) Encrypt(plain string) string {
	blob, err := protect([]byte(plain))
	if err == nil {
		return PrefixDPAPI + base64.StdEncoding.EncodeToString(blob)
	}
	return PrefixPlain + base64.StdEncoding.EncodeToString([]byte(plain))
}

// Decrypt decrypts a stored secret. Unsupported or corrupted values yield an
// empty string.
func (c *Codec) Decrypt(stored string) string {
	if stored == "" {
		return ""
	}
	switch {
	case strings.HasPrefix(stored, PrefixDPAPI):
		blob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, PrefixDPAPI))
		if err != nil {
			return ""
		}
		plain, err := unprotect(blob)
		if err != nil {
			return ""
		}
		return string(plain)
	case strings.HasPrefix(stored, PrefixV1):
		return c.decryptV1(stored)
	case strings.HasPrefix(stored, PrefixPlain):
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, PrefixPlain))
		if err != nil {
			return ""
		}
		return string(raw)
	default:
		return ""
	}
}

// decryptV1 decrypts a blob produced by Electron's safeStorage. The blob is
// either a raw DPAPI protected payload or a Chromium OSCrypt envelope.
func (c *Codec) decryptV1(stored string) string {
	blob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, PrefixV1))
	if err != nil || len(blob) == 0 {
		return ""
	}
	if plain, err := unprotect(blob); err == nil {
		return string(plain)
	}
	if len(blob) > 3 && (strings.HasPrefix(string(blob[:3]), "v10") || strings.HasPrefix(string(blob[:3]), "v11")) {
		if plain, err := c.decryptOSCrypt(blob); err == nil {
			return plain
		}
	}
	return ""
}

// decryptOSCrypt decrypts a Chromium OSCrypt envelope using the AES key that
// is stored (DPAPI protected) in the Electron "Local State" file.
func (c *Codec) decryptOSCrypt(blob []byte) (string, error) {
	key, err := c.loadOSCryptKey()
	if err != nil {
		return "", err
	}
	return decryptOSCrypt(blob, key)
}

// localStatePath returns the path of the Electron "Local State" file.
func (c *Codec) localStatePath() string {
	return filepath.Join(c.dataDir, "Local State")
}

// ErrNoOSCryptKey is returned when the OSCrypt key cannot be located.
var ErrNoOSCryptKey = fmt.Errorf("secret: OSCrypt key not available")
