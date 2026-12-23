//go:build !windows

package secret

import "fmt"

// protect is unavailable outside Windows; the codec falls back to the plain
// format so that secrets are never lost.
func protect(data []byte) ([]byte, error) {
	return nil, fmt.Errorf("secret: DPAPI is only available on Windows")
}

// unprotect is unavailable outside Windows.
func unprotect(data []byte) ([]byte, error) {
	return nil, fmt.Errorf("secret: DPAPI is only available on Windows")
}

// loadOSCryptKey is unavailable outside Windows because the stored key is
// protected by DPAPI.
func (c *Codec) loadOSCryptKey() ([]byte, error) {
	return nil, ErrNoOSCryptKey
}
