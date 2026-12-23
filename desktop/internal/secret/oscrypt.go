package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
)

// decryptOSCrypt decrypts a Chromium OSCrypt envelope with the given AES key.
//
// Electron's safeStorage on Windows writes the "v10" envelope but encrypts
// with AES-256-GCM (12 byte nonce, 16 byte tag appended to the ciphertext).
// The "v11" envelope uses the same construction. A CBC variant is accepted as
// a fallback because some Chromium builds used it.
func decryptOSCrypt(blob []byte, key []byte) (string, error) {
	if len(key) != 32 {
		return "", fmt.Errorf("secret: unexpected OSCrypt key length %d", len(key))
	}
	if len(blob) < 3+12 {
		return "", fmt.Errorf("secret: OSCrypt blob is too short")
	}
	version := string(blob[:3])
	nonce := blob[3:15]
	payload := blob[15:]

	switch version {
	case "v10", "v11":
	default:
		return "", fmt.Errorf("secret: unsupported OSCrypt version %q", version)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if plain, err := gcm.Open(nil, nonce, payload, nil); err == nil {
		return string(plain), nil
	}

	// Fall back to the CBC variant used by older Chromium builds.
	if len(payload)%aes.BlockSize == 0 {
		iv := make([]byte, aes.BlockSize)
		copy(iv, nonce)
		plain := make([]byte, len(payload))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, payload)
		if text, err := stripPKCS7(plain); err == nil {
			return text, nil
		}
	}
	return "", fmt.Errorf("secret: cannot decrypt the OSCrypt envelope")
}

// stripPKCS7 removes the PKCS#7 padding of a CBC decrypted buffer.
func stripPKCS7(data []byte) (string, error) {
	if len(data) == 0 {
		return "", fmt.Errorf("secret: empty CBC payload")
	}
	pad := int(data[len(data)-1])
	if pad <= 0 || pad > aes.BlockSize || pad > len(data) {
		return "", fmt.Errorf("secret: invalid CBC padding")
	}
	return string(data[:len(data)-pad]), nil
}
