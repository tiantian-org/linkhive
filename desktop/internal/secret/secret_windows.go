//go:build windows

package secret

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	crypt32                = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectData   = crypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = crypt32.NewProc("CryptUnprotectData")
)

// cryptDataBlob mirrors the DATA_BLOB structure expected by crypt32.dll.
type cryptDataBlob struct {
	cbData uint32
	pbData *byte
}

// protect encrypts data with the Windows DPAPI for the current user.
func protect(data []byte) ([]byte, error) {
	return cryptData(data, true)
}

// unprotect decrypts a Windows DPAPI blob.
func unprotect(data []byte) ([]byte, error) {
	return cryptData(data, false)
}

// cryptData performs a CryptProtectData / CryptUnprotectData round trip.
func cryptData(input []byte, encrypt bool) ([]byte, error) {
	if len(input) == 0 {
		input = []byte{0}
	}
	in := cryptDataBlob{cbData: uint32(len(input)), pbData: &input[0]}
	var out cryptDataBlob

	var ok uintptr
	if encrypt {
		ok, _, _ = procCryptProtectData.Call(
			uintptr(unsafe.Pointer(&in)),
			0,   // szDataDescr
			0,   // pOptionalEntropy
			0,   // pvReserved
			0,   // pPromptStruct
			0x1, // CRYPTPROTECT_UI_FORBIDDEN
			uintptr(unsafe.Pointer(&out)),
		)
	} else {
		ok, _, _ = procCryptUnprotectData.Call(
			uintptr(unsafe.Pointer(&in)),
			0,   // ppszDataDescr
			0,   // pOptionalEntropy
			0,   // pvReserved
			0,   // pPromptStruct
			0x1, // CRYPTPROTECT_UI_FORBIDDEN
			uintptr(unsafe.Pointer(&out)),
		)
	}
	runtime.KeepAlive(&in)
	if ok == 0 {
		return nil, fmt.Errorf("secret: crypt32 operation failed")
	}
	if out.pbData == nil || out.cbData == 0 {
		return nil, fmt.Errorf("secret: crypt32 returned an empty payload")
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.pbData)))
	result := make([]byte, out.cbData)
	copy(result, unsafe.Slice(out.pbData, out.cbData))
	return result, nil
}

// localState mirrors the parts of the Electron "Local State" file that carry
// the OSCrypt key.
type localState struct {
	OSCrypt struct {
		EncryptedKey string `json:"encrypted_key"`
	} `json:"os_crypt"`
}

// loadOSCryptKey reads the AES key from the Electron "Local State" file. The
// stored value is DPAPI protected and prefixed with the ASCII marker "DPAPI".
func (c *Codec) loadOSCryptKey() ([]byte, error) {
	raw, err := os.ReadFile(c.localStatePath())
	if err != nil {
		return nil, ErrNoOSCryptKey
	}
	var state localState
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, ErrNoOSCryptKey
	}
	if state.OSCrypt.EncryptedKey == "" {
		return nil, ErrNoOSCryptKey
	}
	blob, err := base64.StdEncoding.DecodeString(state.OSCrypt.EncryptedKey)
	if err != nil {
		return nil, ErrNoOSCryptKey
	}
	if len(blob) <= 5 {
		return nil, ErrNoOSCryptKey
	}
	key, err := unprotect(blob[5:])
	if err != nil {
		return nil, ErrNoOSCryptKey
	}
	return key, nil
}
