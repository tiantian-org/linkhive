package prelogin

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// base32Alphabet is the RFC 4648 base32 alphabet used by TOTP secrets.
const base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// Base32Decode decodes a base32 secret, ignoring whitespace, '=' and '-'.
func Base32Decode(input string) ([]byte, error) {
	cleaned := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == '=' || r == '-' {
			return -1
		}
		return r
	}, strings.ToUpper(input))

	var bits uint
	var value uint32
	out := []byte{}
	for _, ch := range cleaned {
		idx := strings.IndexRune(base32Alphabet, ch)
		if idx < 0 {
			return nil, fmt.Errorf("TOTP 密钥包含非法字符")
		}
		value = (value << 5) | uint32(idx)
		bits += 5
		if bits >= 8 {
			out = append(out, byte((value>>(bits-8))&0xff))
			bits -= 8
		}
	}
	return out, nil
}

// hotp computes the RFC 4226 HOTP code.
func hotp(key []byte, counter uint64, digits int) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]&0xff) << 16) |
		(uint32(sum[offset+2]&0xff) << 8) |
		uint32(sum[offset+3]&0xff)
	return fmt.Sprintf("%0*d", digits, code%pow10(digits))
}

// pow10 returns 10^n.
func pow10(n int) uint32 {
	result := uint32(1)
	for i := 0; i < n; i++ {
		result *= 10
	}
	return result
}

// TOTP generates a 6-digit RFC 6238 code for the given time. A zero time uses
// the current wall clock.
func TOTP(secret string, at time.Time) (string, error) {
	key, err := Base32Decode(secret)
	if err != nil {
		return "", err
	}
	if at.IsZero() {
		at = time.Now()
	}
	counter := uint64(at.Unix() / 30)
	return hotp(key, counter, 6), nil
}

// GenerateTOTP generates a TOTP code for the current time.
func GenerateTOTP(secret string) (string, error) {
	return TOTP(secret, time.Now())
}
