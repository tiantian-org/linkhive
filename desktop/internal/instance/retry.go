package instance

import (
	"errors"

	"github.com/tiantian-org/linkhive/desktop/internal/prelogin"
)

// RetryDelaysMs is the back off table of the automatic reconnects.
var RetryDelaysMs = []int{5000, 10000, 20000, 40000, 60000}

// noRetryCodes lists the error codes that must not be retried automatically:
// they need the user to fix something first.
var noRetryCodes = map[string]bool{
	"AUTH_CANCELLED":   true,
	"AUTH_TIMEOUT":     true,
	"DISABLED":         true,
	"PORT_CONFLICT":    true,
	"CONFIG":           true,
	"PASSWORD_FAILED":  true,
	"LOGIN_REJECTED":   true,
	"TOTP_REQUIRED":    true,
	"TOTP_FAILED":      true,
	"CODE_INVALID":     true,
	"SMS_REQUIRED":     true,
	"CAPTCHA_REQUIRED": true,
	"CERT_REQUIRED":    true,
	"HID_REQUIRED":     true,
	"HID_FAILED":       true,
	"AUTH_FAILED":      true,
	"AUTH_UNSUPPORTED": true,
	"AUTH_REDIRECT":    true,
	"TWFID_INVALID":    true,
}

// RetryDelayMs returns the back off delay of the given attempt in
// milliseconds. The attempt counter is clamped to the bounds of the table.
func RetryDelayMs(attempt int) int {
	index := attempt
	if index < 0 {
		index = 0
	}
	if index > len(RetryDelaysMs)-1 {
		index = len(RetryDelaysMs) - 1
	}
	return RetryDelaysMs[index]
}

// ShouldAutoRetry reports whether the failure is worth an automatic retry.
// Errors that need the user (a wrong password, a cancelled prompt, a busy
// port, ...) must not be retried.
func ShouldAutoRetry(err error) bool {
	if err == nil {
		return false
	}
	var authErr *prelogin.AuthError
	if errors.As(err, &authErr) {
		return !noRetryCodes[authErr.Code]
	}
	return true
}
