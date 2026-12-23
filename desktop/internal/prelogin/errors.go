// Package prelogin implements the EasyConnect pre-login flow with a Chrome
// TLS fingerprint provided by uTLS, replacing the curl.exe + Node.js crypto
// implementation of the Electron build.
package prelogin

import "fmt"

// AuthError is a structured authentication failure whose Code is used by the
// instance manager to decide whether retrying makes sense.
type AuthError struct {
	Code    string
	Message string
	Detail  string
	Twfid   string
}

// Error implements the error interface.
func (e *AuthError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

// Auth result codes used by EasyConnect gateways.
const (
	AuthSuccess           = 1
	AuthNextAction        = 2
	AuthRedirectStart     = 400
	AuthRedirectEnd       = 500
	AuthRelogin           = 20021
	AuthRadiusChallenge   = 20029
	AuthChallengeFailed   = 20030
	AuthTokenFailed       = 20032
	AuthHIDErr            = 20046
	AuthChallengeTimeout  = 20047
	AuthSMSTimeout        = 20044
	AuthWrongPhone        = 20054
	AuthNotMatchPhone     = 20055
	AuthVerifycodeTimeout = 20268
)

// NewAuthError is a convenience constructor.
func NewAuthError(code, message, detail string) *AuthError {
	return &AuthError{Code: code, Message: message, Detail: detail}
}

// errorf wraps a message with an AuthError code.
func errorf(code, format string, args ...any) *AuthError {
	return &AuthError{Code: code, Message: fmt.Sprintf(format, args...)}
}
