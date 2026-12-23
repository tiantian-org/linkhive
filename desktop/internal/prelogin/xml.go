package prelogin

import (
	"strings"
)

// Tag returns the text of the first XML element with the given name, stripping
// CDATA wrappers and decoding XML entities. It mirrors prelogin.js tag(),
// which uses the non-greedy regex <name>([\s\S]*?)</name>.
func Tag(document, name string) string {
	open := "<" + name + ">"
	close := "</" + name + ">"
	start := strings.Index(document, open)
	if start < 0 {
		return ""
	}
	start += len(open)
	end := strings.Index(document[start:], close)
	if end < 0 {
		return ""
	}
	text := document[start : start+end]
	text = strings.TrimPrefix(text, "<![CDATA[")
	text = strings.TrimSuffix(text, "]]>")
	return decodeXML(strings.TrimSpace(text))
}

// decodeXML decodes the five XML entities handled by prelogin.js.
func decodeXML(text string) string {
	replacer := strings.NewReplacer(
		"&lt;", "<",
		"&gt;", ">",
		"&quot;", "\"",
		"&#39;", "'",
		"&amp;", "&",
	)
	return replacer.Replace(text)
}

// AuthInfo holds the fields parsed from an authentication response.
type AuthInfo struct {
	Result       string
	ErrorCode    string
	NextAuth     string
	NextService  string
	Message      string
	ChallengeMsg string
	AuthInfo     string
	TwfID        string
}

// Summarize extracts the relevant XML tags of an authentication response.
func Summarize(body string) AuthInfo {
	clip := func(value string, limit int) string {
		runes := []rune(value)
		if len(runes) > limit {
			return string(runes[:limit])
		}
		return value
	}
	return AuthInfo{
		Result:       Tag(body, "Result"),
		ErrorCode:    Tag(body, "ErrorCode"),
		NextAuth:     Tag(body, "NextAuth"),
		NextService:  Tag(body, "NextService"),
		Message:      clip(Tag(body, "Message"), 200),
		ChallengeMsg: clip(Tag(body, "ChallengeMsg"), 200),
		AuthInfo:     clip(Tag(body, "AuthInfo"), 200),
		TwfID:        Tag(body, "TwfID"),
	}
}

// AuthResult is the interpreted authentication response.
type AuthResult struct {
	Code         int
	ErrorCode    int
	HasErrorCode bool
	Info         AuthInfo
	NextService  string
	TwfID        string
}

// ParseAuthResult interprets an authentication response, mirroring
// parseAuthResult() in prelogin.js.
func ParseAuthResult(body string) AuthResult {
	info := Summarize(body)
	hasErrorCode := info.ErrorCode != ""
	errorCode := 0
	if hasErrorCode {
		for _, r := range info.ErrorCode {
			if r < '0' || r > '9' {
				errorCode = 0
				break
			}
			errorCode = errorCode*10 + int(r-'0')
		}
	}
	code := errorCode
	switch code {
	case AuthRelogin:
		code = AuthSuccess
	case AuthHIDErr:
		code = 0
	}
	if code == AuthSuccess && info.NextService != "" {
		code = AuthNextAction
	}
	if !hasErrorCode {
		if info.Result == "1" || info.TwfID != "" {
			if info.NextService != "" {
				code = AuthNextAction
			} else {
				code = AuthSuccess
			}
		} else {
			code = 0
		}
	}
	return AuthResult{
		Code:         code,
		ErrorCode:    errorCode,
		HasErrorCode: hasErrorCode,
		Info:         info,
		NextService:  info.NextService,
		TwfID:        info.TwfID,
	}
}

// Challenge is an authentication challenge that may require user input.
type Challenge struct {
	Kind        string
	Message     string
	Error       string
	Attempt     int
	MaxAttempts int
}

// ChallengeFromAuth determines the next authentication challenge.
func ChallengeFromAuth(auth AuthResult) *Challenge {
	info := auth.Info
	service := auth.NextService
	switch {
	case auth.ErrorCode == AuthHIDErr || info.NextAuth == "4" || strings.Contains(service, "auth/hid"):
		return &Challenge{Kind: "hid", Message: service}
	case info.NextAuth == "2" || strings.Contains(service, "auth/sms"):
		return &Challenge{Kind: "sms", Message: service}
	case info.NextAuth == "7" || strings.Contains(service, "auth/token"):
		return &Challenge{Kind: "token", Message: service}
	case strings.Contains(service, "auth/radius") || strings.Contains(service, "auth/challenge") || auth.ErrorCode == AuthRadiusChallenge:
		return &Challenge{Kind: "radius", Message: service}
	case info.NextAuth == "0" || strings.Contains(service, "auth/logincert"):
		return &Challenge{Kind: "cert", Message: service}
	default:
		return nil
	}
}

// IsHIDChallenge reports whether the info describes a HID challenge.
func IsHIDChallenge(info AuthInfo) bool {
	return info.NextAuth == "4" || strings.Contains(info.NextService, "auth/hid")
}

// IsTotpChallenge reports whether the info describes a TOTP challenge.
func IsTotpChallenge(info AuthInfo) bool {
	return info.NextAuth == "7" || strings.Contains(info.NextService, "auth/token")
}

// IsSmsChallenge reports whether the info describes an SMS challenge.
func IsSmsChallenge(info AuthInfo) bool {
	return info.NextAuth == "2" || strings.Contains(info.NextService, "auth/sms")
}

// isAuthSuccess reports whether the result means authentication succeeded.
func isAuthSuccess(auth AuthResult) bool {
	return auth.Code == AuthSuccess || auth.Code == AuthNextAction
}
