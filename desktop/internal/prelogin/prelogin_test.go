package prelogin

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func auth(body string) AuthResult {
	return ParseAuthResult("<Auth>" + body + "</Auth>")
}

func TestOfficialPasswordResponsePointsToTokenChallenge(t *testing.T) {
	result := auth("<ErrorCode>1</ErrorCode><NextService>auth/token</NextService>")
	if result.Code != AuthNextAction {
		t.Fatalf("code = %d, want %d", result.Code, AuthNextAction)
	}
	if result.NextService != "auth/token" {
		t.Fatalf("nextService = %q", result.NextService)
	}
	challenge := ChallengeFromAuth(result)
	if challenge == nil || challenge.Kind != "token" {
		t.Fatalf("challenge = %+v, want token", challenge)
	}
}

func TestOfficialTokenSuccessAndFailureCodes(t *testing.T) {
	success := auth("<ErrorCode>1</ErrorCode><TwfID>new-twfid</TwfID>")
	if success.Code != AuthSuccess || success.TwfID != "new-twfid" {
		t.Fatalf("unexpected success: %+v", success)
	}
	if challenge := ChallengeFromAuth(success); challenge != nil {
		t.Fatalf("expected no challenge, got %+v", challenge)
	}

	failed := auth("<ErrorCode>20032</ErrorCode><Message>invalid token</Message>")
	if failed.Code != AuthTokenFailed || failed.ErrorCode != AuthTokenFailed {
		t.Fatalf("unexpected failure: %+v", failed)
	}
	if challenge := ChallengeFromAuth(failed); challenge != nil {
		t.Fatalf("expected no challenge, got %+v", challenge)
	}
}

func TestRadiusChallengeUsesAuthChallengeService(t *testing.T) {
	byCode := auth("<ErrorCode>20029</ErrorCode><ChallengeMsg>请输入令牌</ChallengeMsg>")
	challenge := ChallengeFromAuth(byCode)
	if challenge == nil || challenge.Kind != "radius" {
		t.Fatalf("challenge = %+v, want radius", challenge)
	}

	byService := auth("<ErrorCode>1</ErrorCode><NextService>auth/challenge</NextService>")
	if byService.Code != AuthNextAction {
		t.Fatalf("code = %d, want 2", byService.Code)
	}
	if challenge := ChallengeFromAuth(byService); challenge == nil || challenge.Kind != "radius" {
		t.Fatalf("challenge = %+v, want radius", challenge)
	}
}

func TestLegacyXMLWithoutErrorCode(t *testing.T) {
	legacyChallenge := ParseAuthResult("<Auth><Result>0</Result><NextAuth>7</NextAuth></Auth>")
	if legacyChallenge.HasErrorCode {
		t.Fatal("expected no ErrorCode")
	}
	if legacyChallenge.Code != 0 {
		t.Fatalf("code = %d, want 0", legacyChallenge.Code)
	}
	if challenge := ChallengeFromAuth(legacyChallenge); challenge == nil || challenge.Kind != "token" {
		t.Fatalf("challenge = %+v, want token", challenge)
	}

	legacySuccess := ParseAuthResult("<Auth><Result>1</Result><TwfID>abc</TwfID></Auth>")
	if legacySuccess.Code != AuthSuccess || legacySuccess.TwfID != "abc" {
		t.Fatalf("unexpected legacy success: %+v", legacySuccess)
	}
}

func TestHIDAndSMSChallenges(t *testing.T) {
	if challenge := ChallengeFromAuth(auth("<ErrorCode>20046</ErrorCode>")); challenge == nil || challenge.Kind != "hid" {
		t.Fatalf("challenge = %+v, want hid", challenge)
	}
	if challenge := ChallengeFromAuth(ParseAuthResult("<Auth><NextAuth>2</NextAuth><NextService>auth/sms</NextService></Auth>")); challenge == nil || challenge.Kind != "sms" {
		t.Fatalf("challenge = %+v, want sms", challenge)
	}
}

func TestLegacyPredicatesAndSummarize(t *testing.T) {
	if !IsTotpChallenge(AuthInfo{NextAuth: "7", NextService: ""}) {
		t.Fatal("expected token challenge")
	}
	if !IsTotpChallenge(AuthInfo{NextService: "auth/token"}) {
		t.Fatal("expected token challenge")
	}
	if !IsSmsChallenge(AuthInfo{NextAuth: "2", NextService: "auth/sms"}) {
		t.Fatal("expected sms challenge")
	}
	if !IsHIDChallenge(AuthInfo{NextAuth: "4", NextService: "auth/hid"}) {
		t.Fatal("expected hid challenge")
	}
	info := Summarize("<Auth><NextService>auth/token</NextService><TwfID>abc123</TwfID></Auth>")
	if info.NextService != "auth/token" || info.TwfID != "abc123" {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestTagHandlesCDATAAndEntities(t *testing.T) {
	body := "<Auth><Message><![CDATA[a &amp; b &lt;c&gt;]]></Message></Auth>"
	if got := Tag(body, "Message"); got != "a & b <c>" {
		t.Fatalf("tag = %q", got)
	}
}

func TestBase32Decode(t *testing.T) {
	key, err := Base32Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if string(key) != "12345678901234567890" {
		t.Fatalf("decoded = %q", key)
	}
	if _, err := Base32Decode("GEZDGNBVGY3TQOJQ!!!"); err == nil {
		t.Fatal("expected an error for illegal characters")
	}
}

func TestTOTPRFC6238Vectors(t *testing.T) {
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	cases := []struct {
		seconds int64
		want    string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1234567890, "005924"},
	}
	for _, tc := range cases {
		got, err := TOTP(secret, time.Unix(tc.seconds, 0))
		if err != nil {
			t.Fatalf("totp(%d): %v", tc.seconds, err)
		}
		if got != tc.want {
			t.Fatalf("totp(%d) = %q, want %q", tc.seconds, got, tc.want)
		}
	}
}

// TestTransportUsesChromePQCurve verifies the TLS ClientHello contains
// X25519MLKEM768, which is required by modern EasyConnect gateways.
func TestTransportUsesChromePQCurve(t *testing.T) {
	var curves []utls.CurveID
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		for _, group := range hello.SupportedCurves {
			curves = append(curves, utls.CurveID(group))
		}
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()

	client := &http.Client{Transport: NewTransport(5*time.Second, "")}
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_ = resp.Body.Close()

	found := false
	for _, curve := range curves {
		if curve == utls.X25519MLKEM768 {
			found = true
		}
	}
	if !found {
		t.Fatalf("ClientHello curves %v do not include X25519MLKEM768", curves)
	}
}

// TestLoginFlowWithLocalGateway exercises the complete password login flow.
func TestLoginFlowWithLocalGateway(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	modulus := hex.EncodeToString(key.PublicKey.N.Bytes())
	var logs []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/por/login_auth.csp":
			_, _ = fmt.Fprintf(w, "<Auth><TwfID>INITIAL</TwfID><RSA_ENCRYPT_KEY>%s</RSA_ENCRYPT_KEY><RSA_ENCRYPT_EXP>65537</RSA_ENCRYPT_EXP><CSRF_RAND_CODE>csrf1</CSRF_RAND_CODE></Auth>", modulus)
		case r.URL.Path == "/por/login_psw.csp":
			_ = r.ParseForm()
			if r.Form.Get("svpn_name") != "alice" || r.Form.Get("svpn_password") == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte("<Auth><ErrorCode>1</ErrorCode><TwfID>SESSION1</TwfID></Auth>"))
		case r.URL.Path == "/por/rclist.csp":
			if r.Header.Get("Cookie") != "TWFID=SESSION1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("<Resource><Rcs><Rc type=\"2\" proto=\"0\" host=\"10.0.0.1\" /></Rcs></Resource>"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	host, port := splitHostPort(t, server.URL)
	result, err := Login(context.Background(), LoginOptions{
		Server:   host,
		Port:     port,
		Username: "alice",
		Password: "secret",
		Log: func(line string) {
			logs = append(logs, line)
		},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if result.Twfid != "SESSION1" || result.Via != "password" {
		t.Fatalf("unexpected login result: %+v", result)
	}
	if !strings.Contains(result.RCXML, "<Resource") {
		t.Fatalf("unexpected resource XML: %q", result.RCXML)
	}
	if len(logs) < 3 {
		t.Fatalf("expected progress logs, got %v", logs)
	}
}

func TestLoginCaptchaRequiresManualTwfid(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<Auth><TwfID>TWFID</TwfID><RSA_ENCRYPT_KEY>010001</RSA_ENCRYPT_KEY><RndImg>1</RndImg></Auth>"))
	}))
	defer server.Close()

	host, port := splitHostPort(t, server.URL)
	_, err := Login(context.Background(), LoginOptions{
		Server: host, Port: port, Username: "alice", Password: "secret", Timeout: 5 * time.Second,
	})
	var authErr *AuthError
	if !asAuthError(err, &authErr) || authErr.Code != "CAPTCHA_REQUIRED" {
		t.Fatalf("expected CAPTCHA_REQUIRED, got %v", err)
	}
}

func TestLoginManualTwfidInvalidWithoutPassword(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()

	host, port := splitHostPort(t, server.URL)
	_, err := Login(context.Background(), LoginOptions{
		Server: host, Port: port, ManualTwfid: "STALE", Timeout: 5 * time.Second,
	})
	var authErr *AuthError
	if !asAuthError(err, &authErr) || authErr.Code != "TWFID_INVALID" {
		t.Fatalf("expected TWFID_INVALID, got %v", err)
	}
}

func splitHostPort(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	trimmed := strings.TrimPrefix(rawURL, "https://")
	idx := strings.LastIndex(trimmed, ":")
	if idx < 0 {
		t.Fatalf("cannot split %q", rawURL)
	}
	var port int
	if _, err := fmt.Sscanf(trimmed[idx+1:], "%d", &port); err != nil {
		t.Fatalf("cannot parse port of %q: %v", rawURL, err)
	}
	return trimmed[:idx], port
}
