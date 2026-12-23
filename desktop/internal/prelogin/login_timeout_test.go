package prelogin

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoginFallbackRCListUsesOptsTimeout(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	modulus := hex.EncodeToString(key.PublicKey.N.Bytes())
	var rclistCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/login_auth.csp":
			_, _ = w.Write([]byte("<Auth><TwfID>INITIAL</TwfID><RSA_ENCRYPT_KEY>" + modulus + "</RSA_ENCRYPT_KEY><RSA_ENCRYPT_EXP>65537</RSA_ENCRYPT_EXP></Auth>"))
		case "/por/login_psw.csp":
			_, _ = w.Write([]byte("<Auth><ErrorCode>1</ErrorCode><NextService>auth/token</NextService></Auth>"))
		case "/por/login_token.csp":
			_, _ = w.Write([]byte("<Auth><Result>0</Result></Auth>"))
		case "/por/rclist.csp":
			rclistCalls.Add(1)
			time.Sleep(600 * time.Millisecond)
			_, _ = w.Write([]byte("<Resource><Rcs></Rcs></Resource>"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	host, port := splitHostPort(t, server.URL)
	start := time.Now()
	_, err = Login(context.Background(), LoginOptions{
		Server:     host,
		Port:       port,
		Username:   "alice",
		Password:   "secret",
		TOTPSecret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
		Timeout:    200 * time.Millisecond,
	})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected timeout error, got nil (elapsed %v, rclistCalls %d)", elapsed, rclistCalls.Load())
	}
	if calls := rclistCalls.Load(); calls != 1 {
		t.Fatalf("fallback rclist ignored opts.Timeout: rclistCalls = %d, want 1 (elapsed %v)", calls, elapsed)
	}
	if elapsed > 700*time.Millisecond {
		t.Fatalf("fallback rclist took %v, want < 700ms", elapsed)
	}
}
