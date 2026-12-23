package prelogin

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func TestTransportDoesNotInheritProxyEnv(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("direct-ok"))
	}))
	defer server.Close()

	rt := NewTransport(3*time.Second, "")
	tr, ok := rt.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", rt)
	}
	// Use a non-loopback URL for proxy selection: Go bypasses proxies for 127.0.0.1.
	proxyReq, err := http.NewRequest(http.MethodGet, "https://vpn-campus.example.com:443/por/login_auth.csp", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if tr.Proxy != nil {
		proxyURL, err := tr.Proxy(proxyReq)
		if err != nil {
			t.Fatalf("proxy lookup: %v", err)
		}
		if proxyURL != nil {
			t.Fatalf("default proxy for request = %v, want nil", proxyURL)
		}
	}

	client := &http.Client{Transport: rt, Timeout: 3 * time.Second}
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("direct request through transport failed (proxy env inherited?): %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "direct-ok" {
		t.Fatalf("body = %q, want direct-ok", body)
	}
}

func TestTransportUsesExplicitProxy(t *testing.T) {
	var hits atomic.Int32
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("via-proxy"))
	}))
	defer proxyServer.Close()

	rt := NewTransport(3*time.Second, proxyServer.URL)
	client := &http.Client{Transport: rt, Timeout: 3 * time.Second}
	resp, err := client.Get("http://example.invalid/test")
	if err != nil {
		t.Fatalf("explicit proxy request: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "via-proxy" || hits.Load() != 1 {
		t.Fatalf("body = %q hits = %d, want proxy used once", body, hits.Load())
	}
}

func TestTransportSucceedsAgainstHTTP2EnabledGateway(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	server.StartTLS()
	defer server.Close()

	// Precondition: a client offering h2 + http/1.1 negotiates h2 with this server.
	raw, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial server: %v", err)
	}
	probe := utls.UClient(raw, &utls.Config{
		InsecureSkipVerify: true,
		ServerName:         "127.0.0.1",
		NextProtos:         []string{"h2", "http/1.1"},
	}, utls.HelloChrome_Auto)
	if err := probe.HandshakeContext(context.Background()); err != nil {
		_ = probe.Close()
		t.Fatalf("probe handshake: %v", err)
	}
	negotiated := probe.ConnectionState().NegotiatedProtocol
	_ = probe.Close()
	if negotiated != "h2" {
		t.Fatalf("precondition failed: server negotiated %q, want h2", negotiated)
	}

	client := &http.Client{Transport: NewTransport(5*time.Second, "")}
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("request against h2-capable server failed: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != "ok" {
		t.Fatalf("body = %q, want ok", body)
	}
}
