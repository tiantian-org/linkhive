package prelogin

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"time"

	utls "github.com/refraction-networking/utls"
)

// NewTransport returns an HTTP transport whose TLS ClientHello mimics Chrome
// with the X25519MLKEM768 post-quantum key exchange (HelloChrome_Auto =
// HelloChrome_133), matching the TLS fingerprint of the Electron build.
//
// Certificate verification is disabled on purpose: campus VPN gateways
// commonly use self-signed or private CA certificates (curl -k).
func NewTransport(timeout time.Duration, proxyURL string) http.RoundTripper {
	if timeout <= 0 {
		timeout = 40 * time.Second
	}
	// Default to explicit no-proxy so shell environment proxy vars are ignored.
	var proxy func(*http.Request) (*url.URL, error)
	if proxyURL != "" {
		if parsed, err := url.Parse(proxyURL); err == nil {
			static := http.ProxyURL(parsed)
			proxy = static
		}
	}
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	return &http.Transport{
		Proxy:       proxy,
		DialContext: dialer.DialContext,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			serverName := addr
			if host, _, err := net.SplitHostPort(addr); err == nil {
				serverName = host
			}
			cfg := &utls.Config{
				InsecureSkipVerify: true,
				ServerName:         serverName,
				NextProtos:         []string{"http/1.1"},
			}
			conn := utls.UClient(raw, cfg, utls.HelloChrome_Auto)
			// Restrict ALPN to http/1.1 because custom DialTLSContext bypasses net/http's
			// HTTP/2 setup. The Chrome preset spec overwrites cfg.NextProtos, so replace
			// the ALPN extension after applying the preset before handshake.
			if err := conn.BuildHandshakeState(); err != nil {
				_ = conn.Close()
				return nil, err
			}
			for i, ext := range conn.Extensions {
				if _, ok := ext.(*utls.ALPNExtension); ok {
					conn.Extensions[i] = &utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}}
				}
			}
			if err := conn.HandshakeContext(ctx); err != nil {
				_ = conn.Close()
				return nil, err
			}
			return conn, nil
		},
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		ResponseHeaderTimeout: timeout,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          32,
		ForceAttemptHTTP2:     false,
	}
}
