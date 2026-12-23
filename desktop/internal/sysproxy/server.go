// Package sysproxy implements the Windows system proxy takeover and the local
// PAC server of the desktop shell. It is a direct port of
// desktop/src/main/sysproxy.js, desktop/src/main/pac-server.js and
// desktop/src/main/wininet.js and must keep the very same registry value
// names, backup document layout and watchdog decisions, because the Clash
// coexistence watchdog of the renderer identifies a backup by reading
// proxy-backup.json.
package sysproxy

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// DefaultPACContent is the PAC script served before the routing table is
// known. It matches the Electron implementation byte for byte.
const DefaultPACContent = "function FindProxyForURL(url, host) { return \"DIRECT\"; }\n"

// PACPath is the only path served by the PAC server.
const PACPath = "/routes.pac"

// PACServer serves the local PAC file over the loopback interface.
type PACServer struct {
	mu      sync.RWMutex
	server  *http.Server
	port    int
	content string
	version int
}

// NewPACServer creates an idle PAC server that serves DefaultPACContent.
func NewPACServer() *PACServer {
	return &PACServer{content: DefaultPACContent}
}

// Start listens on 127.0.0.1. When the preferred port is taken the next
// twenty ports are tried before falling back to an ephemeral port. The
// returned error mirrors the Electron wording.
func (s *PACServer) Start(port int) error {
	s.mu.Lock()
	if s.server != nil {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()

	candidates := make([]int, 0, 21)
	for i := 0; i < 20; i++ {
		candidates = append(candidates, port+i)
	}
	candidates = append(candidates, 0)

	var lastErr error
	for _, candidate := range candidates {
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(candidate)))
		if err != nil {
			lastErr = err
			continue
		}
		server := &http.Server{Handler: s.handler()}
		s.mu.Lock()
		s.server = server
		s.port = listener.Addr().(*net.TCPAddr).Port
		s.mu.Unlock()
		go func() {
			_ = server.Serve(listener)
		}()
		return nil
	}
	if lastErr != nil {
		return fmt.Errorf("无法启动本地 PAC 服务：%w", lastErr)
	}
	return fmt.Errorf("无法启动本地 PAC 服务：未知错误")
}

// Stop closes the listener. Stopping an idle server is a no-op.
func (s *PACServer) Stop() error {
	s.mu.Lock()
	server := s.server
	s.server = nil
	s.mu.Unlock()
	if server == nil {
		return nil
	}
	return server.Close()
}

// SetPAC replaces the served PAC script and bumps the version counter so that
// the URL changes and clients reload the script.
func (s *PACServer) SetPAC(content string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.content = content
	s.version++
}

// URL returns the PAC address including the current version.
func (s *PACServer) URL() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return fmt.Sprintf("http://127.0.0.1:%d%s?v=%d", s.port, PACPath, s.version)
}

// Port returns the port the server listens on, zero while it is stopped.
func (s *PACServer) Port() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.port
}

// Content returns the PAC script currently served.
func (s *PACServer) Content() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.content
}

// Version returns the current version counter of the served script.
func (s *PACServer) Version() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.version
}

// handler serves the PAC script and rejects every other path.
func (s *PACServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if index := strings.IndexByte(path, '?'); index >= 0 {
			path = path[:index]
		}
		if path != PACPath {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("not found"))
			return
		}
		body := []byte(s.Content())
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}
