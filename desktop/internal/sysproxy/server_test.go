package sysproxy

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestPACServerServesTheScript(t *testing.T) {
	server := NewPACServer()
	if server.Content() != DefaultPACContent {
		t.Errorf("Content() = %q, want %q", server.Content(), DefaultPACContent)
	}
	if server.URL() != "http://127.0.0.1:0/routes.pac?v=0" {
		t.Errorf("URL() = %q", server.URL())
	}
	if err := server.Start(0); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer func() {
		if err := server.Stop(); err != nil {
			t.Errorf("Stop() error = %v", err)
		}
	}()
	if server.Port() <= 0 {
		t.Fatalf("Port() = %d, want a real port", server.Port())
	}

	server.SetPAC("function FindProxyForURL(url, host) { return \"PROXY 127.0.0.1:1080\"; }\n")
	if !strings.HasSuffix(server.URL(), "/routes.pac?v=1") {
		t.Errorf("URL() = %q, want the bumped version", server.URL())
	}

	response, err := http.Get(server.URL())
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if response.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", response.StatusCode)
	}
	if got := response.Header.Get("Content-Type"); got != "application/x-ns-proxy-autoconfig" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := response.Header.Get("Cache-Control"); got != "no-store, no-cache, must-revalidate" {
		t.Errorf("Cache-Control = %q", got)
	}
	if got := response.Header.Get("Content-Length"); got != itoa(len(server.Content())) {
		t.Errorf("Content-Length = %q, want %d", got, len(server.Content()))
	}
	if string(body) != server.Content() {
		t.Errorf("body = %q, want %q", body, server.Content())
	}
}

func TestPACServerRejectsOtherPaths(t *testing.T) {
	server := NewPACServer()
	if err := server.Start(0); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer func() {
		if err := server.Stop(); err != nil {
			t.Errorf("Stop() error = %v", err)
		}
	}()

	response, err := http.Get("http://127.0.0.1:" + itoa(server.Port()) + "/other")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if response.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", response.StatusCode)
	}
	if got := response.Header.Get("Content-Type"); got != "text/plain" {
		t.Errorf("Content-Type = %q, want text/plain", got)
	}
	if string(body) != "not found" {
		t.Errorf("body = %q, want \"not found\"", body)
	}
}

func TestPACServerFallsBackToAnotherPort(t *testing.T) {
	first := NewPACServer()
	if err := first.Start(0); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer func() {
		if err := first.Stop(); err != nil {
			t.Errorf("Stop() error = %v", err)
		}
	}()

	second := NewPACServer()
	if err := second.Start(first.Port()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer func() {
		if err := second.Stop(); err != nil {
			t.Errorf("Stop() error = %v", err)
		}
	}()
	if second.Port() == first.Port() {
		t.Errorf("port = %d, want another port than %d", second.Port(), first.Port())
	}
}

func TestPACServerIsSafeForConcurrentUse(t *testing.T) {
	server := NewPACServer()
	if err := server.Start(0); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer func() {
		if err := server.Stop(); err != nil {
			t.Errorf("Stop() error = %v", err)
		}
	}()

	done := make(chan struct{})
	for i := 0; i < 4; i++ {
		go func(index int) {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 50; j++ {
				server.SetPAC("content")
				_ = server.URL()
				_ = server.Content()
				_ = server.Port()
			}
		}(i)
	}
	for i := 0; i < 4; i++ {
		<-done
	}
}

// itoa renders a small positive number.
func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	digits := ""
	for value > 0 {
		digits = string(rune('0'+value%10)) + digits
		value /= 10
	}
	return digits
}
