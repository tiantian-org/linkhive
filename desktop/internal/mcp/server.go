// Package mcp implements the local MCP (Model Context Protocol) debug
// server that the desktop shell exposes to AI clients such as Claude Code.
//
// The wire format is a hard contract: users have already configured their MCP
// clients against the previous Electron build, so the JSON-RPC method names,
// the tool names, the error codes and the response payloads must stay
// byte compatible. Only the transport and the concurrency model changed.
package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Tool is a MCP tool definition.
type Tool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
}

// Security is the MCP authentication configuration.
type Security struct {
	Token       string
	AllowWrites bool
}

// Deps are the dependencies of the MCP server.
type Deps struct {
	Name        string
	Version     string
	GetSecurity func() Security
	ListTools   func() []Tool
	CallTool    func(name string, args map[string]any) (any, error)
}

// maxBodySize is the largest request body the server accepts.
const maxBodySize = 1024 * 1024

// bearerPattern matches the Authorization header of a bearer token.
var bearerPattern = regexp.MustCompile(`(?i)^Bearer\s+(.+)$`)

// Server is the MCP HTTP/JSON-RPC server. It only listens on the loopback
// interface and is meant to be reachable from the local machine only.
type Server struct {
	deps Deps

	mu        sync.Mutex
	listener  net.Listener
	http      *http.Server
	port      int
	requests  int
	lastError string
	startedAt string
}

// NewServer creates a MCP server bound to the given dependencies.
func NewServer(deps Deps) *Server {
	return &Server{deps: deps}
}

// Start listens on 127.0.0.1:<port>. A port of 0 picks a free port; the
// effective port is available through Port afterwards.
func (s *Server) Start(port int) error {
	s.mu.Lock()
	if s.listener != nil {
		s.mu.Unlock()
		return nil
	}
	s.lastError = ""
	s.mu.Unlock()

	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		s.SetLastError(err.Error())
		return err
	}
	server := &http.Server{Handler: http.HandlerFunc(s.handle)}

	s.mu.Lock()
	s.listener = listener
	s.http = server
	s.port = listener.Addr().(*net.TCPAddr).Port
	s.startedAt = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	s.mu.Unlock()

	go func() {
		_ = server.Serve(listener)
	}()
	return nil
}

// Stop shuts the server down and releases the port.
func (s *Server) Stop() error {
	s.mu.Lock()
	server := s.http
	s.http = nil
	s.listener = nil
	s.port = 0
	s.startedAt = ""
	s.mu.Unlock()

	if server == nil {
		return nil
	}
	return server.Close()
}

// Running reports whether the server is currently listening.
func (s *Server) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listener != nil
}

// Port returns the port the server listens on, or 0 when it is stopped.
func (s *Server) Port() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.port
}

// SetLastError records the last error so that the renderer can show it.
func (s *Server) SetLastError(message string) {
	s.mu.Lock()
	s.lastError = message
	s.mu.Unlock()
}

// Info returns the runtime information of the server. The keys match the
// info() payload of the previous Electron implementation.
func (s *Server) Info() map[string]any {
	security := s.security()

	s.mu.Lock()
	running := s.listener != nil
	port := s.port
	requests := s.requests
	lastError := s.lastError
	startedAt := s.startedAt
	s.mu.Unlock()

	url := ""
	if port > 0 {
		url = fmt.Sprintf("http://127.0.0.1:%d/mcp", port)
	}
	return map[string]any{
		"running":     running,
		"port":        port,
		"url":         url,
		"requests":    requests,
		"lastError":   lastError,
		"allowWrites": security.AllowWrites,
		"tokenTail":   tokenTail(security.Token),
		"startedAt":   startedAt,
	}
}

// security returns the current security configuration.
func (s *Server) security() Security {
	if s.deps.GetSecurity == nil {
		return Security{}
	}
	return s.deps.GetSecurity()
}

// tokenTail returns the last four characters of the token.
func tokenTail(token string) string {
	if token == "" {
		return ""
	}
	runes := []rune(token)
	if len(runes) <= 4 {
		return token
	}
	return string(runes[len(runes)-4:])
}

// handle serves one HTTP request.
func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Set("Access-Control-Allow-Origin", "*")
	header.Set("Access-Control-Allow-Headers", "authorization, content-type, mcp-protocol-version, mcp-session-id, x-api-key")
	header.Set("Access-Control-Allow-Methods", "POST, GET, DELETE, OPTIONS")

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.Path != "/mcp" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
		return
	}
	if !s.authorized(r) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		writeJSON(w, &rpcErrorResp{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   rpcErrorBody{Code: -32001, Message: "unauthorized: missing or invalid token"},
		})
		return
	}
	if r.Method == http.MethodGet {
		w.Header().Set("Allow", "POST, DELETE, OPTIONS")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte("use POST"))
		return
	}
	if r.Method == http.MethodDelete {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST, DELETE, OPTIONS")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	body, err := readBody(r)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, &rpcErrorResp{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   rpcErrorBody{Code: -32700, Message: "parse error: " + err.Error()},
		})
		return
	}

	payload, batch, err := parsePayload(body)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, &rpcErrorResp{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   rpcErrorBody{Code: -32700, Message: "parse error: " + err.Error()},
		})
		return
	}

	s.mu.Lock()
	s.requests++
	s.mu.Unlock()

	messages := []json.RawMessage{payload}
	if batch {
		messages = nil
		var raws []json.RawMessage
		if err := json.Unmarshal(body, &raws); err == nil {
			messages = raws
		}
	}

	responses := make([]any, 0, len(messages))
	for _, message := range messages {
		if response, ok := s.dispatch(message); ok {
			responses = append(responses, response)
		}
	}
	if len(responses) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	var bodyValue any
	if batch {
		bodyValue = responses
	} else {
		bodyValue = responses[0]
	}
	data, err := marshalJSON(bodyValue)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "text/event-stream") && !strings.Contains(accept, "application/json") {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Connection", "keep-alive")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("event: message\ndata: " + string(data) + "\n\n"))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// authorized reports whether the request carries the configured token.
func (s *Server) authorized(r *http.Request) bool {
	security := s.security()
	if security.Token == "" {
		return false
	}
	candidate := ""
	if match := bearerPattern.FindStringSubmatch(r.Header.Get("Authorization")); match != nil {
		candidate = match[1]
	}
	if candidate == "" {
		candidate = r.Header.Get("X-Api-Key")
	}
	if candidate == "" {
		candidate = r.URL.Query().Get("token")
	}
	return candidate == security.Token
}

// readBody reads the request body and rejects payloads above 1 MiB.
func readBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBodySize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBodySize {
		return nil, errors.New("请求体过大")
	}
	return data, nil
}

// parsePayload validates the JSON body. It reports whether the payload is a
// batch (an array of messages).
func parsePayload(body []byte) (json.RawMessage, bool, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, false, errors.New("unexpected end of JSON input")
	}
	var probe any
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return nil, false, err
	}
	if _, ok := probe.([]any); ok {
		return json.RawMessage(trimmed), true, nil
	}
	return json.RawMessage(trimmed), false, nil
}

// marshalJSON serializes a value the way JSON.stringify does: no HTML
// escaping and without a trailing newline.
func marshalJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// writeJSON writes a JSON document to the response.
func writeJSON(w http.ResponseWriter, value any) {
	data, err := marshalJSON(value)
	if err != nil {
		return
	}
	_, _ = w.Write(data)
}
