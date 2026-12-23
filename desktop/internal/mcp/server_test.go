package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

const testToken = "test-token-1234567890"

func makeTestServer(allowWrites bool) *Server {
	return NewServer(Deps{
		Name:    "vpn-hub-test",
		Version: "0.0.1",
		GetSecurity: func() Security {
			return Security{Token: testToken, AllowWrites: allowWrites}
		},
		ListTools: func() []Tool {
			tools := []Tool{{
				Name: "vpn_state", Description: "state",
				InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
			}}
			if allowWrites {
				tools = append(tools, Tool{
					Name: "vpn_start", Description: "start",
					InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
				})
			}
			return tools
		},
		CallTool: func(name string, args map[string]any) (any, error) {
			switch name {
			case "vpn_state":
				return map[string]any{"running": 1}, nil
			case "vpn_start":
				return map[string]any{"ok": true}, nil
			default:
				return nil, fmt.Errorf("boom")
			}
		},
	})
}

func post(t *testing.T, port int, body any, token string) (int, map[string]any) {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/mcp", port), bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if len(raw) == 0 {
		return resp.StatusCode, nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal %q: %v", raw, err)
	}
	return resp.StatusCode, out
}

func TestMCPServerSpeaksInitializeToolsAndToolCallsWithAuth(t *testing.T) {
	server := makeTestServer(false)
	if err := server.Start(0); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer server.Stop()

	status, _ := post(t, server.Port(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{},
	}, "wrong")
	if status != 401 {
		t.Fatalf("unauthorized status = %d, want 401", status)
	}

	status, init := post(t, server.Port(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26", "capabilities": map[string]any{},
			"clientInfo": map[string]any{"name": "test", "version": "1"},
		},
	}, testToken)
	if status != 200 {
		t.Fatalf("initialize status = %d", status)
	}
	result := asMap(init["result"])
	if result["protocolVersion"] != "2025-03-26" {
		t.Fatalf("protocolVersion = %v", result["protocolVersion"])
	}
	if asMap(result["serverInfo"])["name"] != "vpn-hub-test" {
		t.Fatalf("serverInfo = %v", result["serverInfo"])
	}

	// Notification returns 202.
	status, _ = post(t, server.Port(), map[string]any{
		"jsonrpc": "2.0", "method": "notifications/initialized",
	}, testToken)
	if status != 202 {
		t.Fatalf("notification status = %d, want 202", status)
	}

	_, list := post(t, server.Port(), map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/list",
	}, testToken)
	tools := asSlice(asMap(list["result"])["tools"])
	if !hasTool(tools, "vpn_state") {
		t.Fatal("tools/list should include vpn_state")
	}
	if hasTool(tools, "vpn_start") {
		t.Fatal("tools/list should not include the write tool when disabled")
	}

	_, call := post(t, server.Port(), map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "vpn_state", "arguments": map[string]any{}},
	}, testToken)
	callResult := asMap(call["result"])
	if callResult["isError"] != false {
		t.Fatalf("unexpected tool error: %v", callResult)
	}
	content := asSlice(callResult["content"])
	if len(content) == 0 || !strings.Contains(asString(asMap(content[0])["text"]), "running") {
		t.Fatalf("unexpected tool content: %v", content)
	}

	_, bad := post(t, server.Port(), map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{"name": "nope", "arguments": map[string]any{}},
	}, testToken)
	if asMap(bad["error"])["code"] != float64(-32602) {
		t.Fatalf("unexpected error: %v", bad)
	}
}

func TestWriteToolsAppearOnlyWhenEnabled(t *testing.T) {
	server := makeTestServer(true)
	if err := server.Start(0); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer server.Stop()

	_, list := post(t, server.Port(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/list",
	}, testToken)
	if !hasTool(asSlice(asMap(list["result"])["tools"]), "vpn_start") {
		t.Fatal("tools/list should include vpn_start")
	}

	_, call := post(t, server.Port(), map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "vpn_start", "arguments": map[string]any{}},
	}, testToken)
	if asMap(call["result"])["isError"] != false {
		t.Fatalf("unexpected tool error: %v", call)
	}
}

func asMap(value any) map[string]any {
	if m, ok := value.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func asSlice(value any) []any {
	if s, ok := value.([]any); ok {
		return s
	}
	return nil
}

func asString(value any) string {
	if text, ok := value.(string); ok {
		return text
	}
	return fmt.Sprintf("%v", value)
}

func hasTool(tools []any, name string) bool {
	for _, raw := range tools {
		if asMap(raw)["name"] == name {
			return true
		}
	}
	return false
}
