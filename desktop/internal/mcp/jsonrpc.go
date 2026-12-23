package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// The protocol versions this server understands. The first entry is the
// version reported when the client asks for something unknown.
const (
	ProtocolVersion     = "2025-03-26"
	LegacyVersion       = "2024-11-05"
	protocolVersionList = ProtocolVersion + "," + LegacyVersion
)

// instructions are sent with the initialize result. The wording is part of
// the contract with the AI clients and must not change.
const instructions = "VPN Hub local diagnostics server. Call vpn_state or vpn_diagnostics first to understand the current VPN status. " +
	"All secrets (passwords, TWFID, device fingerprint) are redacted; internal IP addresses are intentionally visible for troubleshooting. " +
	"Write tools (start/stop/refresh) only exist when the user enables them in VPN Hub settings."

// rpcErrorBody is the payload of a JSON-RPC error object.
type rpcErrorBody struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// rpcErrorResp is a JSON-RPC error response.
type rpcErrorResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Error   rpcErrorBody    `json:"error"`
}

// rpcResultResp is a JSON-RPC success response. The id is omitted when the
// incoming message did not carry one, mirroring the JavaScript behaviour of
// dropping undefined values during JSON serialization.
type rpcResultResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result"`
}

// initializeResult is the result of the initialize method.
type initializeResult struct {
	ProtocolVersion string       `json:"protocolVersion"`
	Capabilities    capabilities `json:"capabilities"`
	ServerInfo      serverInfo   `json:"serverInfo"`
	Instructions    string       `json:"instructions"`
}

type capabilities struct {
	Tools toolsCapability `json:"tools"`
}

type toolsCapability struct {
	ListChanged bool `json:"listChanged"`
}

type serverInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// toolsListResult is the result of the tools/list method.
type toolsListResult struct {
	Tools []Tool `json:"tools"`
}

// toolCallResult is the result of the tools/call method.
type toolCallResult struct {
	Content []contentItem `json:"content"`
	IsError bool          `json:"isError"`
}

type contentItem struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// dispatch handles a single JSON-RPC message. The second return value
// reports whether a response has to be sent; notifications produce none.
func (s *Server) dispatch(raw json.RawMessage) (response any, ok bool) {
	var probe any
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, false
	}
	if _, isObject := probe.(map[string]any); !isObject {
		return nil, false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, false
	}

	rawID, hasID := fields["id"]
	idIsNull := false
	if hasID {
		var idValue any
		if err := json.Unmarshal(rawID, &idValue); err == nil && idValue == nil {
			idIsNull = true
		}
	}

	method, methodOK := "", false
	if raw, exists := fields["method"]; exists {
		var value string
		if err := json.Unmarshal(raw, &value); err == nil {
			method, methodOK = value, true
		}
	}
	jsonrpcOK := false
	if raw, exists := fields["jsonrpc"]; exists {
		var value string
		if err := json.Unmarshal(raw, &value); err == nil && value == "2.0" {
			jsonrpcOK = true
		}
	}
	if !jsonrpcOK || !methodOK {
		if !hasID {
			return nil, false
		}
		return &rpcErrorResp{
			JSONRPC: "2.0",
			ID:      rawID,
			Error:   rpcErrorBody{Code: -32600, Message: "invalid request"},
		}, true
	}

	// A missing or null id marks a notification. Notifications never produce
	// an error response, but the well known methods still answer.
	isNotification := !hasID || idIsNull

	defer func() {
		if recovered := recover(); recovered != nil {
			if isNotification {
				response, ok = nil, false
				return
			}
			response = &rpcErrorResp{
				JSONRPC: "2.0",
				ID:      rawID,
				Error:   rpcErrorBody{Code: -32603, Message: "internal error: " + recoverText(recovered)},
			}
			ok = true
		}
	}()

	var params map[string]any
	if raw, exists := fields["params"]; exists {
		var value any
		if err := json.Unmarshal(raw, &value); err == nil {
			if object, isObject := value.(map[string]any); isObject {
				params = object
			}
		}
	}

	switch {
	case method == "initialize":
		return &rpcResultResp{
			JSONRPC: "2.0",
			ID:      responseID(hasID, rawID),
			Result: initializeResult{
				ProtocolVersion: negotiateVersion(params),
				Capabilities:    capabilities{Tools: toolsCapability{ListChanged: false}},
				ServerInfo:      serverInfo{Name: s.deps.Name, Version: s.deps.Version},
				Instructions:    instructions,
			},
		}, true
	case strings.HasPrefix(method, "notifications/"):
		return nil, false
	case method == "ping" || method == "logging/setLevel":
		return &rpcResultResp{
			JSONRPC: "2.0",
			ID:      responseID(hasID, rawID),
			Result:  map[string]any{},
		}, true
	case method == "tools/list":
		return &rpcResultResp{
			JSONRPC: "2.0",
			ID:      responseID(hasID, rawID),
			Result:  toolsListResult{Tools: s.listTools()},
		}, true
	case method == "tools/call":
		return s.callTool(params, hasID, rawID)
	}

	if isNotification {
		return nil, false
	}
	return &rpcErrorResp{
		JSONRPC: "2.0",
		ID:      rawID,
		Error:   rpcErrorBody{Code: -32601, Message: "method not found: " + method},
	}, true
}

// negotiateVersion returns the protocol version echoed back to the client.
func negotiateVersion(params map[string]any) string {
	requested, _ := params["protocolVersion"].(string)
	if requested != "" && strings.Contains(","+protocolVersionList+",", ","+requested+",") {
		return requested
	}
	return ProtocolVersion
}

// listTools returns the tools exposed by the server.
func (s *Server) listTools() []Tool {
	if s.deps.ListTools == nil {
		return []Tool{}
	}
	tools := s.deps.ListTools()
	if tools == nil {
		return []Tool{}
	}
	return tools
}

// callTool runs a tool and wraps its outcome into a JSON-RPC result.
func (s *Server) callTool(params map[string]any, hasID bool, rawID json.RawMessage) (any, bool) {
	name, hasName := params["name"]
	if !hasName || isFalsy(name) {
		return &rpcErrorResp{
			JSONRPC: "2.0",
			ID:      rawID,
			Error:   rpcErrorBody{Code: -32602, Message: "missing tool name"},
		}, true
	}
	nameText := jsString(name)
	known := false
	for _, tool := range s.listTools() {
		if tool.Name == nameText {
			known = true
			break
		}
	}
	if !known {
		return &rpcErrorResp{
			JSONRPC: "2.0",
			ID:      rawID,
			Error:   rpcErrorBody{Code: -32602, Message: "unknown tool: " + nameText},
		}, true
	}

	args := map[string]any{}
	if raw, exists := params["arguments"]; exists {
		if object, isObject := raw.(map[string]any); isObject {
			args = object
		}
	}

	result, err := s.invokeTool(nameText, args)
	if err != nil {
		return &rpcResultResp{
			JSONRPC: "2.0",
			ID:      responseID(hasID, rawID),
			Result: toolCallResult{
				Content: []contentItem{{Type: "text", Text: "tool error: " + err.Error()}},
				IsError: true,
			},
		}, true
	}

	text, ok := result.(string)
	if !ok {
		text = stringifyIndent(result)
	}
	return &rpcResultResp{
		JSONRPC: "2.0",
		ID:      responseID(hasID, rawID),
		Result: toolCallResult{
			Content: []contentItem{{Type: "text", Text: text}},
			IsError: false,
		},
	}, true
}

// invokeTool calls the tool implementation and converts a panic into an
// error, mirroring the way JavaScript turns a thrown exception into a
// rejected promise.
func (s *Server) invokeTool(name string, args map[string]any) (result any, err error) {
	if s.deps.CallTool == nil {
		return nil, fmt.Errorf("tool %s is not available", name)
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			result = nil
			err = fmt.Errorf("%s", recoverText(recovered))
		}
	}()
	return s.deps.CallTool(name, args)
}

// responseID returns the id echoed in a success response.
func responseID(hasID bool, rawID json.RawMessage) json.RawMessage {
	if !hasID {
		return nil
	}
	return rawID
}

// isFalsy mirrors the JavaScript truthiness rules for the values that can
// appear in a JSON payload.
func isFalsy(value any) bool {
	switch typed := value.(type) {
	case nil:
		return true
	case bool:
		return !typed
	case string:
		return typed == ""
	case float64:
		return typed == 0
	case json.Number:
		return typed.String() == "0"
	default:
		return false
	}
}

// jsString converts a JSON value into its JavaScript string form.
func jsString(value any) string {
	switch typed := value.(type) {
	case nil:
		return "null"
	case string:
		return typed
	case bool:
		if typed {
			return "true"
		}
		return "false"
	case float64:
		return trimFloat(typed)
	case json.Number:
		return typed.String()
	default:
		return "[object Object]"
	}
}

// trimFloat renders a float without a trailing ".0".
func trimFloat(value float64) string {
	text := fmt.Sprintf("%v", value)
	return text
}

// stringifyIndent renders a value the way JSON.stringify(value, null, 2)
// does.
func stringifyIndent(value any) string {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return ""
	}
	return strings.TrimRight(buf.String(), "\n")
}

// recoverText renders a recovered panic value as a message.
func recoverText(recovered any) string {
	switch typed := recovered.(type) {
	case error:
		return typed.Error()
	case string:
		return typed
	default:
		return fmt.Sprintf("%v", typed)
	}
}
