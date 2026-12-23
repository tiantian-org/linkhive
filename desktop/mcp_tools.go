package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/tiantian-org/linkhive/desktop/internal/config"
	"github.com/tiantian-org/linkhive/desktop/internal/diagnostics"
	"github.com/tiantian-org/linkhive/desktop/internal/mcp"
	"github.com/tiantian-org/linkhive/desktop/internal/routing"
)

// The MCP tool names and schemas are a contract with the agents that talk to
// VPN Hub. They must not change, otherwise existing client configurations
// break.

// mcpToolDefs returns the tools the local MCP server exposes.
func (a *App) mcpToolDefs() []mcp.Tool {
	tools := []mcp.Tool{
		{
			Name:        "vpn_state",
			Title:       "Get VPN state",
			Description: "Current status of every VPN instance, system proxy takeover and PAC summary. Secrets are redacted.",
			InputSchema: map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"additionalProperties": false,
			},
			Annotations: map[string]any{"readOnlyHint": true},
		},
		{
			Name:        "vpn_diagnostics",
			Title:       "Get diagnostic bundle",
			Description: "Complete redacted diagnostic bundle: state, settings, recent logs and a troubleshooting prompt.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"hint": map[string]any{"type": "string", "description": "Optional description of the problem in the user words"},
				},
				"additionalProperties": false,
			},
			Annotations: map[string]any{"readOnlyHint": true},
		},
		{
			Name:        "vpn_logs",
			Title:       "Get recent logs",
			Description: "Recent redacted logs. Omit instance to get logs of all instances.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"instance": map[string]any{"type": "string", "description": "Instance name or id"},
					"lines": map[string]any{
						"type": "integer", "minimum": 10, "maximum": 500,
						"description": "Number of lines per instance (default 120)",
					},
				},
				"additionalProperties": false,
			},
			Annotations: map[string]any{"readOnlyHint": true},
		},
		{
			Name:        "vpn_test_route",
			Title:       "Test routing",
			Description: "Show which VPN instance (or DIRECT) an IP or domain would use, and why.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host": map[string]any{"type": "string", "description": "IP address or domain"},
				},
				"required":             []any{"host"},
				"additionalProperties": false,
			},
			Annotations: map[string]any{"readOnlyHint": true},
		},
		{
			Name:        "vpn_pac",
			Title:       "Get PAC info",
			Description: "PAC URL, rule counts and overlaps. Set content=true to get the PAC script.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"content": map[string]any{"type": "boolean", "description": "Include the PAC script text"},
				},
				"additionalProperties": false,
			},
			Annotations: map[string]any{"readOnlyHint": true},
		},
	}

	if a.store.Settings().MCPAllowWrites {
		tools = append(tools,
			mcp.Tool{
				Name:        "vpn_start",
				Title:       "Connect an instance",
				Description: "Start (connect) a VPN instance.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"instance": map[string]any{"type": "string", "description": "Instance name or id"},
					},
					"required":             []any{"instance"},
					"additionalProperties": false,
				},
				Annotations: map[string]any{"readOnlyHint": false},
			},
			mcp.Tool{
				Name:        "vpn_stop",
				Title:       "Disconnect an instance",
				Description: "Stop (disconnect) a VPN instance.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"instance": map[string]any{"type": "string", "description": "Instance name or id"},
					},
					"required":             []any{"instance"},
					"additionalProperties": false,
				},
				Annotations: map[string]any{"readOnlyHint": false},
			},
			mcp.Tool{
				Name:        "vpn_refresh_resources",
				Title:       "Refresh resources",
				Description: "Refresh resource lists of all running instances.",
				InputSchema: map[string]any{
					"type":                 "object",
					"properties":           map[string]any{},
					"additionalProperties": false,
				},
				Annotations: map[string]any{"readOnlyHint": false},
			},
		)
	}
	return tools
}

// callMcpTool executes an MCP tool.
func (a *App) callMcpTool(name string, args map[string]any) (any, error) {
	switch name {
	case "vpn_state":
		state, err := a.stateSnapshot()
		if err != nil {
			return nil, err
		}
		state["dataDir"] = diagnostics.RedactSensitive(jsStringOf(state["dataDir"]), nil, homeDir())
		return state, nil

	case "vpn_diagnostics":
		hint, _ := args["hint"].(string)
		bundle, err := a.diagnosticsBundle(hint)
		if err != nil {
			return nil, err
		}
		return bundle.FullText, nil

	case "vpn_logs":
		lines := 120
		if value, ok := args["lines"]; ok {
			lines = jsIntOf(value)
		}
		if lines < 10 {
			lines = 10
		}
		if lines > 500 {
			lines = 500
		}
		logs := map[string]string{}
		if requested, ok := args["instance"].(string); ok && requested != "" {
			inst := a.mcpFindInstance(requested)
			if inst == nil {
				return nil, fmt.Errorf("instance not found: %s", requested)
			}
			logs[inst.Name] = a.manager.GetLogTail(inst.ID, lines)
		} else {
			for _, inst := range a.store.Instances() {
				logs[inst.Name] = a.manager.GetLogTail(inst.ID, lines)
			}
		}
		payload, err := jsonMarshalIndent(logs)
		if err != nil {
			return nil, err
		}
		return diagnostics.RedactSensitive(string(payload), a.collectSecrets(), homeDir()), nil

	case "vpn_test_route":
		host := ""
		if value, ok := args["host"].(string); ok {
			host = value
		}
		host = trimSpace(host)
		if host == "" {
			return nil, fmt.Errorf("host is required")
		}
		a.mu.Lock()
		rules := a.lastRules
		valid := a.lastRulesValid
		a.mu.Unlock()
		if !valid {
			a.rebuildPAC(false)
			a.mu.Lock()
			rules = a.lastRules
			a.mu.Unlock()
		}
		return routing.ResolveHost(host, rules), nil

	case "vpn_pac":
		if content, _ := args["content"].(bool); content {
			a.mu.Lock()
			defer a.mu.Unlock()
			return a.lastPAC, nil
		}
		a.mu.Lock()
		rules := a.lastRules
		valid := a.lastRulesValid
		overlaps := a.lastOverlaps
		lastPAC := a.lastPAC
		a.mu.Unlock()
		count := routing.RuleCount{Fallback: "DIRECT"}
		if valid {
			count = routing.PACRuleCount(rules)
		}
		return map[string]any{
			"url":      a.pacURL(),
			"port":     a.pacPort(),
			"rules":    count,
			"bytes":    len([]byte(lastPAC)),
			"overlaps": overlaps,
		}, nil

	case "vpn_start", "vpn_stop", "vpn_refresh_resources":
		if !a.store.Settings().MCPAllowWrites {
			return nil, fmt.Errorf("写操作未启用：请在 VPN Hub 设置中允许 Agent 执行连接/断开")
		}
		if name == "vpn_refresh_resources" {
			for _, inst := range a.store.Instances() {
				state := a.manager.RuntimeOf(inst.ID)
				status, _ := state["status"].(string)
				if status != "running" {
					continue
				}
				_, _ = a.manager.RefreshResources(inst.ID, false)
			}
			a.scheduleRebuild()
			return map[string]any{"ok": true}, nil
		}
		requested, _ := args["instance"].(string)
		inst := a.mcpFindInstance(requested)
		if inst == nil {
			return nil, fmt.Errorf("instance not found: %s", requested)
		}
		if name == "vpn_start" {
			if _, err := a.manager.Start(inst.ID, false); err != nil {
				return nil, err
			}
		} else {
			if err := a.manager.Stop(inst.ID); err != nil {
				return nil, err
			}
		}
		if name == "vpn_start" {
			go a.tryEnableProxy()
		}
		a.scheduleRebuild()
		return map[string]any{
			"ok":       true,
			"instance": inst.Name,
			"state":    a.manager.GetState(inst.ID),
		}, nil
	}
	return nil, fmt.Errorf("unknown tool: %s", name)
}

// mcpFindInstance resolves an instance by id or by name.
func (a *App) mcpFindInstance(value string) *config.Instance {
	query := trimSpace(value)
	if query == "" {
		return nil
	}
	lower := strings.ToLower(query)
	for _, inst := range a.store.Instances() {
		if inst.ID == query || strings.ToLower(inst.Name) == lower {
			found := inst
			return &found
		}
	}
	return nil
}

// osExit is kept so that the helpers file has a stable dependency set.
var _ = os.Getenv
