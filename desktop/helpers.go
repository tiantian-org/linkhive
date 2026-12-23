package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/tiantian-org/linkhive/desktop/internal/config"
	"github.com/tiantian-org/linkhive/desktop/internal/hardid"
	"github.com/tiantian-org/linkhive/desktop/internal/mcp"
)

// jsStringOf converts a JSON value into a string the way JavaScript would.
func jsStringOf(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case bool:
		if v {
			return "true"
		}
		return "false"
	case float64:
		if v == float64(int64(v)) {
			return fmt.Sprintf("%d", int64(v))
		}
		return fmt.Sprintf("%v", v)
	case int:
		return fmt.Sprintf("%d", v)
	case int64:
		return fmt.Sprintf("%d", v)
	default:
		return ""
	}
}

// jsIntOf converts a JSON value into an integer the way JavaScript would.
func jsIntOf(value any) int {
	switch v := value.(type) {
	case nil:
		return 0
	case float64:
		return int(v)
	case float32:
		return int(v)
	case int:
		return v
	case int32:
		return int(v)
	case int64:
		return int(v)
	case bool:
		if v {
			return 1
		}
		return 0
	case string:
		trimmed := trimSpace(v)
		if trimmed == "" {
			return 0
		}
		number := 0
		if _, err := fmt.Sscanf(trimmed, "%d", &number); err != nil {
			return 0
		}
		return number
	default:
		return 0
	}
}

// trimSpace trims the leading and trailing white space of a string.
func trimSpace(value string) string {
	start := 0
	end := len(value)
	for start < end && isSpaceByte(value[start]) {
		start++
	}
	for end > start && isSpaceByte(value[end-1]) {
		end--
	}
	return value[start:end]
}

// isSpaceByte reports whether the byte is an ASCII white space.
func isSpaceByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f'
}

// instanceToMap converts an instance into its JSON representation.
func instanceToMap(inst config.Instance) map[string]any {
	return config.InstanceToMap(inst)
}

// settingsToMap converts the settings into the JSON shape used by the renderer.
func settingsToMap(settings config.Settings) map[string]any {
	return config.SettingsToMap(settings)
}

// hardidProfileToMap converts a device fingerprint into a generic map.
func hardidProfileToMap(profile *hardid.Profile) map[string]any {
	if profile == nil {
		return nil
	}
	return map[string]any{
		"hid":         profile.HID,
		"mac":         profile.MAC,
		"host":        profile.Host,
		"decodedHost": profile.DecodedHost,
		"source":      profile.Source,
		"sourceFile":  profile.SourceFile,
		"updatedAt":   profile.UpdatedAt,
	}
}

// mcpInfo returns the state of the local MCP server.
func (a *App) mcpInfo() map[string]any {
	settings := a.store.Settings()
	info := map[string]any{
		"running":     false,
		"port":        0,
		"url":         "",
		"requests":    0,
		"lastError":   "",
		"allowWrites": settings.MCPAllowWrites,
		"tokenTail":   "",
		"enabled":     settings.MCPEnabled,
	}
	if a.mcp != nil {
		for key, value := range a.mcp.Info() {
			info[key] = value
		}
	}
	info["enabled"] = settings.MCPEnabled
	return info
}

// ensureMcpToken generates the MCP access token when it is missing.
func (a *App) ensureMcpToken() string {
	settings := a.store.Settings()
	if settings.MCPToken != "" {
		return settings.MCPToken
	}
	token := randomToken()
	a.store.UpdateSettings(map[string]any{"mcpToken": token})
	return token
}

// runApplyMCP runs applyMCP or the test hook once per settings change.
func (a *App) runApplyMCP() {
	if a.applyMCPHook != nil {
		a.applyMCPHook()
		return
	}
	a.applyMCP()
}

// applyMCP restarts the local MCP server according to the settings.
func (a *App) applyMCP() {
	if a.mcp == nil {
		return
	}
	settings := a.store.Settings()
	if a.mcp.Running() {
		a.mcp.Stop()
	}
	if !settings.MCPEnabled {
		a.sendState()
		return
	}
	a.ensureMcpToken()
	if err := a.mcp.Start(settings.MCPPort); err != nil {
		a.mcp.SetLastError("MCP 启动失败：" + err.Error())
	}
	a.sendState()
}

// randomToken returns a random hexadecimal token.
func randomToken() string {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

// timeNow returns the current time.
func timeNow() time.Time {
	return time.Now()
}

// jsonMarshalIndent renders a value as indented JSON.
func jsonMarshalIndent(value any) ([]byte, error) {
	return json.MarshalIndent(value, "", "  ")
}

// decodeProfile parses a configuration bundle.
func decodeProfile(raw []byte) (config.Profile, error) {
	var profile config.Profile
	if err := json.Unmarshal(raw, &profile); err != nil {
		return config.Profile{}, err
	}
	return profile, nil
}

// homeDir returns the home directory of the current user.
func homeDir() string {
	dir, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return dir
}

// osRelease returns the operating system release.
func osRelease() string {
	return runtime.GOOS
}

// runtimeArch returns the architecture of the binary.
func runtimeArch() string {
	return runtime.GOARCH
}

// isPackaged reports whether the application runs from an installation.
func isPackaged() bool {
	return os.Getenv("VPN_HUB_DEV") == ""
}

// mcpToolUnused keeps the mcp import referenced when the tools live elsewhere.
var _ = mcp.Tool{}
