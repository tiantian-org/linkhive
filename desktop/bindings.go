package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/tiantian-org/linkhive/desktop/internal/config"
	"github.com/tiantian-org/linkhive/desktop/internal/diagnostics"
	"github.com/tiantian-org/linkhive/desktop/internal/hardid"
	"github.com/tiantian-org/linkhive/desktop/internal/prelogin"
	"github.com/tiantian-org/linkhive/desktop/internal/routing"
)

// This file holds the 37 Wails binding methods. Their names, parameters and
// return structures mirror the Electron IPC handlers one by one, so the shared
// renderer keeps working unchanged.
//
// Rule: a handler that returned a business result must resolve with that
// result, a handler that threw must return a non-nil error so that Wails
// rejects the promise.

// GetState returns the complete application state.
func (a *App) GetState() (map[string]any, error) {
	return a.stateSnapshot()
}

// RendererReady is called by the renderer once it is ready to receive events.
func (a *App) RendererReady() (bool, error) {
	a.mu.Lock()
	a.rendererReady = true
	a.mu.Unlock()
	a.deliverAuthChallenges()
	return true, nil
}

// SubmitAuthCode delivers a dynamic password to the pending challenge.
func (a *App) SubmitAuthCode(payload map[string]any) (map[string]any, error) {
	id, _ := payload["id"].(string)
	a.mu.Lock()
	item := a.pendingAuth[id]
	a.mu.Unlock()
	if item == nil {
		return map[string]any{"ok": false, "error": "该验证请求已失效，请重新连接。"}, nil
	}
	code := strings.TrimSpace(jsStringOf(payload["code"]))
	if code == "" {
		return map[string]any{"ok": false, "error": "请输入动态口令。"}, nil
	}
	if len(code) > 128 {
		return map[string]any{"ok": false, "error": "动态口令过长。"}, nil
	}
	a.removeAuthChallenge(id)
	item.resolve(code)
	return map[string]any{"ok": true}, nil
}

// CancelAuthCode aborts a pending dynamic password request.
func (a *App) CancelAuthCode(payload map[string]any) (map[string]any, error) {
	id, _ := payload["id"].(string)
	a.mu.Lock()
	item := a.pendingAuth[id]
	delete(a.pendingAuth, id)
	a.mu.Unlock()
	if item != nil {
		item.reject(prelogin.NewAuthError("AUTH_CANCELLED", "已取消动态口令输入", ""))
		a.dismissAuthChallenge(id)
	}
	return map[string]any{"ok": true}, nil
}

// SaveInstance creates or updates a gateway.
func (a *App) SaveInstance(payload map[string]any) (map[string]any, error) {
	a.ensureCore()
	if payload == nil {
		return nil, fmt.Errorf("参数不合法")
	}

	instanceID, _ := payload["id"].(string)
	if instanceID == "" {
		instanceID = ""
	}

	secrets := map[string]string{}
	for _, field := range []string{"password", "totpSecret", "manualTwfid"} {
		if value, ok := payload[field]; ok {
			secrets[field] = jsStringOf(value)
			delete(payload, field)
		}
	}

	if value, ok := payload["server"]; ok {
		rawPort := 0
		if port, ok := payload["serverPort"]; ok {
			rawPort = jsIntOf(port)
		}
		server, port := parseServerInput(jsStringOf(value), rawPort)
		payload["server"] = server
		payload["serverPort"] = port
	}

	for _, field := range []string{"socksPort", "httpPort", "priority"} {
		value, ok := payload[field]
		if !ok {
			continue
		}
		if text, isText := value.(string); isText && text == "" {
			continue
		}
		number := jsIntOf(value)
		if number != 0 || field == "priority" {
			payload[field] = number
		} else {
			delete(payload, field)
		}
	}

	if value, ok := payload["extraRoutes"].(string); ok {
		parts := regexp.MustCompile(`[\r\n,;\s]+`).Split(value, -1)
		routes := []string{}
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part != "" {
				routes = append(routes, part)
			}
		}
		payload["extraRoutes"] = routes
	}

	if instanceID == "" {
		if name, _ := payload["name"].(string); strings.TrimSpace(name) == "" {
			payload["name"] = firstNonEmpty(jsStringOf(payload["server"]), "VPN")
		}
		reserved := []int{}
		if forwards, ok := payload["forwards"].([]any); ok {
			for _, item := range forwards {
				if entry, ok := item.(map[string]any); ok {
					reserved = append(reserved, jsIntOf(entry["localPort"]))
				}
			}
		}
		socks, http := assignAutoPorts(a.store.Instances(), "", jsIntOf(payload["socksPort"]), jsIntOf(payload["httpPort"]), reserved)
		if _, ok := payload["socksPort"]; !ok || jsIntOf(payload["socksPort"]) == 0 {
			payload["socksPort"] = socks
		}
		if _, ok := payload["httpPort"]; !ok || jsIntOf(payload["httpPort"]) == 0 {
			payload["httpPort"] = http
		}
		if _, ok := payload["priority"]; !ok {
			payload["priority"] = 50
		}
	}

	merged := map[string]any{}
	if instanceID != "" {
		if existing := a.store.FindInstance(instanceID); existing != nil {
			merged = instanceToMap(*existing)
		}
	}
	for key, value := range payload {
		merged[key] = value
	}
	candidate := config.NormalizeInstance(merged)
	if instanceID != "" {
		candidate.ID = instanceID
	}
	others := []config.Instance{}
	for _, inst := range a.store.Instances() {
		if inst.ID != candidate.ID {
			others = append(others, inst)
		}
	}
	errs, _ := config.ValidateInstance(candidate, others, a.store.GetDeviceProfile() != nil)
	if len(errs) > 0 {
		return nil, fmt.Errorf("%s", strings.Join(errs, "；"))
	}

	saved, err := a.store.SaveInstance(payload)
	if err != nil {
		return nil, err
	}
	for field, value := range secrets {
		target := "twfidEnc"
		switch field {
		case "password":
			target = "passwordEnc"
		case "totpSecret":
			target = "totpSecretEnc"
		}
		if err := a.store.SetSecret(saved.ID, target, value); err != nil {
			return nil, err
		}
	}
	a.scheduleRebuild()
	return map[string]any{"id": saved.ID}, nil
}

// DeleteInstance removes a gateway and stops it.
func (a *App) DeleteInstance(id string) (bool, error) {
	a.ensureCore()
	a.cancelAuthChallenges(id, "")
	if a.manager != nil {
		_ = a.manager.Stop(id)
	}
	if err := a.store.DeleteInstance(id); err != nil {
		return false, err
	}
	_ = os.Remove(filepath.Join(a.dataDir, "resources", id+".json"))
	a.scheduleRebuild()
	return true, nil
}

// StartInstance connects a gateway.
func (a *App) StartInstance(id string) (map[string]any, error) {
	a.ensureCore()
	if _, err := a.manager.Start(id, false); err != nil {
		a.notify("error", err.Error())
		return nil, err
	}
	go a.tryEnableProxy()
	a.scheduleRebuild()
	return a.stateSnapshot()
}

// StopInstance disconnects a gateway.
func (a *App) StopInstance(id string) (bool, error) {
	a.ensureCore()
	a.cancelAuthChallenges(id, "")
	if err := a.manager.Stop(id); err != nil {
		return false, err
	}
	a.scheduleRebuild()
	go a.restoreProxyIfIdle()
	return true, nil
}

// RestartInstance reconnects a gateway.
func (a *App) RestartInstance(id string) (bool, error) {
	a.ensureCore()
	a.cancelAuthChallenges(id, "")
	if err := a.manager.Restart(id); err != nil {
		return false, err
	}
	a.scheduleRebuild()
	return true, nil
}

// StartAll connects every enabled gateway.
func (a *App) StartAll() (any, error) {
	a.ensureCore()
	results, err := a.manager.StartAll(false)
	if err != nil {
		return results, err
	}
	go a.tryEnableProxy()
	a.scheduleRebuild()
	return results, nil
}

// StopAll disconnects every gateway.
func (a *App) StopAll() (bool, error) {
	a.ensureCore()
	a.cancelAuthChallenges("", "")
	if err := a.manager.StopAll(); err != nil {
		return false, err
	}
	a.scheduleRebuild()
	go a.restoreProxyIfIdle()
	return true, nil
}

// RefreshResources refreshes the resource list of a running gateway. An empty
// id refreshes every running instance.
func (a *App) RefreshResources(id string) (bool, error) {
	if id != "" {
		if _, err := a.manager.RefreshResources(id, false); err != nil {
			return false, err
		}
	} else {
		for _, inst := range a.store.Instances() {
			state := a.manager.RuntimeOf(inst.ID)
			status, _ := state["status"].(string)
			if status != "running" {
				continue
			}
			_, _ = a.manager.RefreshResources(inst.ID, false)
		}
	}
	a.scheduleRebuild()
	return true, nil
}

// GetLogs returns the recent log lines of a gateway.
func (a *App) GetLogs(payload map[string]any) (string, error) {
	id, _ := payload["id"].(string)
	count := jsIntOf(payload["count"])
	if count == 0 {
		count = 300
	}
	return a.manager.GetLogTail(id, count), nil
}

// TestRoute explains where the traffic of a host would be routed.
func (a *App) TestRoute(host string) (any, error) {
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
	resolution := routing.ResolveHost(host, rules)
	return resolution, nil
}

// GetPacPreview returns the generated PAC script.
func (a *App) GetPacPreview() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lastPAC, nil
}

// ExtractHardid reads the device fingerprint of this machine.
func (a *App) ExtractHardid() (map[string]any, error) {
	profile, err := hardid.Extract()
	if err != nil || profile == nil {
		if runtimeGOOS == "darwin" {
			return nil, fmt.Errorf("未能获取设备特征码：本机序列号、MAC 和官方客户端缓存/日志均读取失败。可在设置中手动导入特征码文件。")
		}
		return nil, fmt.Errorf("未能获取设备特征码：官方客户端缓存/日志不可用，本机计算也失败。请检查 Windows 管理接口是否可用。")
	}
	payload := hardidProfileToMap(profile)
	if err := a.store.SetDeviceProfile(payload); err != nil {
		return nil, err
	}
	a.sendState()
	return map[string]any{
		"present":    true,
		"updatedAt":  profile.UpdatedAt,
		"source":     profile.Source,
		"sourceFile": profile.SourceFile,
	}, nil
}

// ImportHardid imports a device fingerprint from a JSON file.
func (a *App) ImportHardid() (map[string]any, error) {
	path, err := a.openFileDialog(wailsruntime.OpenDialogOptions{
		Title: "选择设备特征码文件（JSON）",
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "JSON (*.json)", Pattern: "*.json"},
		},
	})
	if err != nil {
		return nil, err
	}
	if path == "" {
		return map[string]any{"canceled": true}, nil
	}
	profile, err := hardid.ParseFile(path)
	if err != nil {
		return nil, err
	}
	if err := a.store.SetDeviceProfile(hardidProfileToMap(profile)); err != nil {
		return nil, err
	}
	a.sendState()
	return map[string]any{
		"present":   true,
		"updatedAt": profile.UpdatedAt,
		"source":    profile.Source,
	}, nil
}

// ClearHardid removes the stored device fingerprint.
func (a *App) ClearHardid() (bool, error) {
	if err := a.store.SetDeviceProfile(nil); err != nil {
		return false, err
	}
	a.sendState()
	return true, nil
}

// SaveSettings updates the global preferences.
func (a *App) SaveSettings(patch map[string]any) (map[string]any, error) {
	allowed := map[string]bool{
		"pacPort": true, "upstreamProxy": true, "autoSystemProxy": true, "protectProxy": true,
		"restoreOnExit": true, "launchAtLogin": true, "autoConnect": true, "startMinimized": true,
		"closeToTray": true, "debugLogs": true, "bindInterface": true, "extraDirect": true,
		"mcpEnabled": true, "mcpPort": true, "mcpAllowWrites": true, "mcpToken": true,
	}
	cleaned := map[string]any{}
	for key, value := range patch {
		if !allowed[key] {
			continue
		}
		cleaned[key] = value
	}
	if raw, ok := cleaned["upstreamProxy"].(string); ok {
		trimmed := strings.TrimSpace(raw)
		if trimmed != "" {
			if _, valid := routing.NormalizeUpstream(trimmed); !valid {
				return nil, fmt.Errorf("上游代理格式不正确，填 127.0.0.1:7897 或 7897")
			}
		}
		cleaned["upstreamProxy"] = trimmed
	}
	a.store.UpdateSettings(cleaned)
	if _, ok := cleaned["launchAtLogin"]; ok {
		a.applyLoginItem()
	}
	if _, ok := cleaned["autoSystemProxy"]; ok {
		a.mu.Lock()
		a.proxyManual = ""
		a.mu.Unlock()
	}
	_, mcpEnabledChanged := cleaned["mcpEnabled"]
	_, mcpPortChanged := cleaned["mcpPort"]
	_, mcpWritesChanged := cleaned["mcpAllowWrites"]
	if mcpEnabledChanged || mcpPortChanged || mcpWritesChanged {
		a.runApplyMCP()
	}
	a.scheduleRebuild()
	go a.tryEnableProxy()
	a.sendState()
	return settingsToMap(a.store.Settings()), nil
}

// SaveManualRules replaces the manual routing rules.
func (a *App) SaveManualRules(rules []map[string]any) (any, error) {
	for _, rule := range rules {
		value, _ := rule["value"].(string)
		kind, _ := rule["kind"].(string)
		if kind == "cidr" {
			if _, ok := routing.ParseCIDR(value); !ok {
				return nil, fmt.Errorf("网段格式不正确：%s", value)
			}
		}
		if kind == "domain" {
			if !regexp.MustCompile(`^[A-Za-z0-9.-]+$`).MatchString(value) {
				return nil, fmt.Errorf("域名格式不正确：%s", value)
			}
		}
		if proxyType, ok := rule["proxyType"].(string); ok && proxyType != "" {
			if proxyType != "http" && proxyType != "socks5" {
				return nil, fmt.Errorf("代理协议不正确：%s", proxyType)
			}
		}
	}
	saved := a.store.SaveManualRules(rules)
	a.scheduleRebuild()
	return saved, nil
}

// SetProxyEnabled takes over or releases the system proxy.
func (a *App) SetProxyEnabled(enabled bool) (map[string]any, error) {
	if enabled {
		result, err := a.proxy.Enable(a.pacURL())
		if err != nil {
			return nil, err
		}
		a.mu.Lock()
		a.proxyManual = "on"
		a.mu.Unlock()
		if foreign, _ := result["foreign"].(bool); foreign {
			previous, _ := result["previous"].(string)
			a.notify("info", fmt.Sprintf("已接管系统代理（原 PAC：%s），退出时会恢复。", previous))
		}
	} else {
		a.mu.Lock()
		a.proxyManual = "off"
		a.mu.Unlock()
		if _, err := a.proxy.Restore(a.ownProxyPrefixes()); err != nil {
			return nil, err
		}
	}
	a.sendState()
	return a.stateSnapshot()
}

// ProxyRestore restores the original system proxy settings.
func (a *App) ProxyRestore() (map[string]any, error) {
	a.mu.Lock()
	a.proxyManual = "off"
	a.mu.Unlock()
	result, err := a.proxy.Restore(a.ownProxyPrefixes())
	if err != nil {
		return nil, err
	}
	a.sendState()
	return result, nil
}

// AIDiagnostics builds a redacted diagnostic bundle.
func (a *App) AIDiagnostics(hint string) (map[string]any, error) {
	bundle, err := a.diagnosticsBundle(hint)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"fullText": bundle.FullText,
		"filename": bundle.Filename,
	}, nil
}

// AISaveDiagnostics writes a redacted diagnostic bundle to a file.
func (a *App) AISaveDiagnostics(hint string) (map[string]any, error) {
	bundle, err := a.diagnosticsBundle(hint)
	if err != nil {
		return nil, err
	}
	path, err := a.saveFileDialog(wailsruntime.SaveDialogOptions{
		Title:           "保存 AI 诊断包",
		DefaultFilename: bundle.Filename,
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "Markdown (*.md)", Pattern: "*.md"},
		},
	})
	if err != nil {
		return nil, err
	}
	if path == "" {
		return map[string]any{"canceled": true}, nil
	}
	if err := os.WriteFile(path, []byte(bundle.FullText), 0o600); err != nil {
		return nil, err
	}
	return map[string]any{"path": path}, nil
}

// MCPGetInfo returns the state of the local MCP server.
func (a *App) MCPGetInfo() (map[string]any, error) {
	return a.mcpInfo(), nil
}

// MCPGetToken returns the access token of the local MCP server.
func (a *App) MCPGetToken() (string, error) {
	return a.ensureMcpToken(), nil
}

// MCPSetEnabled starts or stops the local MCP server.
func (a *App) MCPSetEnabled(enabled bool) (map[string]any, error) {
	if enabled {
		a.ensureMcpToken()
	}
	a.store.UpdateSettings(map[string]any{"mcpEnabled": enabled})
	a.applyMCP()
	return a.mcpInfo(), nil
}

// MCPSetAllowWrites allows or forbids the write tools of the MCP server.
func (a *App) MCPSetAllowWrites(allow bool) (map[string]any, error) {
	a.store.UpdateSettings(map[string]any{"mcpAllowWrites": allow})
	a.sendState()
	return a.mcpInfo(), nil
}

// MCPSetPort changes the listening port of the MCP server.
func (a *App) MCPSetPort(port int) (map[string]any, error) {
	if port < 1024 || port > 65535 {
		return nil, fmt.Errorf("MCP 端口必须是 1024-65535")
	}
	a.store.UpdateSettings(map[string]any{"mcpPort": port})
	a.applyMCP()
	return a.mcpInfo(), nil
}

// MCPRotateToken generates a new access token.
func (a *App) MCPRotateToken() (map[string]any, error) {
	a.store.UpdateSettings(map[string]any{"mcpToken": randomToken()})
	a.sendState()
	return a.mcpInfo(), nil
}

// ExportProfile writes a configuration bundle without credentials.
func (a *App) ExportProfile() (map[string]any, error) {
	path, err := a.saveFileDialog(wailsruntime.SaveDialogOptions{
		Title:           "导出配置包（不含密码）",
		DefaultFilename: fmt.Sprintf("vpn-hub-profile-%s.json", timeNow().Format("2006-01-02")),
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "JSON (*.json)", Pattern: "*.json"},
		},
	})
	if err != nil {
		return nil, err
	}
	if path == "" {
		return map[string]any{"canceled": true}, nil
	}
	payload, err := jsonMarshalIndent(a.store.ExportProfile())
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		return nil, err
	}
	return map[string]any{"path": path}, nil
}

// ImportProfile merges a configuration bundle into the current configuration.
func (a *App) ImportProfile() (map[string]any, error) {
	path, err := a.openFileDialog(wailsruntime.OpenDialogOptions{
		Title: "导入配置包",
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "JSON (*.json)", Pattern: "*.json"},
		},
	})
	if err != nil {
		return nil, err
	}
	if path == "" {
		return map[string]any{"canceled": true}, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	profile, err := decodeProfile(raw)
	if err != nil {
		return nil, fmt.Errorf("不是有效的配置包文件")
	}
	added, err := a.store.ImportProfile(profile)
	if err != nil {
		return nil, err
	}
	a.scheduleRebuild()
	return map[string]any{"added": added}, nil
}

// GetInterfaces returns the IPv4 subnets of the local network interfaces.
func (a *App) GetInterfaces() ([]map[string]any, error) {
	return localIPv4Subnets(), nil
}

// OpenLogs opens the log directory in the file manager.
func (a *App) OpenLogs() (bool, error) {
	dir := filepath.Join(a.dataDir, "logs")
	if err := openPath(dir); err != nil {
		return false, err
	}
	return true, nil
}

// OpenExternal opens an http(s) URL in the default browser.
func (a *App) OpenExternal(url string) (bool, error) {
	if strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://") {
		if ctx := a.getCtx(); ctx != nil {
			wailsruntime.BrowserOpenURL(ctx, url)
		}
	}
	return true, nil
}

// Quit terminates the application.
func (a *App) Quit() (bool, error) {
	a.cancelAuthChallenges("", "应用正在退出")
	a.mu.Lock()
	a.quitting = true
	a.mu.Unlock()
	if a.quitFn != nil {
		a.quitFn()
	} else if ctx := a.getCtx(); ctx != nil {
		wailsruntime.Quit(ctx)
	}
	return true, nil
}

// ShowWindow brings the main window to the front.
func (a *App) ShowWindow() (bool, error) {
	a.showWindow()
	return true, nil
}

func (a *App) openFileDialog(opts wailsruntime.OpenDialogOptions) (string, error) {
	ctx := a.getCtx()
	if ctx == nil {
		return "", fmt.Errorf("应用窗口尚未就绪")
	}
	return wailsruntime.OpenFileDialog(ctx, opts)
}

func (a *App) saveFileDialog(opts wailsruntime.SaveDialogOptions) (string, error) {
	ctx := a.getCtx()
	if ctx == nil {
		return "", fmt.Errorf("应用窗口尚未就绪")
	}
	return wailsruntime.SaveFileDialog(ctx, opts)
}

// diagnosticsBundle assembles the redacted diagnostic bundle.
func (a *App) diagnosticsBundle(hint string) (diagnostics.Bundle, error) {
	state, err := a.stateSnapshot()
	if err != nil {
		return diagnostics.Bundle{}, err
	}
	logs := map[string]string{}
	for _, inst := range a.store.Instances() {
		logs[inst.ID] = a.manager.GetLogTail(inst.ID, 90)
	}
	return diagnostics.BuildBundle(diagnostics.BundleInput{
		State:   state,
		Logs:    logs,
		Secrets: a.collectSecrets(),
		Hint:    hint,
		Env: diagnostics.Env{
			HomeDir:    homeDir(),
			Platform:   runtimeGOOS,
			Release:    osRelease(),
			Arch:       runtimeArch(),
			Shell:      "Wails " + appVersion,
			IsPackaged: isPackaged(),
		},
	}), nil
}

// collectSecrets gathers every value that must never show up in a log.
func (a *App) collectSecrets() []string {
	values := []string{}
	for _, inst := range a.store.Instances() {
		values = append(values,
			a.store.GetSecret(inst.ID, "passwordEnc"),
			a.store.GetSecret(inst.ID, "totpSecretEnc"),
			a.store.GetSecret(inst.ID, "twfidEnc"),
		)
	}
	if device := a.store.GetDeviceProfile(); device != nil {
		for _, key := range []string{"hid", "mac", "host", "decodedHost"} {
			if value, ok := device[key].(string); ok {
				values = append(values, value)
			}
		}
	}
	out := []string{}
	for _, value := range values {
		if value != "" {
			out = append(out, value)
		}
	}
	return out
}

// openPath opens a file or directory with the system default application.
func openPath(target string) error {
	if err := os.MkdirAll(target, 0o755); err != nil {
		return err
	}
	var cmd *exec.Cmd
	if runtimeGOOS == "windows" {
		cmd = exec.Command("explorer.exe", target)
	} else {
		cmd = exec.Command("open", target)
	}
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd.Start()
}
