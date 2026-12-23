package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/options"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/tiantian-org/linkhive/desktop/internal/config"
	"github.com/tiantian-org/linkhive/desktop/internal/instance"
	"github.com/tiantian-org/linkhive/desktop/internal/mcp"
	"github.com/tiantian-org/linkhive/desktop/internal/prelogin"
	"github.com/tiantian-org/linkhive/desktop/internal/routing"
	"github.com/tiantian-org/linkhive/desktop/internal/secret"
	"github.com/tiantian-org/linkhive/desktop/internal/sysproxy"
)

// appVersion is the version reported to the renderer and the MCP server.
const appVersion = "0.3.0"

// appID is the Windows application identifier used for the single instance
// lock and the login item.
const appID = "cn.zhaojiale.vpnhub"

// statusText maps a runtime status onto its Chinese label.
var statusText = map[string]string{
	"stopped":  "未连接",
	"starting": "启动中",
	"auth":     "登录中",
	"running":  "已连接",
	"stopping": "停止中",
	"error":    "异常",
}

// authChallenge is a pending dynamic password request.
type authChallenge struct {
	instanceID string
	payload    map[string]any
	resolve    func(code string)
	reject     func(err error)
}

// App is the single Wails binding facade. Every exported method is reachable
// from the renderer as window.go.main.App.<Method>.
type App struct {
	mu sync.Mutex

	ctx context.Context

	dataDir string
	store   *config.Store
	pac     *sysproxy.PACServer
	proxy   sysproxy.SystemProxy
	manager *instance.Manager
	mcp     *mcp.Server

	rendererReady bool
	quitting      bool

	pendingAuth map[string]*authChallenge

	lastPAC        string
	lastRules      routing.Rules
	lastRulesValid bool
	lastOverlaps   []routing.Overlap

	// proxyManual overrides the "autoSystemProxy" setting: "" follows the
	// setting, "on"/"off" is an explicit user choice.
	proxyManual string
	proxyWatch  sysproxy.WatchState

	stateTimer  *time.Timer
	rebuildTimer *time.Timer
}

// NewApp creates the desktop application facade.
func NewApp() *App {
	dataDir := os.Getenv("VPN_HUB_DATA_DIR")
	if dataDir == "" {
		dataDir = secret.DefaultDataDir()
	}
	return &App{
		dataDir:     dataDir,
		pendingAuth: map[string]*authChallenge{},
		proxyWatch:  sysproxy.InitialWatchState(),
	}
}

// --- lifecycle -------------------------------------------------------------

// startup is called by Wails once the runtime is ready.
func (a *App) startup(ctx context.Context) {
	a.ctx = ctx

	store := config.NewStore(a.dataDir, secret.NewWithDataDir(a.dataDir))
	if _, err := store.Load(); err != nil {
		a.notify("error", "读取配置失败："+err.Error())
	}
	a.store = store

	a.pac = sysproxy.NewPACServer()
	port := store.Settings().PacPort
	if err := a.pac.Start(port); err != nil {
		a.notify("error", "启动本地 PAC 服务失败："+err.Error())
	}

	proxy, err := sysproxy.NewSystemProxy(a.dataDir, nil)
	if err != nil {
		a.notify("error", "初始化系统代理失败："+err.Error())
	}
	a.proxy = proxy

	a.manager = instance.NewManager(instance.Deps{
		DataDir:    a.dataDir,
		BinaryPath: a.binaryPath(),
		Store:      store,
		GetSettings: func() config.Settings {
			return store.Settings()
		},
		RequestAuthCode: a.requestAuthCode,
	})
	a.manager.OnLog(func(id, line string) {
		a.emit("hub:log", map[string]any{"id": id, "line": line})
	})
	a.manager.OnStateChange(func() {
		a.sendState()
		a.scheduleRebuild()
		if store.Settings().AutoSystemProxy {
			go a.tryEnableProxy()
		}
		if !a.anyInstanceActive() {
			go a.restoreProxyIfIdle()
		}
	})
	a.manager.OnResources(func() {
		a.scheduleRebuild()
	})

	a.mcp = mcp.NewServer(mcp.Deps{
		Name:    "vpn-hub",
		Version: appVersion,
		GetSecurity: func() mcp.Security {
			settings := store.Settings()
			return mcp.Security{Token: settings.MCPToken, AllowWrites: settings.MCPAllowWrites}
		},
		ListTools: a.mcpToolDefs,
		CallTool:  a.callMcpTool,
	})

	a.rebuildPAC(false)
	a.applyMCP()
	a.startProxyWatchdog()
	a.startResourceAutoRefresh()
	a.startTray()

	if store.Settings().AutoConnect {
		go func() {
			time.Sleep(1200 * time.Millisecond)
			_, _ = a.manager.StartAll(true)
			go a.tryEnableProxy()
			a.scheduleRebuild()
		}()
	}
}

// domReady is called once the frontend finished loading.
func (a *App) domReady(ctx context.Context) {
	a.ctx = ctx
}

// onSecondInstance brings the existing window to the front.
func (a *App) onSecondInstance(options options.SecondInstanceData) {
	if a.ctx == nil {
		return
	}
	wailsruntime.WindowShow(a.ctx)
	wailsruntime.WindowUnminimise(a.ctx)
}

// shouldHideOnClose reports whether closing the window should hide it instead
// of terminating the application.
func (a *App) shouldHideOnClose() bool {
	a.mu.Lock()
	quitting := a.quitting
	a.mu.Unlock()
	if quitting || a.store == nil {
		return false
	}
	return a.store.Settings().CloseToTray
}

// beforeClose hides the window instead of quitting when the user asked for it.
func (a *App) beforeClose(ctx context.Context) bool {
	if ctx == nil || !a.shouldHideOnClose() {
		return false
	}
	wailsruntime.WindowHide(ctx)
	return true
}

// shutdown stops the background workers when the application exits.
func (a *App) shutdown(ctx context.Context) {
	a.mu.Lock()
	a.quitting = true
	a.mu.Unlock()

	a.cancelAuthChallenges("", "应用正在退出")

	if a.manager != nil {
		_ = a.manager.StopAll()
	}
	if a.store != nil && a.store.Settings().RestoreOnExit && a.proxy != nil {
		_, _ = a.proxy.Restore(a.ownProxyPrefixes())
	}
	if a.mcp != nil {
		a.mcp.Stop()
	}
	if a.pac != nil {
		a.pac.Stop()
	}
}

// --- helpers ---------------------------------------------------------------

// binaryPath returns the location of the VPN kernel binary.
func (a *App) binaryPath() string {
	name := "linkhive"
	if runtimeGOOS == "windows" {
		name += ".exe"
	}
	exe, err := os.Executable()
	if err == nil {
		candidate := filepath.Join(filepath.Dir(exe), "resources", "bin", name)
		if _, statErr := os.Stat(candidate); statErr == nil {
			return candidate
		}
	}
	return filepath.Join(a.dataDir, "..", "resources", "bin", name)
}

// ownProxyPrefixes returns the PAC URL prefixes owned by this application.
func (a *App) ownProxyPrefixes() []string {
	if a.pac == nil || a.pac.Port() == 0 {
		return nil
	}
	return []string{fmt.Sprintf("http://127.0.0.1:%d/", a.pac.Port())}
}

// emit sends an event to the renderer.
func (a *App) emit(name string, payload any) {
	if a.ctx == nil {
		return
	}
	wailsruntime.EventsEmit(a.ctx, name, payload)
}

// notify shows a toast in the renderer.
func (a *App) notify(level, message string) {
	a.emit("hub:toast", map[string]any{"level": level, "message": message})
}

// sendState pushes the current state to the renderer (debounced).
func (a *App) sendState() {
	a.mu.Lock()
	if a.stateTimer != nil {
		a.mu.Unlock()
		return
	}
	a.stateTimer = time.AfterFunc(120*time.Millisecond, func() {
		a.mu.Lock()
		a.stateTimer = nil
		a.mu.Unlock()
		state, err := a.stateSnapshot()
		if err != nil {
			return
		}
		a.emit("hub:state", state)
	})
}

// scheduleRebuild rebuilds the PAC after a short debounce.
func (a *App) scheduleRebuild() {
	a.mu.Lock()
	if a.rebuildTimer != nil {
		a.rebuildTimer.Stop()
	}
	a.rebuildTimer = time.AfterFunc(200*time.Millisecond, func() {
		a.rebuildPAC(true)
	})
	a.mu.Unlock()
}

// stateSnapshot builds the complete state handed to the renderer.
func (a *App) stateSnapshot() (map[string]any, error) {
	if a.store == nil {
		return map[string]any{"version": config.Version}, nil
	}
	settings := a.store.Settings()

	proxy := map[string]any{
		"autoConfigUrl": "",
		"ours":         false,
		"backupExists":  false,
	}
	if a.proxy != nil {
		state, err := a.proxy.State()
		if err == nil {
			proxy = map[string]any{
				"autoConfigUrl": state.AutoConfigURL,
				"proxyEnable":   state.ProxyEnable,
				"proxyServer":   state.ProxyServer,
				"ours":          state.Ours,
				"active":        state.Active,
				"backupExists":  state.BackupExists,
				"original":      state.Original,
				"protectedUrl":  state.ProtectedURL,
			}
		}
	}

	a.mu.Lock()
	rules := a.lastRules
	rulesValid := a.lastRulesValid
	overlaps := a.lastOverlaps
	lastPAC := a.lastPAC
	a.mu.Unlock()

	ruleCount := routing.RuleCount{Fallback: "DIRECT"}
	if rulesValid {
		ruleCount = routing.PACRuleCount(rules)
	}
	pac := map[string]any{
		"port":     a.pacPort(),
		"url":      a.pacURL(),
		"rules":    ruleCount,
		"bytes":    len([]byte(lastPAC)),
		"overlaps": overlaps,
	}

	runtimeState := map[string]any{}
	if a.manager != nil {
		runtimeState = a.manager.AllStates()
	}

	mcpInfo := map[string]any{
		"enabled":     false,
		"running":     false,
		"port":        0,
		"url":         "",
		"requests":    0,
		"lastError":   "",
		"allowWrites": false,
		"tokenTail":   "",
	}
	if a.mcp != nil {
		for key, value := range a.mcp.Info() {
			mcpInfo[key] = value
		}
		mcpInfo["enabled"] = settings.MCPEnabled
	}

	extra := map[string]any{
		"runtime":      runtimeState,
		"proxy":        proxy,
		"pac":          pac,
		"adapters":     vpnLikeAdapters(),
		"binaryVersion": a.binaryVersion(),
		"dataDir":      a.dataDir,
		"appVersion":   appVersion,
		"statusText":   statusText,
		"mcp":          mcpInfo,
	}
	return a.store.PublicState(extra), nil
}

// pacPort returns the port of the local PAC server.
func (a *App) pacPort() int {
	if a.pac == nil {
		return 0
	}
	return a.pac.Port()
}

// pacURL returns the URL of the local PAC server.
func (a *App) pacURL() string {
	if a.pac == nil {
		return ""
	}
	return a.pac.URL()
}

// binaryVersion returns the version reported by the VPN kernel.
func (a *App) binaryVersion() string {
	if a.manager == nil {
		return ""
	}
	return a.manager.BinaryVersion()
}

// anyInstanceActive reports whether an instance is starting, authenticating,
// running or stopping.
func (a *App) anyInstanceActive() bool {
	if a.manager == nil {
		return false
	}
	for _, rawState := range a.manager.AllStates() {
		state, ok := rawState.(map[string]any)
		if !ok {
			continue
		}
		status, _ := state["status"].(string)
		switch status {
		case "starting", "auth", "running", "stopping":
			return true
		}
	}
	return false
}

// rebuildPAC regenerates the PAC content and optionally updates the system
// proxy.
func (a *App) rebuildPAC(updateProxy bool) {
	if a.pac == nil || a.store == nil {
		return
	}
	settings := a.store.Settings()
	instances := a.store.Instances()

	specs := make([]routing.InstanceSpec, 0, len(instances))
	for _, inst := range instances {
		specs = append(specs, routing.InstanceSpec{
			ID:        inst.ID,
			Name:      inst.Name,
			Enabled:   inst.Enabled,
			SocksPort: inst.SocksPort,
			HTTPPort:  inst.HTTPPort,
			Priority:  inst.Priority,
			Running:   a.instanceRunning(inst.ID),
		})
	}

	resources := map[string]routing.ResourceSet{}
	if a.manager != nil {
		resources = a.manager.Resources()
	}

	manualRules := make([]routing.ManualRuleSpec, 0)
	for _, rule := range a.store.ManualRules() {
		manualRules = append(manualRules, routing.ManualRuleSpec{
			Kind:      rule.Kind,
			Value:     rule.Value,
			TargetID:  rule.TargetID,
			ProxyType: rule.ProxyType,
		})
	}

	localRoutes := []string{}
	for _, subnet := range localIPv4Subnets() {
		localRoutes = append(localRoutes, subnet["cidr"].(string))
	}

	rules := routing.BuildRules(routing.BuildInput{
		Instances:    specs,
		Resources:    resources,
		ManualRules:  manualRules,
		LocalSubnets: localRoutes,
		ExtraDirect:  settings.ExtraDirect,
		Upstream:     settings.UpstreamProxy,
		RunningOnly:  true,
	})

	count := routing.PACRuleCount(rules)
	content := routing.GeneratePAC(rules)
	if count.Ranges == 0 && count.Domains == 0 && count.ManualIP == 0 && count.ManualDomain == 0 && count.Fallback == "DIRECT" {
		content = "function FindProxyForURL(url, host) { return \"DIRECT\"; }\n"
	}
	a.pac.SetPAC(content)

	overlaps := routing.ComputeOverlaps(rules, 200)

	a.mu.Lock()
	a.lastPAC = content
	a.lastRules = rules
	a.lastRulesValid = true
	a.lastOverlaps = overlaps
	a.mu.Unlock()

	if updateProxy && a.proxy != nil {
		if backup, ok := a.proxy.ReadBackup(); ok && backup != nil {
			go func() {
				_, _ = a.proxy.UpdateURL(a.pacURL())
			}()
		}
	}
	a.sendState()
}

// instanceRunning reports whether an instance is currently connected.
func (a *App) instanceRunning(id string) bool {
	if a.manager == nil {
		return false
	}
	state := a.manager.RuntimeOf(id)
	status, _ := state["status"].(string)
	return status == "running"
}

// tryEnableProxy takes over the system proxy when an instance is connected.
func (a *App) tryEnableProxy() {
	a.mu.Lock()
	manual := a.proxyManual
	a.mu.Unlock()
	if manual == "off" {
		return
	}
	settings := a.store.Settings()
	if !settings.AutoSystemProxy && manual != "on" {
		return
	}
	if !a.anyInstanceActive() {
		return
	}
	backup, ok := a.proxy.ReadBackup()
	if ok && backup != nil {
		if backup.Ours != a.pacURL() {
			_, _ = a.proxy.UpdateURL(a.pacURL())
		}
		return
	}
	result, err := a.proxy.Enable(a.pacURL())
	if err != nil {
		a.notify("error", "设置系统代理失败："+err.Error())
		return
	}
	if foreign, _ := result["foreign"].(bool); foreign {
		previous, _ := result["previous"].(string)
		a.notify("info", fmt.Sprintf("已接管系统代理（原 PAC：%s），退出时会恢复。", previous))
	}
}

// restoreProxyIfIdle restores the system proxy when no instance is running.
func (a *App) restoreProxyIfIdle() {
	a.mu.Lock()
	manual := a.proxyManual
	a.mu.Unlock()
	if manual == "on" {
		return
	}
	settings := a.store.Settings()
	backup, ok := a.proxy.ReadBackup()
	if settings.AutoSystemProxy && (!ok || backup == nil) {
		return
	}
	if !a.anyInstanceActive() && settings.AutoSystemProxy {
		_, _ = a.proxy.Restore(a.ownProxyPrefixes())
	}
}

// startProxyWatchdog watches the system proxy for external modifications.
func (a *App) startProxyWatchdog() {
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			a.mu.Lock()
			quitting := a.quitting
			a.mu.Unlock()
			if quitting {
				return
			}
			check, err := a.proxy.WatchdogCheck()
			if err != nil {
				continue
			}
			protect := a.store.Settings().ProtectProxy
			decision := sysproxy.WatchDecision(a.proxyWatch, check, sysproxy.WatchOptions{Protect: protect})
			a.proxyWatch = decision.State
			switch decision.Action {
			case "notify-foreign":
				current, _ := check["current"].(string)
				staticProxy, _ := check["staticProxy"].(string)
				why := fmt.Sprintf("系统代理被其他程序改为 %s", current)
				if staticProxy != "" {
					why = fmt.Sprintf("其他程序（如 Clash）改用静态系统代理 %s", staticProxy)
				}
				a.notify("info", "检测到"+why+"。若已把它填成「上游代理」，请在对方里关闭「系统代理」开关，否则 PAC 分流会被旁路；也可点「重新接管」。")
				a.sendState()
			case "pause":
				a.notify("info", fmt.Sprintf("系统代理设置被反复修改，已暂停自动改回 %d 分钟，之后会自动重试。", decision.CooldownMs/60000))
			case "fix":
				_, _ = a.proxy.UpdateURL(a.pacURL())
				a.notify("info", "系统代理设置被外部修改，已重新接管。")
				a.sendState()
			}
		}
	}()
}

// startResourceAutoRefresh refreshes the resource lists of running instances.
func (a *App) startResourceAutoRefresh() {
	go func() {
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			a.mu.Lock()
			quitting := a.quitting
			a.mu.Unlock()
			if quitting {
				return
			}
			a.autoRefreshResources("定时")
		}
	}()
}

// autoRefreshResources refreshes the resources of every running instance.
func (a *App) autoRefreshResources(reason string) {
	if a.manager == nil {
		return
	}
	for _, inst := range a.store.Instances() {
		state := a.manager.RuntimeOf(inst.ID)
		status, _ := state["status"].(string)
		if status != "running" || inst.Protocol != "easyconnect" {
			continue
		}
		hasSession, _ := state["hasSession"].(bool)
		if !hasSession {
			continue
		}
		if _, err := a.manager.RefreshResources(inst.ID, true); err != nil {
			a.manager.LogLine(inst.ID, "资源自动刷新失败："+err.Error())
		}
	}
}

// localIPv4Subnets returns the IPv4 subnets of the local network interfaces.
func localIPv4Subnets() []map[string]any {
	out := []map[string]any{}
	interfaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			ip, ipNet, err := net.ParseCIDR(address.String())
			if err != nil {
				continue
			}
			if ip.To4() == nil {
				continue
			}
			if iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			cidr := ipNet.String()
			parsed, ok := routing.ParseCIDR(cidr)
			if !ok {
				continue
			}
			if parsed.Start>>24 == 127 {
				continue
			}
			out = append(out, map[string]any{
				"name":  iface.Name,
				"cidr":  cidr,
				"range": []uint32{parsed.Start, parsed.End},
			})
		}
	}
	return out
}

// vpnLikeAdapterPattern matches the adapters that look like VPN tunnels.
var vpnLikeAdapterPattern = regexp.MustCompile(`(?i)(vpn|tun|tap|sangfor|深信服|zerotrust|zero trust|anyconnect|easier|wireguard|openvpn)`)

// vpnLikeAdapters returns the VPN-like network interfaces of the machine.
func vpnLikeAdapters() []string {
	out := []string{}
	for _, subnet := range localIPv4Subnets() {
		name, _ := subnet["name"].(string)
		cidr, _ := subnet["cidr"].(string)
		if vpnLikeAdapterPattern.MatchString(name) {
			out = append(out, name+" "+cidr)
		}
	}
	return out
}

// --- authentication challenges ---------------------------------------------

// requestAuthCode asks the user for a dynamic password.
func (a *App) requestAuthCode(inst config.Instance, challenge prelogin.Challenge) (string, error) {
	label := "动态口令"
	if challenge.Kind == "radius" {
		label = "令牌"
	}
	if challenge.Error != "" {
		a.manager.LogLine(inst.ID, fmt.Sprintf("%s未通过，等待重新输入（第 %d/%d 次）", label, challenge.Attempt, challenge.MaxAttempts))
	} else {
		a.manager.LogLine(inst.ID, "网关要求"+label+"，等待输入")
	}

	id := newID()
	payload := map[string]any{
		"id":          id,
		"instanceId":  inst.ID,
		"instanceName": firstNonEmpty(inst.Name, inst.Server, "VPN"),
		"kind":        firstNonEmpty(challenge.Kind, "otp"),
		"message":     firstNonEmpty(challenge.Message, "请输入动态口令。"),
		"error":       challenge.Error,
		"attempt":     challenge.Attempt,
		"maxAttempts": challenge.MaxAttempts,
	}
	if payload["attempt"] == 0 {
		payload["attempt"] = 1
	}
	if payload["maxAttempts"] == 0 {
		payload["maxAttempts"] = 3
	}

	result := make(chan string, 1)
	failure := make(chan error, 1)

	a.mu.Lock()
	a.pendingAuth[id] = &authChallenge{
		instanceID: inst.ID,
		payload:    payload,
		resolve: func(code string) {
			result <- code
		},
		reject: func(err error) {
			failure <- err
		},
	}
	a.mu.Unlock()

	timer := time.NewTimer(5 * time.Minute)
	defer timer.Stop()

	a.deliverAuthChallenges()

	select {
	case code := <-result:
		return code, nil
	case err := <-failure:
		return "", err
	case <-timer.C:
		a.removeAuthChallenge(id)
		a.dismissAuthChallenge(id)
		return "", fmt.Errorf("动态口令输入超时，请重新连接")
	}
}

// deliverAuthChallenges sends the pending challenges to the renderer.
func (a *App) deliverAuthChallenges() {
	a.mu.Lock()
	ready := a.rendererReady
	pending := make([]*authChallenge, 0, len(a.pendingAuth))
	for _, item := range a.pendingAuth {
		pending = append(pending, item)
	}
	a.mu.Unlock()
	if !ready {
		return
	}
	for _, item := range pending {
		a.emit("hub:auth-challenge", item.payload)
	}
}

// dismissAuthChallenge tells the renderer to close a challenge dialog.
func (a *App) dismissAuthChallenge(id string) {
	a.emit("hub:auth-challenge-dismiss", map[string]any{"id": id})
}

// removeAuthChallenge drops a challenge from the pending list.
func (a *App) removeAuthChallenge(id string) {
	a.mu.Lock()
	delete(a.pendingAuth, id)
	a.mu.Unlock()
}

// cancelAuthChallenges rejects the pending challenges of an instance.
func (a *App) cancelAuthChallenges(instanceID, message string) {
	a.mu.Lock()
	items := make([]*authChallenge, 0, len(a.pendingAuth))
	for _, item := range a.pendingAuth {
		if instanceID != "" && item.instanceID != instanceID {
			continue
		}
		items = append(items, item)
	}
	a.pendingAuth = map[string]*authChallenge{}
	a.mu.Unlock()

	for _, item := range items {
		item.reject(fmt.Errorf("%s", message))
		a.dismissAuthChallenge(item.payload["id"].(string))
	}
}

// --- small helpers ---------------------------------------------------------

// firstNonEmpty returns the first non-empty string.
func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// newID returns a random identifier for an authentication challenge.
func newID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(buf)
}

// parseServerInput splits a gateway address into host and port.
func parseServerInput(raw string, rawPort int) (string, int) {
	server := strings.TrimSpace(raw)
	port := rawPort

	if idx := strings.Index(server, "://"); idx > 0 && isSchemePrefix(server[:idx]) {
		server = server[idx+3:]
	}
	if idx := strings.Index(server, "/"); idx >= 0 {
		server = server[:idx]
	}
	if idx := strings.Index(server, "?"); idx >= 0 {
		server = server[:idx]
	}

	if strings.HasPrefix(server, "[") {
		if end := strings.Index(server, "]"); end > 0 {
			host := server[1:end]
			rest := server[end+1:]
			if strings.HasPrefix(rest, ":") {
				if tail := rest[1:]; tail != "" && isDigits(tail) {
					if port == 0 {
						if parsed, err := strconv.Atoi(tail); err == nil {
							port = parsed
						}
					}
				}
			}
			server = host
		}
	} else {
		if idx := strings.LastIndex(server, ":"); idx > 0 {
			tail := server[idx+1:]
			if len(tail) >= 1 && len(tail) <= 5 && isDigits(tail) {
				server = server[:idx]
				if port == 0 {
					if parsed, err := strconv.Atoi(tail); err == nil {
						port = parsed
					}
				}
			}
		}
	}

	if port < 1 || port > 65535 {
		port = 443
	}
	return strings.TrimSpace(server), port
}

// isSchemePrefix reports whether the text looks like a URL scheme.
func isSchemePrefix(text string) bool {
	if text == "" {
		return false
	}
	for i, r := range text {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			continue
		}
		if i > 0 && (r >= '0' && r <= '9' || r == '+' || r == '.' || r == '-') {
			continue
		}
		return false
	}
	return true
}

// isDigits reports whether the text consists of decimal digits only.
func isDigits(text string) bool {
	if text == "" {
		return false
	}
	for _, r := range text {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// assignAutoPorts picks free local ports for a new instance.
func assignAutoPorts(instances []config.Instance, excludeID string, desiredSocks, desiredHTTP int, reserved []int) (int, int) {
	used := map[int]bool{}
	for _, inst := range instances {
		if inst.ID == excludeID {
			continue
		}
		used[inst.SocksPort] = true
		used[inst.HTTPPort] = true
		for _, forward := range inst.Forwards {
			used[forward.LocalPort] = true
		}
	}
	blocked := map[int]bool{}
	for _, port := range reserved {
		blocked[port] = true
	}
	pick := func(base int, taken map[int]bool) int {
		for port := base; port < base+120; port++ {
			if !used[port] && !taken[port] && !blocked[port] {
				return port
			}
		}
		return base
	}
	taken := map[int]bool{}
	socks := desiredSocks
	if socks == 0 || used[socks] || blocked[socks] {
		socks = pick(1080, taken)
	}
	taken[socks] = true
	http := desiredHTTP
	if http == 0 || http == socks || used[http] || blocked[http] {
		http = pick(8888, taken)
	}
	return socks, http
}

// runtimeGOOS is overridden in tests to exercise the other code paths.
var runtimeGOOS = goos()
