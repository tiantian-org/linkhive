package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/options"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/tiantian-org/linkhive/desktop/internal/config"
	"github.com/tiantian-org/linkhive/desktop/internal/desktoputil"
	"github.com/tiantian-org/linkhive/desktop/internal/instance"
	"github.com/tiantian-org/linkhive/desktop/internal/mcp"
	"github.com/tiantian-org/linkhive/desktop/internal/prelogin"
	"github.com/tiantian-org/linkhive/desktop/internal/routing"
	"github.com/tiantian-org/linkhive/desktop/internal/secret"
	"github.com/tiantian-org/linkhive/desktop/internal/sysproxy"
)

// appVersion is the version reported to the renderer and the MCP server.
// It is overridden at link time via -X main.appVersion=<version>.
var appVersion = "0.3.0"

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
	seq        uint64
	delivered  bool
	resolve    func(code string)
	reject     func(err error)
}

// resourceRefresher is the slice of instance.Manager used by the background
// resource/network recovery logic.
type resourceRefresher interface {
	RuntimeOf(id string) map[string]any
	RefreshResources(id string, silent bool) (map[string]any, error)
	Restart(id string) error
	LogLine(id, line string)
	RetryNow(reason string) bool
}

// App is the single Wails binding facade. Every exported method is reachable
// from the renderer as window.go.main.App.<Method>.
type App struct {
	mu sync.Mutex

	ctx context.Context

	coreOnce   sync.Once
	initCoreFn func()

	emitFn           func(name string, payload any)
	showWindowFn     func()
	hideWindowFn     func()
	quitFn           func()
	applyMCPHook     func()
	instanceStatesFn func() map[string]any
	networkOnlineFn  func() bool

	stopCh       chan struct{}
	stopOnce     sync.Once
	shutdownOnce sync.Once

	dataDir string
	store   *config.Store
	pac     *sysproxy.PACServer
	proxy   sysproxy.SystemProxy
	manager *instance.Manager
	mcp     *mcp.Server

	tray *tray

	rendererReady bool
	quitting      bool

	pendingAuth        map[string]*authChallenge
	authSeq            uint64
	authTimeout        time.Duration
	binaryVersionCache string

	lastPAC        string
	lastRules      routing.Rules
	lastRulesValid bool
	lastOverlaps   []routing.Overlap

	// proxyManual overrides the "autoSystemProxy" setting: "" follows the
	// setting, "on"/"off" is an explicit user choice.
	proxyManual string
	proxyWatch  sysproxy.WatchState

	resourceRefreshing bool
	refreshRetryCount  int
	refreshRetryTimer  *time.Timer
	refreshRetryDelay  time.Duration

	stateTimer   *time.Timer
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
		authTimeout: 5 * time.Minute,
		stopCh:      make(chan struct{}),
	}
}

// --- lifecycle -------------------------------------------------------------

// startup is called by Wails once the runtime is ready.
func (a *App) startup(ctx context.Context) {
	a.setCtx(ctx)
	a.ensureCore()
}

// ensureCore runs the one-time core initialization exactly once. Wails IPC
// handlers may be invoked before OnStartup finishes, so GetState and bindings
// call it and block until initialization completes.
func (a *App) ensureCore() {
	a.coreOnce.Do(func() {
		if a.initCoreFn != nil {
			a.initCoreFn()
			return
		}
		a.defaultInitCore()
	})
}

// defaultInitCore initializes config, PAC, system proxy, instance manager, MCP
// and background workers.
func (a *App) defaultInitCore() {
	store := config.NewStore(a.dataDir, secret.NewWithDataDir(a.dataDir))
	if _, err := store.Load(); err != nil {
		a.notify("error", "读取配置失败："+err.Error())
	}
	a.mu.Lock()
	a.store = store
	a.mu.Unlock()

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
		if a.isQuitting() {
			return
		}
		a.cancelInactiveAuthChallenges()
		a.sendState()
		a.scheduleRebuild()
		if store.Settings().AutoSystemProxy {
			go a.tryEnableProxy()
		}
		if !a.anyInstanceRunning() {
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

	a.recoverStartupProxy()
	a.rebuildPAC(false)
	a.runApplyMCP()
	a.applyLoginItem()
	a.startProxyWatchdog()
	a.startResourceAutoRefresh()
	a.startNetworkWatch()
	a.startTray()
	a.startHousekeeping()

	if store.Settings().AutoConnect {
		go func() {
			timer := time.NewTimer(1200 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-a.stopCh:
				return
			}
			if a.isQuitting() {
				return
			}
			_, _ = a.manager.StartAll(true)
			go a.tryEnableProxy()
			a.scheduleRebuild()
		}()
	}
}

// recoverStartupProxy restores the original proxy settings after an unclean
// exit, drops stale backups when a foreign PAC owns the setting, and warns when
// a leftover local PAC is configured without a backup.
func (a *App) recoverStartupProxy() {
	if a.proxy == nil {
		return
	}
	state, err := a.proxy.State()
	if err != nil {
		return
	}
	if state.BackupExists {
		_, _ = a.proxy.Restore(a.ownProxyPrefixes())
		return
	}
	if leftoverPACPattern.MatchString(state.AutoConfigURL) {
		a.notify("info", "检测到上一次运行残留的本地 PAC 设置，接管或退出时会统一处理。")
	}
}

var leftoverPACPattern = regexp.MustCompile(`^http://127\.0\.0\.1:\d+/routes\.pac`)

// domReady is called once the frontend finished loading. A reload resets the
// renderer delivery flags so pending challenges are redelivered once.
func (a *App) domReady(ctx context.Context) {
	a.setCtx(ctx)
	a.mu.Lock()
	a.rendererReady = false
	for _, item := range a.pendingAuth {
		item.delivered = false
	}
	a.mu.Unlock()
}

// onSecondInstance brings the existing window to the front.
func (a *App) onSecondInstance(options options.SecondInstanceData) {
	a.showWindow()
}

// shouldHideOnClose reports whether closing the window hides it and keeps VPN
// connections and the tray running. Wails cannot recreate a destroyed native
// window, so non-quitting closes always hide to the tray.
func (a *App) shouldHideOnClose() bool {
	return !a.isQuitting()
}

// beforeClose hides the window on Windows/Linux instead of quitting while the
// app is running. On macOS, HideWindowOnClose already handles red-button window
// closes natively ([NSApp hide:nil]) without calling OnBeforeClose, so any
// OnBeforeClose call here is a real app-level Quit (menu Quit, Cmd+Q, Dock Quit)
// and must be allowed through.
func (a *App) beforeClose(ctx context.Context) bool {
	if runtimeGOOS == "darwin" {
		a.mu.Lock()
		a.quitting = true
		a.mu.Unlock()
		return false
	}
	if !a.shouldHideOnClose() {
		return false
	}
	if a.hideWindowFn != nil {
		a.hideWindowFn()
	} else if ctx != nil {
		wailsruntime.WindowHide(ctx)
	}
	return true
}

// shutdown stops the background workers when the application exits.
func (a *App) shutdown(ctx context.Context) {
	a.shutdownOnce.Do(func() {
		a.doShutdown()
	})
}

func (a *App) doShutdown() {
	a.mu.Lock()
	a.quitting = true
	for _, timer := range []*time.Timer{a.stateTimer, a.rebuildTimer, a.refreshRetryTimer} {
		if timer != nil {
			timer.Stop()
		}
	}
	store := a.store
	proxy := a.proxy
	manager := a.manager
	server := a.mcp
	pac := a.pac
	trayRef := a.tray
	a.mu.Unlock()

	a.stopOnce.Do(func() {
		if a.stopCh != nil {
			close(a.stopCh)
		}
	})

	a.cancelAuthChallenges("", "应用正在退出")

	if manager != nil {
		_ = manager.StopAll()
	}
	if store != nil && store.Settings().RestoreOnExit && proxy != nil {
		_, _ = proxy.Restore(a.ownProxyPrefixes())
	}
	if server != nil {
		server.Stop()
	}
	if pac != nil {
		pac.Stop()
	}
	if trayRef != nil {
		trayRef.stop()
	}
}

// --- helpers ---------------------------------------------------------------

// getCtx returns the Wails context under lock.
func (a *App) getCtx() context.Context {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ctx
}

// setCtx stores the Wails context under lock.
func (a *App) setCtx(ctx context.Context) {
	a.mu.Lock()
	a.ctx = ctx
	a.mu.Unlock()
}

// isQuitting reports whether shutdown has started.
func (a *App) isQuitting() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.quitting
}

// showWindow shows and unminimises the main window (or invokes the test hook).
func (a *App) showWindow() {
	if a.showWindowFn != nil {
		a.showWindowFn()
		return
	}
	if ctx := a.getCtx(); ctx != nil {
		if runtimeGOOS == "darwin" {
			wailsruntime.Show(ctx)
		}
		wailsruntime.WindowShow(ctx)
		wailsruntime.WindowUnminimise(ctx)
	}
}

// binaryPath returns the location of the VPN kernel binary.
func (a *App) binaryPath() string {
	name := "linkhive"
	if runtimeGOOS == "windows" {
		name += ".exe"
	}
	exe, err := os.Executable()
	if err == nil {
		candidates := []string{
			filepath.Join(filepath.Dir(exe), "resources", "bin", name),
			// macOS .app bundle: Contents/MacOS/<bin> -> Contents/Resources/bin/linkhive.
			filepath.Join(filepath.Dir(exe), "..", "Resources", "bin", name),
		}
		for _, candidate := range candidates {
			if _, statErr := os.Stat(candidate); statErr == nil {
				return candidate
			}
		}
	}
	if candidate := filepath.Join("resources", "bin", name); func() bool {
		_, statErr := os.Stat(candidate)
		return statErr == nil
	}() {
		return candidate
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
	if a.emitFn != nil {
		a.emitFn(name, payload)
		return
	}
	if ctx := a.getCtx(); ctx != nil {
		wailsruntime.EventsEmit(ctx, name, payload)
	}
}

// notify shows a toast in the renderer.
func (a *App) notify(level, message string) {
	a.emit("hub:toast", map[string]any{"level": level, "message": message})
}

// sendState pushes the current state to the renderer (debounced).
func (a *App) sendState() {
	a.mu.Lock()
	if a.stateTimer != nil || a.quitting {
		a.mu.Unlock()
		return
	}
	a.stateTimer = time.AfterFunc(120*time.Millisecond, func() {
		a.mu.Lock()
		a.stateTimer = nil
		quitting := a.quitting
		a.mu.Unlock()
		if quitting {
			return
		}
		state, err := a.stateSnapshot()
		if err != nil {
			return
		}
		a.emit("hub:state", state)
		a.updateTray()
	})
	a.mu.Unlock()
}

// scheduleRebuild rebuilds the PAC after a short debounce.
func (a *App) scheduleRebuild() {
	a.mu.Lock()
	if a.quitting {
		a.mu.Unlock()
		return
	}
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
	a.ensureCore()
	if a.store == nil {
		return map[string]any{
			"version":   config.Version,
			"instances": []any{},
		}, nil
	}

	proxy := map[string]any{
		"autoConfigUrl": "",
		"ours":          false,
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
	binaryVersion := a.binaryVersionCache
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

	extra := map[string]any{
		"platform":      runtimeGOOS,
		"runtime":       runtimeState,
		"proxy":         proxy,
		"pac":           pac,
		"adapters":      vpnLikeAdapters(),
		"binaryVersion": binaryVersion,
		"dataDir":       a.dataDir,
		"appVersion":    appVersion,
		"statusText":    statusText,
		"mcp":           a.mcpInfo(),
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

// warmBinaryVersion queries the VPN kernel version off the IPC path and caches it.
func (a *App) warmBinaryVersion() {
	if a.manager == nil {
		return
	}
	version := a.manager.BinaryVersion()
	a.mu.Lock()
	a.binaryVersionCache = version
	a.mu.Unlock()
	if version != "" {
		a.sendState()
	}
}

// runtimeStates returns the manager runtime map (or test override).
func (a *App) runtimeStates() map[string]any {
	if a.instanceStatesFn != nil {
		return a.instanceStatesFn()
	}
	if a.manager != nil {
		return a.manager.AllStates()
	}
	return nil
}

func (a *App) anyInstanceRunning() bool {
	return anyRunning(a.runtimeStates())
}

// anyRunning reports whether any runtime entry has status "running".
func anyRunning(states map[string]any) bool {
	for _, rawState := range states {
		state, ok := rawState.(map[string]any)
		if !ok {
			continue
		}
		if status, _ := state["status"].(string); status == "running" {
			return true
		}
	}
	return false
}

// mergeExtraRoutes adds the user-entered extraRoutes CIDRs to each instance's
// resource set so PAC generation includes them alongside gateway resources.
func mergeExtraRoutes(resources map[string]routing.ResourceSet, instances []config.Instance) map[string]routing.ResourceSet {
	out := make(map[string]routing.ResourceSet, len(resources)+len(instances))
	for id, set := range resources {
		out[id] = set
	}
	for _, inst := range instances {
		set := out[inst.ID]
		ranges := append([]routing.IPRange{}, set.Ranges...)
		for _, extra := range inst.ExtraRoutes {
			if cidr, ok := routing.ParseCIDR(extra); ok {
				ranges = append(ranges, routing.IPRange{Start: cidr.Start, End: cidr.End})
			}
		}
		set.Ranges = ranges
		out[inst.ID] = set
	}
	return out
}

// rebuildPAC regenerates the PAC content and optionally updates the system
// proxy.
func (a *App) rebuildPAC(updateProxy bool) {
	if a.pac == nil || a.store == nil || a.isQuitting() {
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

	var resources map[string]routing.ResourceSet
	if a.manager != nil {
		resources = a.manager.Resources()
	}
	resources = mergeExtraRoutes(resources, instances)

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
				if a.isQuitting() {
					return
				}
				_, _ = a.proxy.UpdateURL(a.pacURL())
			}()
		}
	}
	a.sendState()
}

// instanceRunning reports whether an instance is currently connected.
func (a *App) instanceRunning(id string) bool {
	state, ok := a.runtimeStates()[id].(map[string]any)
	if !ok {
		return false
	}
	status, _ := state["status"].(string)
	return status == "running"
}

// tryEnableProxy takes over the system proxy when an instance is connected.
func (a *App) tryEnableProxy() {
	if a.proxy == nil || a.store == nil || a.isQuitting() {
		return
	}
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
	if !a.anyInstanceRunning() || a.isQuitting() {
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
	if a.proxy == nil || a.store == nil || a.isQuitting() {
		return
	}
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
	if !a.anyInstanceRunning() && settings.AutoSystemProxy {
		_, _ = a.proxy.Restore(a.ownProxyPrefixes())
	}
}

// startProxyWatchdog watches the system proxy for external modifications.
func (a *App) startProxyWatchdog() {
	if a.proxy == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
			case <-a.stopCh:
				return
			}
			if a.isQuitting() {
				return
			}
			check, err := a.proxy.WatchdogCheck()
			if err != nil {
				continue
			}
			protect := a.store.Settings().ProtectProxy
			a.mu.Lock()
			decision := sysproxy.WatchDecision(a.proxyWatch, check, sysproxy.WatchOptions{Protect: protect})
			a.proxyWatch = decision.State
			a.mu.Unlock()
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
		for {
			select {
			case <-ticker.C:
			case <-a.stopCh:
				return
			}
			if a.isQuitting() {
				return
			}
			a.autoRefreshResources("定时")
		}
	}()
}

// autoRefreshResources refreshes the resources of every running instance.
func (a *App) autoRefreshResources(reason string) {
	if a.manager == nil || a.store == nil {
		return
	}
	a.autoRefreshResourcesWith(a.manager, reason)
}

// autoRefreshResourcesWith performs one refresh pass with a re-entrancy lock,
// automatic restart on SESSION_INVALID, and up to two delayed retries.
func (a *App) autoRefreshResourcesWith(m resourceRefresher, reason string) {
	if m == nil || a.store == nil {
		return
	}
	a.mu.Lock()
	if a.quitting || a.resourceRefreshing {
		a.mu.Unlock()
		return
	}
	a.resourceRefreshing = true
	a.mu.Unlock()

	failed := 0
	defer func() {
		a.mu.Lock()
		a.resourceRefreshing = false
		a.mu.Unlock()
	}()

	for _, inst := range a.store.Instances() {
		state := m.RuntimeOf(inst.ID)
		status, _ := state["status"].(string)
		if status != "running" || inst.Protocol != "easyconnect" {
			continue
		}
		hasSession, _ := state["hasSession"].(bool)
		if !hasSession {
			continue
		}
		if _, err := m.RefreshResources(inst.ID, true); err != nil {
			var authErr *prelogin.AuthError
			if errors.As(err, &authErr) && authErr.Code == "SESSION_INVALID" {
				m.LogLine(inst.ID, "会话已失效，自动重连")
				_ = m.Restart(inst.ID)
				continue
			}
			failed++
			m.LogLine(inst.ID, fmt.Sprintf("资源自动刷新失败（%s）：%s", reason, desktoputil.ShortError(err)))
		}
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.quitting {
		return
	}
	if failed == 0 {
		a.refreshRetryCount = 0
		if a.refreshRetryTimer != nil {
			a.refreshRetryTimer.Stop()
			a.refreshRetryTimer = nil
		}
		return
	}
	if a.refreshRetryCount < 2 {
		a.refreshRetryCount++
		delay := a.refreshRetryDelay
		if delay <= 0 {
			delay = 30 * time.Second
		}
		if a.refreshRetryTimer != nil {
			a.refreshRetryTimer.Stop()
		}
		a.refreshRetryTimer = time.AfterFunc(delay, func() {
			a.mu.Lock()
			a.refreshRetryTimer = nil
			a.mu.Unlock()
			a.autoRefreshResourcesWith(m, "重试")
		})
	} else {
		a.refreshRetryCount = 0
	}
}

// startNetworkWatch polls network reachability and reacts to offline->online
// transitions like the Electron net.isOnline() poller did.
func (a *App) startNetworkWatch() {
	go func() {
		ticker := time.NewTicker(networkPollInterval)
		defer ticker.Stop()
		lastOnline := a.networkOnline()
		for {
			select {
			case <-ticker.C:
			case <-a.stopCh:
				return
			}
			if a.isQuitting() {
				return
			}
			online := a.networkOnline()
			if online && !lastOnline {
				a.onNetworkRestored("网络已恢复")
			}
			lastOnline = online
		}
	}()
}

var networkPollInterval = 20 * time.Second

// networkOnline reports internet reachability.
func (a *App) networkOnline() bool {
	if a.networkOnlineFn != nil {
		return a.networkOnlineFn()
	}
	conn, err := net.DialTimeout("tcp", "223.5.5.5:53", 1500*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// onNetworkRestored retries desired connections and refreshes resources.
func (a *App) onNetworkRestored(reason string) {
	if a.manager == nil || a.isQuitting() {
		return
	}
	a.onNetworkRestoredWith(a.manager, reason)
}

// onNetworkRestoredWith is the testable core of onNetworkRestored.
func (a *App) onNetworkRestoredWith(m resourceRefresher, reason string) {
	if a.isQuitting() {
		return
	}
	retried := m.RetryNow(reason)
	a.autoRefreshResourcesWith(m, reason)
	if retried {
		a.sendState()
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
	if a.manager != nil {
		label := "动态口令"
		if challenge.Kind == "radius" {
			label = "令牌"
		}
		if challenge.Error != "" {
			a.manager.LogLine(inst.ID, fmt.Sprintf("%s未通过，等待重新输入（第 %d/%d 次）", label, challenge.Attempt, challenge.MaxAttempts))
		} else {
			a.manager.LogLine(inst.ID, "网关要求"+label+"，等待输入")
		}
	}

	a.showWindow()

	id := newID()
	payload := map[string]any{
		"id":           id,
		"instanceId":   inst.ID,
		"instanceName": firstNonEmpty(inst.Name, inst.Server, "VPN"),
		"kind":         firstNonEmpty(challenge.Kind, "otp"),
		"message":      firstNonEmpty(challenge.Message, "请输入动态口令。"),
		"error":        challenge.Error,
		"attempt":      challenge.Attempt,
		"maxAttempts":  challenge.MaxAttempts,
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
	a.authSeq++
	a.pendingAuth[id] = &authChallenge{
		instanceID: inst.ID,
		payload:    payload,
		seq:        a.authSeq,
		resolve: func(code string) {
			result <- code
		},
		reject: func(err error) {
			failure <- err
		},
	}
	a.mu.Unlock()

	timeout := a.authTimeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	timer := time.NewTimer(timeout)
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
		return "", prelogin.NewAuthError("AUTH_TIMEOUT", "动态口令输入超时，请重新连接", "")
	}
}

// deliverAuthChallenges sends pending undelivered challenges to the renderer
// in submission order.
func (a *App) deliverAuthChallenges() {
	a.mu.Lock()
	ready := a.rendererReady
	pending := make([]*authChallenge, 0, len(a.pendingAuth))
	if ready {
		for _, item := range a.pendingAuth {
			if !item.delivered {
				item.delivered = true
				pending = append(pending, item)
			}
		}
	}
	a.mu.Unlock()
	if !ready {
		return
	}
	sort.Slice(pending, func(i, j int) bool { return pending[i].seq < pending[j].seq })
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

// cancelAuthChallenges rejects the pending challenges of an instance (or all
// instances when instanceID is empty) with code AUTH_CANCELLED.
func (a *App) cancelAuthChallenges(instanceID, message string) {
	if message == "" {
		message = "已取消动态口令输入"
	}
	a.mu.Lock()
	items := make([]*authChallenge, 0, len(a.pendingAuth))
	for id, item := range a.pendingAuth {
		if instanceID != "" && item.instanceID != instanceID {
			continue
		}
		items = append(items, item)
		delete(a.pendingAuth, id)
	}
	a.mu.Unlock()

	sort.Slice(items, func(i, j int) bool { return items[i].seq < items[j].seq })
	for _, item := range items {
		item.reject(prelogin.NewAuthError("AUTH_CANCELLED", message, ""))
		a.dismissAuthChallenge(item.payload["id"].(string))
	}
}

// cancelInactiveAuthChallenges closes prompts whose instance has already
// stopped (e.g. Stop cancelled the manager context without going through the
// StopInstance binding).
func (a *App) cancelInactiveAuthChallenges() {
	a.mu.Lock()
	ids := make([]string, 0)
	seen := map[string]bool{}
	for _, item := range a.pendingAuth {
		if item.instanceID != "" && !seen[item.instanceID] {
			seen[item.instanceID] = true
			ids = append(ids, item.instanceID)
		}
	}
	a.mu.Unlock()
	for _, id := range ids {
		if a.instanceStatus(id) == "stopped" {
			a.cancelAuthChallenges(id, "")
		}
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
