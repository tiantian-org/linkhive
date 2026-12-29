package main

import (
	"encoding/binary"
	"errors"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tiantian-org/linkhive/desktop/internal/config"
	"github.com/tiantian-org/linkhive/desktop/internal/mcp"
	"github.com/tiantian-org/linkhive/desktop/internal/prelogin"
	"github.com/tiantian-org/linkhive/desktop/internal/routing"
	"github.com/tiantian-org/linkhive/desktop/internal/secret"
	"github.com/tiantian-org/linkhive/desktop/internal/sysproxy"
)

type fakeSystemProxy struct {
	mu           sync.Mutex
	state        sysproxy.ProxyState
	backup       *sysproxy.BackupState
	enableCalls  int
	restoreCalls int
	lastRestore  []string
}

func (f *fakeSystemProxy) Enable(url string) (map[string]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enableCalls++
	return map[string]any{}, nil
}

func (f *fakeSystemProxy) UpdateURL(string) (bool, error) { return true, nil }

func (f *fakeSystemProxy) Restore(prefixes []string) (map[string]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restoreCalls++
	f.lastRestore = prefixes
	return map[string]any{}, nil
}

func (f *fakeSystemProxy) State() (sysproxy.ProxyState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state, nil
}

func (f *fakeSystemProxy) WatchdogCheck() (map[string]any, error) {
	return map[string]any{}, nil
}

func (f *fakeSystemProxy) ReadBackup() (*sysproxy.BackupState, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.backup == nil {
		return nil, false
	}
	copy := *f.backup
	return &copy, true
}

func (f *fakeSystemProxy) BackupPath() string { return "" }

func newIsolatedApp(t *testing.T) *App {
	t.Helper()
	dir := t.TempDir()
	app := NewApp()
	app.dataDir = dir
	app.coreOnce.Do(func() {})
	store := config.NewStore(dir, secret.NewWithDataDir(dir))
	if _, err := store.Load(); err != nil {
		t.Fatalf("load store: %v", err)
	}
	app.store = store
	app.pac = sysproxy.NewPACServer()
	app.emitFn = func(string, any) {}
	app.showWindowFn = func() {}
	app.hideWindowFn = func() {}
	return app
}

func TestSaveInstanceKeepsStringAndAnyExtraRoutes(t *testing.T) {
	for _, routes := range []any{
		[]string{"10.40.10.0/24", "10.40.11.0/24"},
		[]any{"10.40.10.0/24", "10.40.11.0/24"},
	} {
		app := newIsolatedApp(t)
		res, err := app.SaveInstance(map[string]any{
			"name":        "test",
			"protocol":    "atrust",
			"server":      "10.1.2.3",
			"serverPort":  443,
			"extraRoutes": routes,
		})
		if err != nil {
			t.Fatalf("SaveInstance(%T): %v", routes, err)
		}
		inst := app.store.FindInstance(res["id"].(string))
		if inst == nil {
			t.Fatal("saved instance missing")
		}
		want := []string{"10.40.10.0/24", "10.40.11.0/24"}
		if !reflect.DeepEqual(inst.ExtraRoutes, want) {
			t.Errorf("extraRoutes for %T = %v, want %v", routes, inst.ExtraRoutes, want)
		}
	}
}

func TestCancelAuthCodeReturnsAuthCancelled(t *testing.T) {
	app := newIsolatedApp(t)
	errCh := make(chan error, 1)
	app.pendingAuth["c1"] = &authChallenge{
		instanceID: "i1",
		payload:    map[string]any{"id": "c1"},
		reject:     func(err error) { errCh <- err },
	}
	if _, err := app.CancelAuthCode(map[string]any{"id": "c1"}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errCh:
		var authErr *prelogin.AuthError
		if !errors.As(err, &authErr) || authErr.Code != "AUTH_CANCELLED" {
			t.Fatalf("cancel error = %v (%T), want AuthError AUTH_CANCELLED", err, err)
		}
		if authErr.Message != "已取消动态口令输入" {
			t.Fatalf("cancel message = %q", authErr.Message)
		}
	case <-time.After(time.Second):
		t.Fatal("challenge was not rejected")
	}
}

func TestDeleteInstanceCancelsAuthWithDefaultMessage(t *testing.T) {
	app := newIsolatedApp(t)
	errCh := make(chan error, 1)
	app.pendingAuth["c1"] = &authChallenge{
		instanceID: "i1",
		payload:    map[string]any{"id": "c1"},
		reject:     func(err error) { errCh <- err },
	}
	if _, err := app.DeleteInstance("i1"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errCh:
		var authErr *prelogin.AuthError
		if !errors.As(err, &authErr) || authErr.Code != "AUTH_CANCELLED" {
			t.Fatalf("delete cancel error = %v, want AUTH_CANCELLED", err)
		}
		if authErr.Message != "已取消动态口令输入" {
			t.Fatalf("delete cancel message = %q, want default cancel message", authErr.Message)
		}
	case <-time.After(time.Second):
		t.Fatal("challenge was not rejected on delete")
	}
}

func TestCancelAuthChallengesDefaultMessage(t *testing.T) {
	app := newIsolatedApp(t)
	errCh := make(chan error, 1)
	app.pendingAuth["c1"] = &authChallenge{
		instanceID: "i1",
		payload:    map[string]any{"id": "c1"},
		reject:     func(err error) { errCh <- err },
	}
	app.cancelAuthChallenges("i1", "")
	err := <-errCh
	var authErr *prelogin.AuthError
	if !errors.As(err, &authErr) || authErr.Code != "AUTH_CANCELLED" || authErr.Message != "已取消动态口令输入" {
		t.Fatalf("cancelAuthChallenges error = %#v", err)
	}
}

func TestDeliverAuthChallengesDeduplicatesAndOrders(t *testing.T) {
	app := newIsolatedApp(t)
	var mu sync.Mutex
	var emitted []string
	app.emitFn = func(name string, payload any) {
		if name == "hub:auth-challenge" {
			mu.Lock()
			emitted = append(emitted, payload.(map[string]any)["id"].(string))
			mu.Unlock()
		}
	}
	app.rendererReady = true
	app.pendingAuth["b"] = &authChallenge{seq: 2, payload: map[string]any{"id": "b"}}
	app.pendingAuth["a"] = &authChallenge{seq: 1, payload: map[string]any{"id": "a"}}

	app.deliverAuthChallenges()
	app.deliverAuthChallenges()
	if !reflect.DeepEqual(emitted, []string{"a", "b"}) {
		t.Fatalf("first deliveries = %v, want [a b] once in order", emitted)
	}

	app.domReady(app.getCtx())
	mu.Lock()
	emitted = nil
	mu.Unlock()
	app.deliverAuthChallenges()
	if len(emitted) != 0 {
		t.Fatalf("challenges delivered before rendererReady: %v", emitted)
	}
	if _, err := app.RendererReady(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	sort.Strings(emitted)
	if !reflect.DeepEqual(emitted, []string{"a", "b"}) {
		t.Fatalf("after reload deliveries = %v, want redelivered once", emitted)
	}
}

func TestRequestAuthCodeTimeoutAndShowWindow(t *testing.T) {
	app := newIsolatedApp(t)
	shown := 0
	app.showWindowFn = func() { shown++ }
	app.authTimeout = 30 * time.Millisecond

	_, err := app.requestAuthCode(config.Instance{ID: "i1", Name: "gw"}, prelogin.Challenge{})
	var authErr *prelogin.AuthError
	if !errors.As(err, &authErr) || authErr.Code != "AUTH_TIMEOUT" {
		t.Fatalf("timeout error = %v, want AuthError AUTH_TIMEOUT", err)
	}
	if shown != 1 {
		t.Fatalf("showWindow calls = %d, want 1", shown)
	}
}

func TestRebuildPACIncludesExtraRoutes(t *testing.T) {
	app := newIsolatedApp(t)
	if _, err := app.store.SaveInstance(map[string]any{
		"name":        "gw",
		"protocol":    "atrust",
		"server":      "10.1.2.3",
		"serverPort":  443,
		"socksPort":   11081,
		"httpPort":    18889,
		"extraRoutes": []string{"10.99.0.0/24", "not-a-cidr"},
	}); err != nil {
		t.Fatal(err)
	}
	app.instanceStatesFn = func() map[string]any {
		return map[string]any{}
	}
	merged := mergeExtraRoutes(nil, app.store.Instances())
	wantCIDR, _ := routing.ParseCIDR("10.99.0.0/24")
	insts := app.store.Instances()
	if len(merged[insts[0].ID].Ranges) != 1 || merged[insts[0].ID].Ranges[0].Start != wantCIDR.Start || merged[insts[0].ID].Ranges[0].End != wantCIDR.End {
		t.Fatalf("mergeExtraRoutes result = %+v", merged)
	}

	app.instanceStatesFn = func() map[string]any {
		return map[string]any{insts[0].ID: map[string]any{"status": "running"}}
	}
	app.rebuildPAC(false)
	rules := app.lastRules
	found := false
	for _, r := range rules.Ranges {
		if r.Start == wantCIDR.Start && r.End == wantCIDR.End {
			found = true
		}
	}
	if !found {
		t.Fatalf("rebuilt PAC ranges %+v do not contain extra route 10.99.0.0/24", rules.Ranges)
	}
}

func TestRebuildPACExtraRoutesOnlyForRunningInRules(t *testing.T) {
	app := newIsolatedApp(t)
	inst, err := app.store.SaveInstance(map[string]any{
		"name":        "gw",
		"protocol":    "atrust",
		"server":      "10.1.2.3",
		"serverPort":  443,
		"socksPort":   11082,
		"httpPort":    18890,
		"extraRoutes": []string{"10.98.0.0/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	app.instanceStatesFn = func() map[string]any {
		return map[string]any{inst.ID: map[string]any{"status": "running"}}
	}
	app.rebuildPAC(false)
	if len(app.lastRules.Ranges) == 0 {
		t.Fatalf("running instance extraRoutes missing from PAC rules: %+v", app.lastRules)
	}
}

func TestAnyRunningOnlyCountsRunningStatus(t *testing.T) {
	if anyRunning(map[string]any{"a": map[string]any{"status": "starting"}, "b": map[string]any{"status": "stopping"}}) {
		t.Fatal("starting/stopping must not count as running")
	}
	if !anyRunning(map[string]any{"a": map[string]any{"status": "starting"}, "b": map[string]any{"status": "running"}}) {
		t.Fatal("running instance must count as running")
	}
}

func TestProxyEnableRestoreRespectRunningAndQuitting(t *testing.T) {
	app := newIsolatedApp(t)
	app.store.UpdateSettings(map[string]any{"autoSystemProxy": true})
	fp := &fakeSystemProxy{backup: &sysproxy.BackupState{Ours: "http://127.0.0.1:1/routes.pac"}}
	app.proxy = fp
	app.pac.Start(0)
	defer app.pac.Stop()
	app.instanceStatesFn = func() map[string]any {
		return map[string]any{"a": map[string]any{"status": "starting"}}
	}

	app.tryEnableProxy()
	if fp.enableCalls != 0 {
		t.Fatalf("tryEnableProxy enabled proxy while only starting (%d calls)", fp.enableCalls)
	}

	// Like Electron, restoreProxyIfIdle only counts status == "running".
	app.restoreProxyIfIdle()
	if fp.restoreCalls != 1 {
		t.Fatalf("restoreProxyIfIdle restore calls = %d, want 1 when nothing is running yet", fp.restoreCalls)
	}
	fp.restoreCalls = 0
	app.instanceStatesFn = func() map[string]any {
		return map[string]any{"a": map[string]any{"status": "running"}}
	}
	app.restoreProxyIfIdle()
	if fp.restoreCalls != 0 {
		t.Fatalf("restoreProxyIfIdle restored proxy while an instance is running (%d calls)", fp.restoreCalls)
	}

	fp.backup = nil
	app.instanceStatesFn = func() map[string]any {
		return map[string]any{"a": map[string]any{"status": "running"}}
	}
	app.mu.Lock()
	app.quitting = true
	app.mu.Unlock()
	app.tryEnableProxy()
	if fp.enableCalls != 0 {
		t.Fatal("tryEnableProxy must not run while quitting")
	}

	app.mu.Lock()
	app.quitting = false
	app.mu.Unlock()
	app.tryEnableProxy()
	if fp.enableCalls != 1 {
		t.Fatalf("tryEnableProxy enable calls = %d, want 1 when running", fp.enableCalls)
	}
}

func TestStartupProxyRecovery(t *testing.T) {
	app := newIsolatedApp(t)
	app.pac.Start(0)
	defer app.pac.Stop()

	fp := &fakeSystemProxy{state: sysproxy.ProxyState{AutoConfigURL: "http://127.0.0.1:9999/routes.pac?v=1", BackupExists: true, Ours: false}}
	app.proxy = fp
	app.recoverStartupProxy()
	if fp.restoreCalls != 1 {
		t.Fatalf("foreign PAC with stale backup restore calls = %d, want 1 (clear stale backup)", fp.restoreCalls)
	}

	fp.restoreCalls = 0
	fp.state = sysproxy.ProxyState{AutoConfigURL: "http://127.0.0.1:1234/routes.pac?v=2", BackupExists: false, Ours: false}
	var toasts []string
	app.emitFn = func(name string, payload any) {
		if name == "hub:toast" {
			toasts = append(toasts, payload.(map[string]any)["message"].(string))
		}
	}
	app.recoverStartupProxy()
	if fp.restoreCalls != 0 || len(toasts) != 1 || !strings.Contains(toasts[0], "残留的本地 PAC") {
		t.Fatalf("leftover PAC: restores=%d toasts=%v", fp.restoreCalls, toasts)
	}

	toasts = nil
	fp.state = sysproxy.ProxyState{AutoConfigURL: "", BackupExists: false}
	app.recoverStartupProxy()
	if fp.restoreCalls != 0 || len(toasts) != 0 {
		t.Fatalf("clean proxy state should do nothing, restores=%d toasts=%v", fp.restoreCalls, toasts)
	}
}

func TestGetStateConcurrentWithSlowInitReturnsCompleteState(t *testing.T) {
	dir := t.TempDir()
	app := NewApp()
	app.dataDir = dir
	app.emitFn = func(string, any) {}
	app.showWindowFn = func() {}
	app.hideWindowFn = func() {}
	var initCount atomic.Int32
	app.initCoreFn = func() {
		initCount.Add(1)
		time.Sleep(40 * time.Millisecond)
		store := config.NewStore(dir, secret.NewWithDataDir(dir))
		if _, err := store.Load(); err != nil {
			t.Errorf("load store: %v", err)
			return
		}
		app.store = store
		app.pac = sysproxy.NewPACServer()
	}

	const callers = 12
	results := make(chan map[string]any, callers)
	errs := make(chan error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			state, err := app.GetState()
			results <- state
			errs <- err
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("GetState error: %v", err)
		}
	}
	count := 0
	for state := range results {
		count++
		if _, ok := state["instances"]; !ok {
			t.Fatalf("state missing instances: %v", state)
		}
	}
	if count != callers || initCount.Load() != 1 {
		t.Fatalf("results=%d initCount=%d", count, initCount.Load())
	}
}

func TestBinaryVersionUsesCacheWithoutBlocking(t *testing.T) {
	app := newIsolatedApp(t)
	app.mu.Lock()
	app.binaryVersionCache = "9.9.9"
	app.mu.Unlock()
	start := time.Now()
	state, err := app.GetState()
	if err != nil {
		t.Fatal(err)
	}
	if state["binaryVersion"] != "9.9.9" {
		t.Fatalf("binaryVersion = %v, want cached 9.9.9", state["binaryVersion"])
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("GetState blocked on binary version lookup")
	}
}

func TestMCPInfoReportsActualPortAndSaveSettingsAppliesOnce(t *testing.T) {
	app := newIsolatedApp(t)
	app.store.UpdateSettings(map[string]any{"mcpEnabled": true, "mcpPort": 19991, "mcpToken": strings.Repeat("a", 32)})
	srv := mcp.NewServer(mcp.Deps{
		Name:    "test",
		Version: "0",
		GetSecurity: func() mcp.Security {
			s := app.store.Settings()
			return mcp.Security{Token: s.MCPToken, AllowWrites: s.MCPAllowWrites}
		},
	})
	if err := srv.Start(0); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	app.mcp = srv

	info := app.mcpInfo()
	if info["port"] != srv.Port() || info["port"] == 19991 {
		t.Fatalf("mcpInfo port = %v, want actual port %d", info["port"], srv.Port())
	}

	calls := 0
	app.applyMCPHook = func() { calls++ }
	if _, err := app.SaveSettings(map[string]any{"mcpEnabled": true, "mcpPort": 19992, "mcpAllowWrites": true}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("SaveSettings with 3 MCP changes called applyMCP %d times, want 1", calls)
	}
}

func TestShouldStartHidden(t *testing.T) {
	cases := []struct {
		args              []string
		startMin, atLogin bool
		want              bool
	}{
		{[]string{"VPNHub.exe", "--hidden"}, false, false, true},
		{[]string{"VPNHub.exe", "--autostart"}, true, true, true},
		{[]string{"VPNHub.exe", "--autostart"}, true, false, false},
		{[]string{"VPNHub.exe", "--autostart"}, false, true, false},
		{[]string{"VPNHub.exe"}, true, true, false},
	}
	for _, tc := range cases {
		if got := shouldStartHidden(tc.args, tc.startMin, tc.atLogin); got != tc.want {
			t.Errorf("shouldStartHidden(%v, %v, %v) = %v, want %v", tc.args, tc.startMin, tc.atLogin, got, tc.want)
		}
	}
}

func TestLoginItemCommandAndMigration(t *testing.T) {
	cmd := loginItemCommand(`C:\Program Files\VPN Hub\VPNHub.exe`)
	if strings.Contains(cmd, `\\`) || !strings.Contains(cmd, `"C:\Program Files\VPN Hub\VPNHub.exe" --hidden --autostart`) {
		t.Fatalf("loginItemCommand produced wrong quoting: %q", cmd)
	}
	if !loginItemAllowed(`C:\Users\a\AppData\Local\Programs\VPN Hub\VPNHub.exe`, "", "windows") {
		t.Fatal("installed exe should be allowed to write login item")
	}
	if loginItemAllowed(`C:\Users\a\AppData\Local\Temp\go-build123\VPNHub.exe`, "", "windows") {
		t.Fatal("go test / wails dev temp exe must not write login item")
	}
	if !loginItemAllowed(`C:\dev\VPNHub.exe`, "1", "windows") {
		t.Fatal("VPN_HUB_ENABLE_LOGIN_ITEM must override dev guard")
	}
	if loginItemAllowed(`C:\VPNHub.exe`, "1", "linux") {
		t.Fatal("non-Windows must not write login item")
	}

	type writeCall struct {
		name    string
		command string
		enabled bool
	}
	var writes []writeCall
	err := applyLoginItemWith(`C:\Apps\VPNHub.exe`, "", "windows", func(name, command string, enabled bool) error {
		writes = append(writes, writeCall{name, command, enabled})
		return nil
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	foundLegacyDelete, foundNewWrite := false, false
	for _, w := range writes {
		if w.name == "cn.zhaojiale.vpnhub" && !w.enabled {
			foundLegacyDelete = true
		}
		if w.name == "VPN Hub" && w.enabled && strings.Contains(w.command, `--hidden --autostart`) {
			foundNewWrite = true
		}
	}
	if !foundLegacyDelete || !foundNewWrite {
		t.Fatalf("login item migration writes = %+v", writes)
	}
}

func TestBeforeCloseKeepsRunningInTrayUnlessQuitting(t *testing.T) {
	origGOOS := runtimeGOOS
	runtimeGOOS = "windows"
	defer func() { runtimeGOOS = origGOOS }()

	app := newIsolatedApp(t)
	hidden := 0
	app.hideWindowFn = func() { hidden++ }

	app.store.UpdateSettings(map[string]any{"closeToTray": false})
	if !app.shouldHideOnClose() {
		t.Fatal("close should keep app running (hide to tray) when closeToTray=false")
	}
	if prevented := app.beforeClose(app.getCtx()); !prevented || hidden != 1 {
		t.Fatalf("beforeClose returned %v, hide calls %d", prevented, hidden)
	}

	app.mu.Lock()
	app.quitting = true
	app.mu.Unlock()
	if prevented := app.beforeClose(app.getCtx()); prevented {
		t.Fatal("beforeClose must not prevent close while quitting")
	}
}

func TestBeforeCloseDarwinNeverBlocksAppQuit(t *testing.T) {
	origGOOS := runtimeGOOS
	runtimeGOOS = "darwin"
	defer func() { runtimeGOOS = origGOOS }()

	app := newIsolatedApp(t)
	hidden := 0
	app.hideWindowFn = func() { hidden++ }

	// On macOS HideWindowOnClose handles window-close natively; beforeClose is
	// only invoked for menu Quit / Cmd+Q / Dock Quit and must allow termination.
	if prevented := app.beforeClose(nil); prevented {
		t.Fatal("beforeClose must not block macOS app-level Quit")
	}
	if hidden != 0 {
		t.Fatalf("darwin app quit should not hide window first, hidden=%d", hidden)
	}
	if !app.isQuitting() {
		t.Fatal("darwin beforeClose must mark app quitting for shutdown")
	}
}

type fakeResourceManager struct {
	mu             sync.Mutex
	states         map[string]map[string]any
	refreshResults map[string]error
	refreshCalls   map[string]int
	restartCalls   map[string]int
	retryNowCalls  []string
	retryNowResult bool
	blockCh        chan struct{}
	calledCh       chan string
}

func (f *fakeResourceManager) RuntimeOf(id string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.states[id]
}

func (f *fakeResourceManager) RefreshResources(id string, silent bool) (map[string]any, error) {
	f.mu.Lock()
	f.refreshCalls[id]++
	err := f.refreshResults[id]
	block := f.blockCh
	f.mu.Unlock()
	if f.calledCh != nil {
		select {
		case f.calledCh <- id:
		default:
		}
	}
	if block != nil {
		<-block
	}
	return map[string]any{}, err
}

func (f *fakeResourceManager) Restart(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restartCalls[id]++
	return nil
}

func (f *fakeResourceManager) LogLine(id, line string) {}

func (f *fakeResourceManager) RetryNow(reason string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.retryNowCalls = append(f.retryNowCalls, reason)
	return f.retryNowResult
}

func TestAutoRefreshResourcesSessionInvalidAndRetry(t *testing.T) {
	app := newIsolatedApp(t)
	app.store.SaveInstance(map[string]any{
		"name": "ec1", "protocol": "easyconnect", "username": "u1",
		"server": "10.0.0.1", "serverPort": 443, "socksPort": 12101, "httpPort": 19101,
	})
	app.store.SaveInstance(map[string]any{
		"name": "ec2", "protocol": "easyconnect", "username": "u2",
		"server": "10.0.0.2", "serverPort": 443, "socksPort": 12102, "httpPort": 19102,
	})
	instances := app.store.Instances()
	app.refreshRetryDelay = 10 * time.Millisecond

	fm := &fakeResourceManager{
		states: map[string]map[string]any{},
		refreshResults: map[string]error{
			instances[0].ID: prelogin.NewAuthError("SESSION_INVALID", "expired", ""),
			instances[1].ID: errors.New("network timeout"),
		},
		refreshCalls: map[string]int{},
		restartCalls: map[string]int{},
		calledCh:     make(chan string, 16),
	}
	for _, inst := range instances {
		fm.states[inst.ID] = map[string]any{"status": "running", "hasSession": true}
	}

	app.autoRefreshResourcesWith(fm, "定时")
	if fm.restartCalls[instances[0].ID] != 1 {
		t.Fatalf("SESSION_INVALID should restart instance, restart calls = %v", fm.restartCalls)
	}
	if fm.restartCalls[instances[1].ID] != 0 {
		t.Fatalf("ordinary refresh error must not restart instance: %v", fm.restartCalls)
	}

	// Ordinary failure retries up to 2 more times (3 calls total).
	deadline := time.After(2 * time.Second)
	for {
		fm.mu.Lock()
		calls := fm.refreshCalls[instances[1].ID]
		fm.mu.Unlock()
		if calls >= 3 {
			break
		}
		select {
		case <-fm.calledCh:
		case <-deadline:
			t.Fatalf("expected 3 refresh attempts after retries, got %d", calls)
		}
	}

	// Re-entrancy guard: a concurrent run is skipped while one is in flight.
	fm2 := &fakeResourceManager{
		states:         map[string]map[string]any{instances[0].ID: {"status": "running", "hasSession": true}},
		refreshResults: map[string]error{},
		refreshCalls:   map[string]int{},
		restartCalls:   map[string]int{},
		blockCh:        make(chan struct{}),
		calledCh:       make(chan string, 4),
	}
	fm2.states[instances[0].ID]["status"] = "running"
	app2 := newIsolatedApp(t)
	app2.store = app.store
	// Only instance[0] has hasSession true; mark others not running in states.
	fm2.states[instances[1].ID] = map[string]any{"status": "stopped"}
	done := make(chan struct{})
	go func() {
		app2.autoRefreshResourcesWith(fm2, "并发1")
		close(done)
	}()
	<-fm2.calledCh
	app2.autoRefreshResourcesWith(fm2, "并发2")
	close(fm2.blockCh)
	<-done
	fm2.mu.Lock()
	calls := fm2.refreshCalls[instances[0].ID]
	fm2.mu.Unlock()
	if calls != 1 {
		t.Fatalf("re-entrant autoRefreshResources ran concurrently, calls = %d, want 1", calls)
	}
}

func TestOnNetworkRestoredCallsRetryNowAndRefresh(t *testing.T) {
	app := newIsolatedApp(t)
	inst, err := app.store.SaveInstance(map[string]any{
		"name": "ec1", "protocol": "easyconnect", "username": "u1",
		"server": "10.0.0.1", "serverPort": 443, "socksPort": 12103, "httpPort": 19103,
	})
	if err != nil {
		t.Fatal(err)
	}
	fm := &fakeResourceManager{
		states:         map[string]map[string]any{inst.ID: {"status": "running", "hasSession": true}},
		refreshResults: map[string]error{},
		refreshCalls:   map[string]int{},
		restartCalls:   map[string]int{},
		retryNowResult: true,
	}
	app.onNetworkRestoredWith(fm, "网络已恢复")
	if !reflect.DeepEqual(fm.retryNowCalls, []string{"网络已恢复"}) {
		t.Fatalf("RetryNow calls = %v", fm.retryNowCalls)
	}
	if fm.refreshCalls[inst.ID] != 1 {
		t.Fatalf("RefreshResources calls = %d, want 1", fm.refreshCalls[inst.ID])
	}

	app.mu.Lock()
	app.quitting = true
	app.mu.Unlock()
	app.onNetworkRestoredWith(fm, "网络已恢复")
	if len(fm.retryNowCalls) != 1 {
		t.Fatal("RetryNow must not run while quitting")
	}
}

type fakeTrayItem struct {
	title    string
	checked  bool
	hidden   bool
	tooltip  string
	disabled bool
}

func (f *fakeTrayItem) SetTitle(s string)   { f.title = s }
func (f *fakeTrayItem) SetTooltip(s string) { f.tooltip = s }
func (f *fakeTrayItem) Check()              { f.checked = true }
func (f *fakeTrayItem) Uncheck()            { f.checked = false }
func (f *fakeTrayItem) Show()               { f.hidden = false }
func (f *fakeTrayItem) Hide()               { f.hidden = true }
func (f *fakeTrayItem) Disable()            { f.disabled = true }

func TestTrayIconEmbeddedAndMenuSync(t *testing.T) {
	t.Chdir(t.TempDir())
	icon := loadTrayIcon()
	if len(icon) < 4 || icon[0] != 0 || icon[1] != 0 || icon[2] != 1 || icon[3] != 0 {
		t.Fatalf("loadTrayIcon must return embedded ICO bytes, got %d bytes", len(icon))
	}

	tr := &tray{app: NewApp(), items: map[string]trayMenuItem{}}
	tr.statusItem = &fakeTrayItem{}
	tr.newItem = func(title, tooltip string, onClick func()) trayMenuItem {
		return &fakeTrayItem{title: title, tooltip: tooltip}
	}
	instances := []config.Instance{{ID: "a", Name: "网关A"}, {ID: "b", Name: "网关B"}}
	statusOf := func(id string) string {
		if id == "a" {
			return "running"
		}
		return "stopped"
	}
	tr.syncInstances(instances, statusOf)
	if tr.statusItem.(*fakeTrayItem).title != "VPN Hub · 1 个已连接" {
		t.Fatalf("status item title = %q", tr.statusItem.(*fakeTrayItem).title)
	}
	itemA := tr.items["a"].(*fakeTrayItem)
	if itemA.title != "网关A（已连接）" || !itemA.checked {
		t.Fatalf("item A = %+v", itemA)
	}
	itemB := tr.items["b"].(*fakeTrayItem)
	if itemB.title != "网关B（未连接）" || itemB.checked {
		t.Fatalf("item B = %+v", itemB)
	}

	tr.syncInstances(instances[1:], statusOf)
	if !itemA.hidden || tr.items["a"] != nil {
		t.Fatalf("removed instance item must be hidden and dropped from map: %+v", itemA)
	}

	tr.syncInstances(instances, statusOf)
	if tr.items["a"] == nil {
		t.Fatal("re-added instance must get a fresh menu item")
	}
}

func TestStoppedInstanceCancelsPendingAuthPrompt(t *testing.T) {
	app := newIsolatedApp(t)
	errCh := make(chan error, 1)
	app.pendingAuth["c1"] = &authChallenge{
		instanceID: "stopped-inst",
		payload:    map[string]any{"id": "c1"},
		reject:     func(err error) { errCh <- err },
	}
	app.pendingAuth["c2"] = &authChallenge{
		instanceID: "active-inst",
		payload:    map[string]any{"id": "c2"},
		reject:     func(error) { t.Error("active instance challenge must not be rejected") },
	}
	app.instanceStatesFn = func() map[string]any {
		return map[string]any{
			"stopped-inst": map[string]any{"status": "stopped"},
			"active-inst":  map[string]any{"status": "auth"},
		}
	}

	app.cancelInactiveAuthChallenges()
	select {
	case err := <-errCh:
		var authErr *prelogin.AuthError
		if !errors.As(err, &authErr) || authErr.Code != "AUTH_CANCELLED" {
			t.Fatalf("stopped instance auth error = %v, want AUTH_CANCELLED", err)
		}
	case <-time.After(time.Second):
		t.Fatal("pending prompt of stopped instance was not cancelled")
	}
	if _, ok := app.pendingAuth["c2"]; !ok {
		t.Fatal("active instance challenge should remain pending")
	}
}

func TestTrayIconFramesAreFullAndNonUniform(t *testing.T) {
	ico := loadTrayIcon()
	if len(ico) < 6 || binary.LittleEndian.Uint16(ico[0:2]) != 0 || binary.LittleEndian.Uint16(ico[2:4]) != 1 {
		t.Fatal("tray icon is not a valid ICO header")
	}
	count := int(binary.LittleEndian.Uint16(ico[4:6]))
	sizes := map[int]bool{}
	for i := 0; i < count; i++ {
		off := 6 + i*16
		w := int(ico[off])
		if w == 0 {
			w = 256
		}
		sizes[w] = true
		bytesInRes := int(binary.LittleEndian.Uint32(ico[off+8 : off+12]))
		imgOff := int(binary.LittleEndian.Uint32(ico[off+12 : off+16]))
		if imgOff+bytesInRes > len(ico) {
			t.Fatalf("frame %d (%dx%d) exceeds ICO bounds", i, w, w)
		}
		frame := ico[imgOff : imgOff+bytesInRes]
		maskRowBytes := (w + 31) / 32 * 4
		minDIB := 40 + w*w*4 + maskRowBytes*w
		if bytesInRes < minDIB {
			t.Errorf("frame %dx%d has %d bytes, expected uncompressed DIB >= %d bytes (tiny/blank frame?)", w, w, bytesInRes, minDIB)
			continue
		}
		pixels := frame[40 : 40+w*w*4]
		nonZeroAlpha := 0
		nonWhite := 0
		for p := 0; p+4 <= len(pixels); p += 4 {
			if pixels[p+3] > 0 {
				nonZeroAlpha++
				if pixels[p] < 240 || pixels[p+1] < 240 || pixels[p+2] < 240 {
					nonWhite++
				}
			}
		}
		total := w * w
		if nonZeroAlpha < total/20 || nonWhite < nonZeroAlpha/20 {
			t.Errorf("frame %dx%d looks blank/transparent (nonZeroAlpha=%d, nonWhite=%d, total=%d)", w, w, nonZeroAlpha, nonWhite, total)
		}
	}
	for _, required := range []int{16, 32, 48, 64, 256} {
		if !sizes[required] {
			t.Errorf("missing required icon size %d", required)
		}
	}
}
