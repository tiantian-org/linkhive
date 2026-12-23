package sysproxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// fakeRegistry is an in-memory Registry used by the tests. It never touches
// the real Windows registry.
type fakeRegistry struct {
	mu     sync.Mutex
	values map[string]string
	types  map[string]string
}

// newFakeRegistry creates an empty in-memory registry.
func newFakeRegistry() *fakeRegistry {
	return &fakeRegistry{
		values: map[string]string{},
		types:  map[string]string{},
	}
}

// Get returns the stored value.
func (f *fakeRegistry) Get(name string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	value, ok := f.values[name]
	return value, ok, nil
}

// Set stores the value and its type.
func (f *fakeRegistry) Set(name, value, valueType string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.values[name] = value
	f.types[name] = valueType
	return nil
}

// Delete removes the value.
func (f *fakeRegistry) Delete(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.values, name)
	delete(f.types, name)
	return nil
}

// set stores a value without going through the public setter.
func (f *fakeRegistry) set(name, value, valueType string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.values[name] = value
	f.types[name] = valueType
}

// value returns the stored value and whether it exists.
func (f *fakeRegistry) value(name string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	value, ok := f.values[name]
	return value, ok
}

const testPACURL = "http://127.0.0.1:18091/routes.pac?v=3"

// newTestProxy creates a system proxy on top of a fake registry and disables
// the WinINet notification so that the tests never touch the real system.
func newTestProxy(t *testing.T, reg Registry) (SystemProxy, *systemProxy) {
	t.Helper()
	proxy, err := NewSystemProxy(t.TempDir(), reg)
	if err != nil {
		t.Fatalf("NewSystemProxy() error = %v", err)
	}
	impl, ok := proxy.(*systemProxy)
	if !ok {
		t.Fatalf("NewSystemProxy() returned %T, want *systemProxy", proxy)
	}
	impl.notify = func() {}
	return proxy, impl
}

func TestEnablePlanInstallsPACBeforeSwitchingTheProxyOn(t *testing.T) {
	current := CurrentState{"ProxyEnable": strPtr("0"), "ProxyServer": strPtr("127.0.0.1:7897")}
	ops := EnablePlan(testPACURL, current)
	if len(ops) != 2 {
		t.Fatalf("EnablePlan() returned %d ops, want 2: %+v", len(ops), ops)
	}
	if ops[0] != (Op{Name: "AutoConfigURL", Value: testPACURL, ValueType: "REG_SZ"}) {
		t.Errorf("ops[0] = %+v", ops[0])
	}
	if ops[1] != (Op{Name: "ProxyEnable", Value: "1", ValueType: "REG_DWORD"}) {
		t.Errorf("ops[1] = %+v", ops[1])
	}
}

func TestEnablePlanKeepsAnEnabledProxy(t *testing.T) {
	ops := EnablePlan(testPACURL, CurrentState{"ProxyEnable": strPtr("1")})
	if len(ops) != 1 {
		t.Fatalf("EnablePlan() returned %d ops, want 1: %+v", len(ops), ops)
	}
	if ops[0] != (Op{Name: "AutoConfigURL", Value: testPACURL, ValueType: "REG_SZ"}) {
		t.Errorf("ops[0] = %+v", ops[0])
	}
}

func TestEnablePlanTreatsAMissingProxyEnableAsDisabled(t *testing.T) {
	ops := EnablePlan(testPACURL, CurrentState{})
	if len(ops) != 2 {
		t.Fatalf("EnablePlan() returned %d ops, want 2: %+v", len(ops), ops)
	}
	if ops[1].Name != "ProxyEnable" || ops[1].ValueType != "REG_DWORD" {
		t.Errorf("ops[1] = %+v", ops[1])
	}
}

func TestWatchdogPausesWithCooldownThenResumes(t *testing.T) {
	state := InitialWatchState()
	start := int64(1_000_000)
	now := start
	changed := map[string]any{"active": true, "changed": true, "foreign": false, "staticProxy": ""}

	decision := WatchDecision(state, map[string]any{
		"active": true, "changed": true, "foreign": true, "staticProxy": "",
	}, WatchOptions{Protect: true, Now: now})
	if decision.Action != "notify-foreign" {
		t.Fatalf("action = %q, want notify-foreign", decision.Action)
	}
	state = decision.State

	decision = WatchDecision(state, map[string]any{
		"active": true, "changed": true, "foreign": true, "staticProxy": "",
	}, WatchOptions{Protect: true, Now: now + 15000})
	if decision.Action != "fix" {
		t.Fatalf("action = %q, want fix", decision.Action)
	}
	state = decision.State

	for i := 0; i < 4; i++ {
		tick := WatchDecision(state, changed, WatchOptions{Protect: true, Now: now})
		if tick.Action != "none" {
			t.Fatalf("tick action = %q, want none", tick.Action)
		}
		fix := WatchDecision(tick.State, changed, WatchOptions{Protect: true, Now: now + 1})
		if fix.Action != "fix" {
			t.Fatalf("fix action = %q, want fix", fix.Action)
		}
		state = fix.State
		now += 1000
	}

	first := WatchDecision(state, changed, WatchOptions{Protect: true, Now: now})
	decision = WatchDecision(first.State, changed, WatchOptions{Protect: true, Now: now + 1})
	if decision.Action != "pause" {
		t.Fatalf("action = %q, want pause", decision.Action)
	}
	if decision.CooldownMs != 5*60*1000 {
		t.Errorf("cooldownMs = %d, want %d", decision.CooldownMs, 5*60*1000)
	}
	if decision.State.PausedUntil != now+1+5*60*1000 {
		t.Errorf("pausedUntil = %d, want %d", decision.State.PausedUntil, now+1+5*60*1000)
	}
	if decision.State.PauseRound != 1 {
		t.Errorf("pauseRound = %d, want 1", decision.State.PauseRound)
	}

	during := WatchDecision(decision.State, changed, WatchOptions{Protect: true, Now: now + 5000})
	if during.Action != "none" {
		t.Fatalf("during action = %q, want none", during.Action)
	}

	afterExpiry := decision.State.PausedUntil + 1
	t1 := WatchDecision(during.State, changed, WatchOptions{Protect: true, Now: afterExpiry})
	if t1.Action != "none" {
		t.Fatalf("t1 action = %q, want none", t1.Action)
	}
	t2 := WatchDecision(t1.State, changed, WatchOptions{Protect: true, Now: afterExpiry + 1})
	if t2.Action != "fix" {
		t.Fatalf("t2 action = %q, want fix", t2.Action)
	}

	expiredStable := WatchDecision(
		WatchState{PausedUntil: now + 1000, PauseRound: 2},
		map[string]any{"active": true, "changed": false},
		WatchOptions{Protect: true, Now: now + 2000},
	)
	if !expiredStable.State.Equal(InitialWatchState()) {
		t.Errorf("expiredStable state = %+v, want %+v", expiredStable.State, InitialWatchState())
	}
}

func TestWatchdogRespectsProtectOffAndIgnoresInactiveState(t *testing.T) {
	state := InitialWatchState()
	changed := map[string]any{"active": true, "changed": true, "foreign": false, "staticProxy": ""}
	for i := 0; i < 5; i++ {
		state = WatchDecision(state, changed, WatchOptions{Protect: false, Now: int64(1000 + i)}).State
	}
	if state.Fixes != 0 {
		t.Errorf("fixes = %d, want 0", state.Fixes)
	}
	inactive := WatchDecision(
		WatchState{Changed: 2},
		map[string]any{"active": false},
		WatchOptions{Protect: true, Now: 1000},
	)
	if inactive.Action != "none" {
		t.Errorf("action = %q, want none", inactive.Action)
	}
	if !inactive.State.Equal(InitialWatchState()) {
		t.Errorf("state = %+v, want %+v", inactive.State, InitialWatchState())
	}
}

func TestEnableBacksUpTheOriginalValues(t *testing.T) {
	reg := newFakeRegistry()
	reg.set("ProxyEnable", "0", "REG_DWORD")
	reg.set("ProxyServer", "127.0.0.1:7897", "REG_SZ")
	proxy, impl := newTestProxy(t, reg)

	result, err := proxy.Enable(testPACURL)
	if err != nil {
		t.Fatalf("Enable() error = %v", err)
	}
	if result["previous"] != "" {
		t.Errorf("previous = %v, want empty string", result["previous"])
	}
	if result["foreign"] != false {
		t.Errorf("foreign = %v, want false", result["foreign"])
	}
	if value, ok := reg.value("AutoConfigURL"); !ok || value != testPACURL {
		t.Errorf("AutoConfigURL = %q (exists %v), want %q", value, ok, testPACURL)
	}
	if value, ok := reg.value("ProxyEnable"); !ok || value != "1" {
		t.Errorf("ProxyEnable = %q (exists %v), want 1", value, ok)
	}
	if reg.types["ProxyEnable"] != "REG_DWORD" {
		t.Errorf("ProxyEnable type = %q, want REG_DWORD", reg.types["ProxyEnable"])
	}

	backup, ok := proxy.ReadBackup()
	if !ok {
		t.Fatal("ReadBackup() reported no backup")
	}
	if backup.Ours != testPACURL {
		t.Errorf("backup.Ours = %q, want %q", backup.Ours, testPACURL)
	}
	if len(backup.OursHistory) != 1 || backup.OursHistory[0] != testPACURL {
		t.Errorf("backup.OursHistory = %v", backup.OursHistory)
	}
	if backup.Original["ProxyServer"] == nil || *backup.Original["ProxyServer"] != "127.0.0.1:7897" {
		t.Errorf("backup.Original[ProxyServer] = %v", backup.Original["ProxyServer"])
	}
	if backup.Original["AutoConfigURL"] != nil {
		t.Errorf("backup.Original[AutoConfigURL] = %v, want nil", backup.Original["AutoConfigURL"])
	}
	if impl.BackupPath() != filepath.Join(impl.dir, "proxy-backup.json") {
		t.Errorf("BackupPath() = %q", impl.BackupPath())
	}
}

func TestBackupDocumentKeepsTheElectronJSONLayout(t *testing.T) {
	reg := newFakeRegistry()
	reg.set("ProxyEnable", "0", "REG_DWORD")
	reg.set("ProxyServer", "127.0.0.1:7897", "REG_SZ")
	proxy, impl := newTestProxy(t, reg)

	if _, err := proxy.Enable(testPACURL); err != nil {
		t.Fatalf("Enable() error = %v", err)
	}
	raw, err := os.ReadFile(impl.BackupPath())
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	got := regexp.MustCompile(`"createdAt": "[^"]*"`).ReplaceAllString(string(raw), `"createdAt": "<ISO>"`)
	want := `{
  "createdAt": "<ISO>",
  "original": {
    "AutoConfigURL": null,
    "ProxyEnable": "0",
    "ProxyServer": "127.0.0.1:7897",
    "ProxyOverride": null
  },
  "ours": "http://127.0.0.1:18091/routes.pac?v=3",
  "oursHistory": [
    "http://127.0.0.1:18091/routes.pac?v=3"
  ]
}`
	if got != want {
		t.Errorf("proxy-backup.json =\n%s\nwant\n%s", got, want)
	}
}

func TestRestoreKeepsAForeignProxyAndDropsTheBackup(t *testing.T) {
	reg := newFakeRegistry()
	proxy, impl := newTestProxy(t, reg)
	if _, err := proxy.Enable(testPACURL); err != nil {
		t.Fatalf("Enable() error = %v", err)
	}

	// Another program (Clash) replaced the PAC address.
	if err := reg.Set("AutoConfigURL", "http://127.0.0.1:7897", "REG_SZ"); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	result, err := proxy.Restore([]string{"http://127.0.0.1:18091/"})
	if err != nil {
		t.Fatalf("Restore() error = %v", err)
	}
	if result["restored"] != false {
		t.Errorf("restored = %v, want false", result["restored"])
	}
	if result["skipped"] != true {
		t.Errorf("skipped = %v, want true", result["skipped"])
	}
	if result["foreign"] != "http://127.0.0.1:7897" {
		t.Errorf("foreign = %v", result["foreign"])
	}
	if value, _ := reg.value("AutoConfigURL"); value != "http://127.0.0.1:7897" {
		t.Errorf("AutoConfigURL = %q, want the foreign value untouched", value)
	}
	if _, err := os.Stat(impl.BackupPath()); !os.IsNotExist(err) {
		t.Errorf("backup file still exists, stat error = %v", err)
	}
}

func TestRestoreBringsTheOriginalValuesBack(t *testing.T) {
	reg := newFakeRegistry()
	reg.set("ProxyEnable", "0", "REG_DWORD")
	reg.set("ProxyServer", "127.0.0.1:7897", "REG_SZ")
	proxy, impl := newTestProxy(t, reg)
	if _, err := proxy.Enable(testPACURL); err != nil {
		t.Fatalf("Enable() error = %v", err)
	}

	result, err := proxy.Restore([]string{"http://127.0.0.1:18091/"})
	if err != nil {
		t.Fatalf("Restore() error = %v", err)
	}
	if result["restored"] != true {
		t.Errorf("restored = %v, want true", result["restored"])
	}
	if _, ok := reg.value("AutoConfigURL"); ok {
		t.Error("AutoConfigURL was not deleted")
	}
	if value, _ := reg.value("ProxyEnable"); value != "0" {
		t.Errorf("ProxyEnable = %q, want 0", value)
	}
	if value, _ := reg.value("ProxyServer"); value != "127.0.0.1:7897" {
		t.Errorf("ProxyServer = %q, want 127.0.0.1:7897", value)
	}
	if _, err := os.Stat(impl.BackupPath()); !os.IsNotExist(err) {
		t.Errorf("backup file still exists, stat error = %v", err)
	}
}

func TestRestoreWithoutBackupDeletesAnOwnProxy(t *testing.T) {
	reg := newFakeRegistry()
	if err := reg.Set("AutoConfigURL", testPACURL, "REG_SZ"); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	proxy, _ := newTestProxy(t, reg)

	result, err := proxy.Restore([]string{"http://127.0.0.1:18091/"})
	if err != nil {
		t.Fatalf("Restore() error = %v", err)
	}
	if result["restored"] != true || result["deleted"] != true {
		t.Errorf("result = %v, want restored and deleted", result)
	}
	if _, ok := reg.value("AutoConfigURL"); ok {
		t.Error("AutoConfigURL was not deleted")
	}
}

func TestRestoreWithoutBackupKeepsAForeignProxy(t *testing.T) {
	reg := newFakeRegistry()
	if err := reg.Set("AutoConfigURL", "http://example.com/proxy.pac", "REG_SZ"); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	proxy, _ := newTestProxy(t, reg)

	result, err := proxy.Restore([]string{"http://127.0.0.1:18091/"})
	if err != nil {
		t.Fatalf("Restore() error = %v", err)
	}
	if result["restored"] != false {
		t.Errorf("restored = %v, want false", result["restored"])
	}
	if result["reason"] != "没有备份" {
		t.Errorf("reason = %v, want 没有备份", result["reason"])
	}
	if value, _ := reg.value("AutoConfigURL"); value != "http://example.com/proxy.pac" {
		t.Errorf("AutoConfigURL = %q, want the foreign value untouched", value)
	}
}

func TestUpdateURLRequiresABackup(t *testing.T) {
	reg := newFakeRegistry()
	proxy, _ := newTestProxy(t, reg)

	updated, err := proxy.UpdateURL(testPACURL)
	if err != nil {
		t.Fatalf("UpdateURL() error = %v", err)
	}
	if updated {
		t.Error("UpdateURL() returned true without a backup")
	}
	if _, ok := reg.value("AutoConfigURL"); ok {
		t.Error("AutoConfigURL was written without a backup")
	}
}

func TestUpdateURLKeepsTheHistoryUniqueAndBounded(t *testing.T) {
	reg := newFakeRegistry()
	proxy, _ := newTestProxy(t, reg)
	if _, err := proxy.Enable("http://127.0.0.1:1/routes.pac?v=0"); err != nil {
		t.Fatalf("Enable() error = %v", err)
	}
	updated, err := proxy.UpdateURL("http://127.0.0.1:2/routes.pac?v=1")
	if err != nil {
		t.Fatalf("UpdateURL() error = %v", err)
	}
	if !updated {
		t.Fatal("UpdateURL() returned false")
	}
	backup, ok := proxy.ReadBackup()
	if !ok {
		t.Fatal("ReadBackup() reported no backup")
	}
	if len(backup.OursHistory) != 2 {
		t.Errorf("oursHistory = %v, want two entries", backup.OursHistory)
	}
	if _, err := proxy.UpdateURL("http://127.0.0.1:2/routes.pac?v=1"); err != nil {
		t.Fatalf("UpdateURL() error = %v", err)
	}
	backup, _ = proxy.ReadBackup()
	if len(backup.OursHistory) != 2 {
		t.Errorf("oursHistory = %v, want two entries", backup.OursHistory)
	}
}

func TestStateReportsTheTakeover(t *testing.T) {
	reg := newFakeRegistry()
	proxy, _ := newTestProxy(t, reg)
	state, err := proxy.State()
	if err != nil {
		t.Fatalf("State() error = %v", err)
	}
	if state.BackupExists || state.Ours || state.Active {
		t.Errorf("state = %+v, want an untouched system", state)
	}
	if state.Original != nil {
		t.Errorf("original = %+v, want nil", state.Original)
	}
	if state.ProtectedURL != "" {
		t.Errorf("protectedUrl = %q, want empty", state.ProtectedURL)
	}

	if _, err := proxy.Enable(testPACURL); err != nil {
		t.Fatalf("Enable() error = %v", err)
	}
	state, err = proxy.State()
	if err != nil {
		t.Fatalf("State() error = %v", err)
	}
	if !state.Ours || !state.Active || !state.BackupExists {
		t.Errorf("state = %+v, want an active takeover", state)
	}
	if state.AutoConfigURL != testPACURL {
		t.Errorf("autoConfigUrl = %q", state.AutoConfigURL)
	}
	if state.ProxyEnable == nil || *state.ProxyEnable != "1" {
		t.Errorf("proxyEnable = %v, want 1", state.ProxyEnable)
	}
	if state.ProtectedURL != testPACURL {
		t.Errorf("protectedUrl = %q", state.ProtectedURL)
	}
}

func TestWatchdogCheckDetectsAForeignProxy(t *testing.T) {
	reg := newFakeRegistry()
	proxy, _ := newTestProxy(t, reg)
	if _, err := proxy.Enable(testPACURL); err != nil {
		t.Fatalf("Enable() error = %v", err)
	}
	check, err := proxy.WatchdogCheck()
	if err != nil {
		t.Fatalf("WatchdogCheck() error = %v", err)
	}
	if check["active"] != true || check["changed"] != false {
		t.Errorf("check = %v, want an unchanged takeover", check)
	}

	if err := reg.Set("AutoConfigURL", "http://127.0.0.1:7897", "REG_SZ"); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	if err := reg.Set("ProxyEnable", "1", "REG_DWORD"); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	if err := reg.Set("ProxyServer", "127.0.0.1:7897", "REG_SZ"); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	check, err = proxy.WatchdogCheck()
	if err != nil {
		t.Fatalf("WatchdogCheck() error = %v", err)
	}
	if check["changed"] != true {
		t.Errorf("check = %v, want changed", check)
	}
	if check["foreign"] != true {
		t.Errorf("foreign = %v, want true", check["foreign"])
	}
	if check["staticProxy"] != "127.0.0.1:7897" {
		t.Errorf("staticProxy = %v", check["staticProxy"])
	}
}

func TestWatchdogCheckWithoutBackup(t *testing.T) {
	reg := newFakeRegistry()
	proxy, _ := newTestProxy(t, reg)
	check, err := proxy.WatchdogCheck()
	if err != nil {
		t.Fatalf("WatchdogCheck() error = %v", err)
	}
	if check["active"] != false {
		t.Errorf("check = %v, want an inactive watchdog", check)
	}
}

func TestProxyStateJSONFieldNames(t *testing.T) {
	state := ProxyState{AutoConfigURL: testPACURL, ProxyEnable: strPtr("1")}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	for _, field := range []string{
		"\"autoConfigUrl\"", "\"proxyEnable\"", "\"proxyServer\"", "\"ours\"",
		"\"active\"", "\"backupExists\"", "\"original\"", "\"protectedUrl\"",
	} {
		if !strings.Contains(string(raw), field) {
			t.Errorf("proxy state JSON %s misses %s", raw, field)
		}
	}
}

// strPtr returns a pointer to a copy of value.
func strPtr(value string) *string {
	return &value
}
