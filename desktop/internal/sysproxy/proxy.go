package sysproxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tiantian-org/linkhive/desktop/internal/desktoputil"
)

// Names lists the Internet Settings values touched by the takeover. The order
// is identical to the NAMES array of the Electron implementation and decides
// the order of the values inside proxy-backup.json.
var Names = []string{"AutoConfigURL", "ProxyEnable", "ProxyServer", "ProxyOverride"}

// RegPath is the Windows Internet Settings registry path.
const RegPath = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// backupFileName is the name of the backup document stored in the data
// directory. The Clash coexistence watchdog of the renderer relies on it.
const backupFileName = "proxy-backup.json"

// ownPrefix is the prefix shared by every PAC URL served by this program.
const ownPrefix = "http://127.0.0.1:"

// Registry is the injectable access layer to the Internet Settings values.
// Tests replace it with an in-memory implementation.
type Registry interface {
	// Get returns the value of name, whether it exists and an error. A
	// REG_DWORD value is reported as a decimal string.
	Get(name string) (string, bool, error)
	// Set writes value under name. valueType is "REG_SZ" or "REG_DWORD".
	Set(name, value, valueType string) error
	// Delete removes name; a missing value is not an error.
	Delete(name string) error
}

// CurrentState holds the four Internet Settings values. A missing value is
// represented by a nil pointer.
type CurrentState map[string]*string

// MarshalJSON writes the values in the canonical NAMES order so that the
// generated proxy-backup.json stays byte compatible with the Electron one.
func (s CurrentState) MarshalJSON() ([]byte, error) {
	if s == nil {
		return []byte("null"), nil
	}
	var buffer bytes.Buffer
	buffer.WriteByte('{')
	first := true
	write := func(name string) error {
		value, ok := s[name]
		if !ok {
			value = nil
		}
		if !first {
			buffer.WriteByte(',')
		}
		first = false
		key, err := json.Marshal(name)
		if err != nil {
			return err
		}
		buffer.Write(key)
		buffer.WriteByte(':')
		if value == nil {
			buffer.WriteString("null")
			return nil
		}
		encoded, err := json.Marshal(*value)
		if err != nil {
			return err
		}
		buffer.Write(encoded)
		return nil
	}
	for _, name := range Names {
		if err := write(name); err != nil {
			return nil, err
		}
	}
	extra := make([]string, 0)
	for name := range s {
		if !isKnownName(name) {
			extra = append(extra, name)
		}
	}
	sort.Strings(extra)
	for _, name := range extra {
		if err := write(name); err != nil {
			return nil, err
		}
	}
	buffer.WriteByte('}')
	return buffer.Bytes(), nil
}

// BackupState is the layout of proxy-backup.json. The JSON names must not
// change, the coexistence watchdog parses them.
type BackupState struct {
	CreatedAt   string       `json:"createdAt"`
	Original    CurrentState `json:"original"`
	Ours        string       `json:"ours"`
	OursHistory []string     `json:"oursHistory"`
}

// ProxyState is the proxy snapshot handed to the renderer.
type ProxyState struct {
	AutoConfigURL string       `json:"autoConfigUrl"`
	ProxyEnable   *string      `json:"proxyEnable"`
	ProxyServer   string       `json:"proxyServer"`
	Ours          bool         `json:"ours"`
	Active        bool         `json:"active"`
	BackupExists  bool         `json:"backupExists"`
	Original      CurrentState `json:"original"`
	ProtectedURL  string       `json:"protectedUrl"`
}

// Op is a single registry write.
type Op struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	ValueType string `json:"type"`
}

// SystemProxy operates on the system proxy settings of the current user.
type SystemProxy interface {
	// Enable takes the system proxy over, writes the PAC address and backs
	// the previous values up.
	Enable(url string) (map[string]any, error)
	// UpdateURL only refreshes the PAC address, a backup must exist.
	UpdateURL(url string) (bool, error)
	// Restore brings the previous settings back. ownPrefixes lists the PAC
	// address prefixes owned by this program.
	Restore(ownPrefixes []string) (map[string]any, error)
	// State returns the current proxy snapshot.
	State() (ProxyState, error)
	// WatchdogCheck reports whether the system proxy was changed outside of
	// this program.
	WatchdogCheck() (map[string]any, error)
	// ReadBackup returns the stored backup, the second result is false when
	// there is none.
	ReadBackup() (*BackupState, bool)
	// BackupPath returns the path of proxy-backup.json.
	BackupPath() string
}

// NewSystemProxy creates the system proxy implementation. The backup document
// lives in dir. When registry is nil the real Windows registry is used; on
// other platforms an implementation that reports "not supported" is returned.
func NewSystemProxy(dir string, registry Registry) (SystemProxy, error) {
	return newSystemProxy(dir, registry)
}

// newSystemProxyWithRegistry builds the working implementation on top of the
// given registry access layer.
func newSystemProxyWithRegistry(dir string, reg Registry) (SystemProxy, error) {
	if dir == "" {
		return nil, errors.New("sysproxy: 数据目录不能为空")
	}
	if reg == nil {
		return nil, errors.New("sysproxy: 注册表访问层不能为空")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return &systemProxy{
		dir:    dir,
		file:   filepath.Join(dir, backupFileName),
		reg:    reg,
		notify: notifyProxyChanged,
	}, nil
}

// systemProxy is the real implementation shared by every platform.
type systemProxy struct {
	dir    string
	file   string
	reg    Registry
	notify func()
}

// BackupPath returns the path of proxy-backup.json.
func (p *systemProxy) BackupPath() string {
	return p.file
}

// ReadBackup reads proxy-backup.json. A missing or broken document is
// reported as "no backup", exactly like the Electron readJson fallback.
func (p *systemProxy) ReadBackup() (*BackupState, bool) {
	return readBackupFile(p.file)
}

// readBackupFile reads and decodes a backup document.
func readBackupFile(file string) (*BackupState, bool) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, false
	}
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return nil, false
	}
	var backup BackupState
	if err := json.Unmarshal(data, &backup); err != nil {
		return nil, false
	}
	return &backup, true
}

// writeBackupFile stores the backup document atomically.
func writeBackupFile(file string, backup *BackupState) error {
	return desktoputil.WriteJSONAtomic(file, backup)
}

// readCurrent reads the four Internet Settings values.
func (p *systemProxy) readCurrent() (CurrentState, error) {
	state := CurrentState{}
	for _, name := range Names {
		value, exists, err := p.reg.Get(name)
		if err != nil {
			return nil, err
		}
		if !exists {
			state[name] = nil
			continue
		}
		stored := value
		state[name] = &stored
	}
	return state, nil
}

// applyOps writes the planned registry changes. An empty value deletes the
// value, everything else is written with the requested type.
func (p *systemProxy) applyOps(ops []Op) error {
	for _, op := range ops {
		if op.Value == "" {
			if err := p.reg.Delete(op.Name); err != nil {
				return err
			}
			continue
		}
		if err := p.reg.Set(op.Name, op.Value, op.ValueType); err != nil {
			return err
		}
	}
	return nil
}

// Enable takes the system proxy over and stores a backup of the previous
// values.
func (p *systemProxy) Enable(url string) (map[string]any, error) {
	current, err := p.readCurrent()
	if err != nil {
		return nil, err
	}
	backup, ok := p.ReadBackup()
	if !ok {
		backup = &BackupState{
			CreatedAt:   nowISO(),
			Original:    current,
			Ours:        url,
			OursHistory: []string{url},
		}
	} else {
		backup.Ours = url
		backup.OursHistory = mergeHistory(backup.OursHistory, url)
	}
	if err := writeBackupFile(p.file, backup); err != nil {
		return nil, err
	}
	if err := p.applyOps(EnablePlan(url, current)); err != nil {
		return nil, err
	}
	p.notify()
	previous := currentString(current, "AutoConfigURL")
	return map[string]any{
		"previous": previous,
		"foreign":  previous != "" && !strings.HasPrefix(previous, ownPrefix),
	}, nil
}

// UpdateURL refreshes the PAC address of an existing takeover.
func (p *systemProxy) UpdateURL(url string) (bool, error) {
	backup, ok := p.ReadBackup()
	if !ok {
		return false, nil
	}
	backup.Ours = url
	backup.OursHistory = mergeHistory(backup.OursHistory, url)
	if err := writeBackupFile(p.file, backup); err != nil {
		return false, err
	}
	current, err := p.readCurrent()
	if err != nil {
		return false, err
	}
	if err := p.applyOps(EnablePlan(url, current)); err != nil {
		return false, err
	}
	p.notify()
	return true, nil
}

// Restore brings the previous settings back. When another program replaced the
// PAC address the backup is dropped without touching the registry.
func (p *systemProxy) Restore(ownPrefixes []string) (map[string]any, error) {
	current, err := p.readCurrent()
	if err != nil {
		return nil, err
	}
	currentURL := currentString(current, "AutoConfigURL")
	backup, ok := p.ReadBackup()
	if !ok {
		if isOwnURL(currentURL, ownPrefixes) {
			if err := p.reg.Delete("AutoConfigURL"); err != nil {
				return nil, err
			}
			p.notify()
			return map[string]any{"restored": true, "deleted": true}, nil
		}
		return map[string]any{"restored": false, "reason": "没有备份"}, nil
	}
	isOurs := currentURL == "" ||
		containsString(backup.OursHistory, currentURL) ||
		backup.Ours == currentURL ||
		isOwnURL(currentURL, ownPrefixes)
	if !isOurs {
		_ = os.Remove(p.file)
		return map[string]any{"restored": false, "skipped": true, "foreign": currentURL}, nil
	}
	original := backup.Original
	for _, name := range Names {
		value := currentString(original, name)
		staleOwnPAC := name == "AutoConfigURL" && isOwnURL(value, ownPrefixes)
		if staleOwnPAC || value == "" {
			if err := p.reg.Delete(name); err != nil {
				return nil, err
			}
			continue
		}
		valueType := "REG_SZ"
		if name == "ProxyEnable" {
			valueType = "REG_DWORD"
		}
		if err := p.reg.Set(name, value, valueType); err != nil {
			return nil, err
		}
	}
	p.notify()
	_ = os.Remove(p.file)
	return map[string]any{"restored": true, "original": original}, nil
}

// State returns the proxy snapshot for the renderer.
func (p *systemProxy) State() (ProxyState, error) {
	current, err := p.readCurrent()
	if err != nil {
		return ProxyState{}, err
	}
	backup, ok := p.ReadBackup()
	autoConfigURL := currentString(current, "AutoConfigURL")
	ours := autoConfigURL != "" && ok && containsString(backup.OursHistory, autoConfigURL)
	state := ProxyState{
		AutoConfigURL: autoConfigURL,
		ProxyEnable:   current["ProxyEnable"],
		ProxyServer:   currentString(current, "ProxyServer"),
		Ours:          ours,
		Active:        ours && currentString(current, "ProxyEnable") == "1",
		BackupExists:  ok,
	}
	if ok {
		state.Original = backup.Original
		state.ProtectedURL = backup.Ours
	}
	return state, nil
}

// WatchdogCheck reports whether the system proxy still points at our PAC
// address.
func (p *systemProxy) WatchdogCheck() (map[string]any, error) {
	backup, ok := p.ReadBackup()
	if !ok {
		return map[string]any{"active": false}, nil
	}
	current, err := p.readCurrent()
	if err != nil {
		return nil, err
	}
	currentURL := currentString(current, "AutoConfigURL")
	if currentURL == backup.Ours {
		return map[string]any{"active": true, "changed": false}, nil
	}
	staticProxy := ""
	if currentString(current, "ProxyEnable") == "1" {
		staticProxy = currentString(current, "ProxyServer")
	}
	return map[string]any{
		"active":      true,
		"changed":     true,
		"current":     currentURL,
		"foreign":     currentURL != "" && !containsString(backup.OursHistory, currentURL),
		"ours":        backup.Ours,
		"staticProxy": staticProxy,
	}, nil
}

// EnablePlan computes the registry writes needed to take the system proxy
// over. The PAC address is always written first, the switch is only touched
// when it is not enabled yet.
func EnablePlan(url string, current CurrentState) []Op {
	ops := []Op{{Name: "AutoConfigURL", Value: url, ValueType: "REG_SZ"}}
	if currentString(current, "ProxyEnable") != "1" {
		ops = append(ops, Op{Name: "ProxyEnable", Value: "1", ValueType: "REG_DWORD"})
	}
	return ops
}

// Watch constants of the watchdog, identical to the Electron ones.
const (
	WatchFixLimit       = 5
	WatchWindowMs       = 10 * 60 * 1000
	WatchCooldownBaseMs = 5 * 60 * 1000
	WatchCooldownMaxMs  = 30 * 60 * 1000
)

// WatchState is the internal state of the watchdog.
type WatchState struct {
	Changed         int   `json:"changed"`
	Fixes           int   `json:"fixes"`
	FirstFixAt      int64 `json:"firstFixAt"`
	ForeignNotified bool  `json:"foreignNotified"`
	PausedUntil     int64 `json:"pausedUntil"`
	PauseRound      int   `json:"pauseRound"`
}

// InitialWatchState returns the reset watchdog state.
func InitialWatchState() WatchState {
	return WatchState{}
}

// Equal reports whether two watchdog states are identical.
func (w WatchState) Equal(other WatchState) bool {
	return w == other
}

// WatchOptions carries the tunable parts of a watchdog run.
type WatchOptions struct {
	// Protect enables the automatic takeover again. It is always explicit,
	// callers must pass the user setting instead of relying on a default.
	Protect bool
	// Now is the current time in milliseconds. Zero means "use the clock".
	Now int64
}

// Decision is the outcome of one watchdog run.
type Decision struct {
	// Action is "none", "notify-foreign", "pause" or "fix".
	Action string
	// CooldownMs is set for the "pause" action.
	CooldownMs int64
	// State is the watchdog state after the run.
	State WatchState
}

// WatchDecision decides what the watchdog does after one check. It is a pure
// function so that it can be unit tested without touching the registry.
//
// The result type is called Decision because Go does not allow a function and
// a type to share a name.
func WatchDecision(state WatchState, check map[string]any, opts WatchOptions) Decision {
	now := opts.Now
	if now == 0 {
		now = time.Now().UnixMilli()
	}
	cur := state
	if !truthy(check["active"]) {
		return Decision{Action: "none", State: InitialWatchState()}
	}
	if cur.PausedUntil != 0 {
		if now < cur.PausedUntil {
			return Decision{Action: "none", State: cur}
		}
		if !truthy(check["changed"]) {
			return Decision{Action: "none", State: InitialWatchState()}
		}
		cur = InitialWatchState()
		cur.PauseRound = state.PauseRound
	}
	if !truthy(check["changed"]) {
		return Decision{Action: "none", State: InitialWatchState()}
	}
	cur.Changed++
	foreign := truthy(check["foreign"])
	staticProxy := false
	if value, ok := check["staticProxy"].(string); ok {
		staticProxy = value != ""
	}
	if (foreign || staticProxy) && !cur.ForeignNotified {
		cur.ForeignNotified = true
		return Decision{Action: "notify-foreign", State: cur}
	}
	if !opts.Protect || cur.Changed < 2 {
		return Decision{Action: "none", State: cur}
	}
	if cur.Fixes >= WatchFixLimit && now-cur.FirstFixAt < WatchWindowMs {
		round := cur.PauseRound + 1
		cooldown := int64(WatchCooldownBaseMs) * int64(round)
		if cooldown > WatchCooldownMaxMs {
			cooldown = WatchCooldownMaxMs
		}
		paused := InitialWatchState()
		paused.PauseRound = round
		paused.PausedUntil = now + cooldown
		return Decision{Action: "pause", CooldownMs: cooldown, State: paused}
	}
	fixes := cur.Fixes
	firstFixAt := cur.FirstFixAt
	if firstFixAt == 0 || now-firstFixAt >= WatchWindowMs {
		fixes = 0
		firstFixAt = now
	}
	cur.Changed = 0
	cur.Fixes = fixes + 1
	cur.FirstFixAt = firstFixAt
	return Decision{Action: "fix", State: cur}
}

// currentString returns the value of name or an empty string.
func currentString(state CurrentState, name string) string {
	value, ok := state[name]
	if !ok || value == nil {
		return ""
	}
	return *value
}

// isOwnURL reports whether url starts with one of the given prefixes.
func isOwnURL(url string, ownPrefixes []string) bool {
	if url == "" {
		return false
	}
	for _, prefix := range ownPrefixes {
		if prefix != "" && strings.HasPrefix(url, prefix) {
			return true
		}
	}
	return false
}

// mergeHistory appends url to the history, removes duplicates and keeps the
// last twenty entries.
func mergeHistory(history []string, url string) []string {
	seen := make(map[string]bool, len(history)+1)
	merged := make([]string, 0, len(history)+1)
	for _, item := range history {
		if seen[item] {
			continue
		}
		seen[item] = true
		merged = append(merged, item)
	}
	if !seen[url] {
		merged = append(merged, url)
	}
	if len(merged) > 20 {
		merged = merged[len(merged)-20:]
	}
	return merged
}

// containsString reports whether list contains value.
func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// isKnownName reports whether name is one of the managed registry values.
func isKnownName(name string) bool {
	for _, item := range Names {
		if item == name {
			return true
		}
	}
	return false
}

// truthy mimics the JavaScript truthiness used by the watchdog.
func truthy(value any) bool {
	switch typed := value.(type) {
	case nil:
		return false
	case bool:
		return typed
	case string:
		return typed != ""
	case float64:
		return typed != 0
	case float32:
		return typed != 0
	case int:
		return typed != 0
	case int64:
		return typed != 0
	default:
		return true
	}
}

// nowISO returns the current time in the ISO 8601 form used by JavaScript.
func nowISO() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
}
