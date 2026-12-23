// Package instance supervises the VPN kernel child processes.
//
// It is a direct port of desktop/src/main/instance-manager.js and must keep
// the same observable behaviour: the same child process arguments, the same
// generated TOML, the same retry back off table, the same error codes and the
// same log format. The renderer contract (the keys of the state snapshot) is
// shared with the previous Electron build and must not change either.
package instance

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tiantian-org/linkhive/desktop/internal/config"
	"github.com/tiantian-org/linkhive/desktop/internal/desktoputil"
	"github.com/tiantian-org/linkhive/desktop/internal/hardid"
	"github.com/tiantian-org/linkhive/desktop/internal/prelogin"
	"github.com/tiantian-org/linkhive/desktop/internal/routing"
)

// Spec describes one child process launch.
type Spec struct {
	Binary     string
	Args       []string
	Env        []string
	Dir        string
	InstanceID string
}

// ExitInfo describes how a child process ended.
type ExitInfo struct {
	Code   int
	Signal string
	Err    error
}

// Process is a running child process.
type Process interface {
	// PID returns the operating system process id.
	PID() int
	// Kill terminates the process.
	Kill() error
	// Wait returns a channel that receives the exit information once.
	Wait() <-chan ExitInfo
	// Stdout returns the line oriented standard output channel.
	Stdout() <-chan string
	// Stderr returns the line oriented standard error channel.
	Stderr() <-chan string
}

// Runner starts child processes. Tests inject a fake implementation.
type Runner interface {
	Start(spec Spec) (Process, error)
}

// Deps carries the dependencies of a Manager.
type Deps struct {
	// DataDir is the root of the application data directory.
	DataDir string
	// BinaryPath is the absolute path of the VPN kernel executable.
	BinaryPath string
	// Store owns config.json.
	Store *config.Store
	// GetSettings returns the current global settings.
	GetSettings func() config.Settings
	// RequestAuthCode asks the user for a dynamic password. It may be nil.
	RequestAuthCode func(inst config.Instance, challenge prelogin.Challenge) (string, error)
	// PreloginLogin performs the EasyConnect prelogin. Defaults to prelogin.Login.
	PreloginLogin func(ctx context.Context, opts prelogin.LoginOptions) (*prelogin.LoginResult, error)
	// Runner starts the child processes. Defaults to the os/exec runner.
	Runner Runner
	// Now returns the current time. Defaults to time.Now.
	Now func() time.Time
	// LogPathBase overrides the directory that holds the instance logs.
	// Defaults to <dataDir>/logs.
	LogPathBase string
	// IsPortFree reports whether a local TCP port can be bound. Defaults to
	// desktoputil.IsPortFree on 127.0.0.1.
	IsPortFree func(port int) bool
}

// runtime holds the mutable state of one instance.
type runtime struct {
	status      string
	pid         int
	errText     string
	startedAt   string
	twfid       string
	lastAuth    string
	logs        []string
	restarts    int
	nextRetryAt *time.Time
	stopping    bool

	// child is the running child process. childGen identifies the current
	// child so that the exit handler of a replaced child is ignored.
	child    Process
	childGen int

	// retryGen invalidates a pending retry when it is replaced.
	retryGen int

	// cancelStart cancels an in-flight runStart (including prelogin and OTP prompts).
	cancelStart context.CancelFunc
	startGen    int
}

// resourceEntry is one cached resource list.
type resourceEntry struct {
	set       routing.ResourceSet
	fetchedAt string
}

// refreshCall deduplicates the concurrent resource refreshes of one instance.
type refreshCall struct {
	done chan struct{}
	res  map[string]any
	err  error
}

// Manager owns the lifecycle of every VPN kernel child process.
type Manager struct {
	mu   sync.Mutex
	deps Deps

	now    func() time.Time
	runner Runner

	logDir       string
	resourceDir  string
	generatedDir string

	runtimes   map[string]*runtime
	desired    map[string]bool
	retryTimer map[string]*time.Timer
	resources  map[string]*resourceEntry
	refreshing map[string]*refreshCall

	logFns      []func(id, line string)
	stateFns    []func()
	resourceFns []func()

	binaryVersion string

	// Test hooks. They keep the public API identical to the Electron build
	// while allowing deterministic tests.
	portCheck        func(port int, host string) bool
	portWaitTimeout  time.Duration
	portPollInterval time.Duration
	stopTimeout      time.Duration
	stopPollInterval time.Duration
	retryDelayFn     func(attempt int) int
	startFn          func(id string, auto bool) (map[string]any, error)
	cleanupScriptFn  func(ctx context.Context, script string) error
}

const (
	// isoLayout is the timestamp layout used by the log entries. It matches
	// the JavaScript Date.toISOString() output.
	isoLayout = "2006-01-02T15:04:05.000Z"
	// maxLogEntries is the size of the in-memory ring buffer.
	maxLogEntries = 400
	// logRotateBytes is the size at which the log file is rotated.
	logRotateBytes = 2 * 1024 * 1024
	// logRotateKeep is the number of rotated generations that are kept.
	logRotateKeep = 2
	// loginTimeout is the timeout of one prelogin attempt.
	loginTimeout = 40 * time.Second
	// maxOtpAttempts is the number of dynamic password prompts per login.
	maxOtpAttempts = 3
)

// NewManager creates a manager and prepares the data directories.
func NewManager(deps Deps) *Manager {
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	runner := deps.Runner
	if runner == nil {
		runner = execRunner{}
	}
	m := &Manager{
		deps:             deps,
		now:              now,
		runner:           runner,
		runtimes:         map[string]*runtime{},
		desired:          map[string]bool{},
		retryTimer:       map[string]*time.Timer{},
		resources:        map[string]*resourceEntry{},
		refreshing:       map[string]*refreshCall{},
		portCheck:        defaultPortCheck,
		portWaitTimeout:  30 * time.Second,
		portPollInterval: 400 * time.Millisecond,
		stopTimeout:      4 * time.Second,
		stopPollInterval: 120 * time.Millisecond,
		cleanupScriptFn:  runPowerShellCleanupScript,
	}
	m.resourceDir = filepath.Join(deps.DataDir, "resources")
	m.generatedDir = filepath.Join(deps.DataDir, "generated")
	m.logDir = deps.LogPathBase
	if m.logDir == "" {
		m.logDir = filepath.Join(deps.DataDir, "logs")
	}
	_ = desktoputil.EnsureDir(m.resourceDir)
	_ = desktoputil.EnsureDir(m.logDir)
	_ = desktoputil.EnsureDir(m.generatedDir)
	m.loadResourceCache()
	return m
}

// defaultPortCheck reports whether something accepts connections on the port.
func defaultPortCheck(port int, host string) bool {
	return desktoputil.IsPortListening(port, host, 800*time.Millisecond)
}

// OnLog registers a callback that receives every log entry.
func (m *Manager) OnLog(fn func(id, line string)) {
	if fn == nil {
		return
	}
	m.mu.Lock()
	m.logFns = append(m.logFns, fn)
	m.mu.Unlock()
}

// OnStateChange registers a callback that fires whenever a state changes.
func (m *Manager) OnStateChange(fn func()) {
	if fn == nil {
		return
	}
	m.mu.Lock()
	m.stateFns = append(m.stateFns, fn)
	m.mu.Unlock()
}

// OnResources registers a callback that fires when a resource list changed.
func (m *Manager) OnResources(fn func()) {
	if fn == nil {
		return
	}
	m.mu.Lock()
	m.resourceFns = append(m.resourceFns, fn)
	m.mu.Unlock()
}

func (m *Manager) emitLog(id, line string) {
	m.mu.Lock()
	fns := append([]func(id, line string){}, m.logFns...)
	m.mu.Unlock()
	for _, fn := range fns {
		fn(id, line)
	}
}

func (m *Manager) emitState() {
	m.mu.Lock()
	fns := append([]func(){}, m.stateFns...)
	m.mu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

func (m *Manager) emitResources() {
	m.mu.Lock()
	fns := append([]func(){}, m.resourceFns...)
	m.mu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

// runtimeOfLocked returns the runtime of an instance, creating it on demand.
// The caller must hold the lock.
func (m *Manager) runtimeOfLocked(id string) *runtime {
	rt, ok := m.runtimes[id]
	if !ok {
		rt = &runtime{status: "stopped"}
		m.runtimes[id] = rt
	}
	return rt
}

// findInstance looks an instance up in the configuration store.
func (m *Manager) findInstance(id string) *config.Instance {
	if m.deps.Store == nil {
		return nil
	}
	return m.deps.Store.FindInstance(id)
}

// settings returns the current global settings.
func (m *Manager) settings() config.Settings {
	if m.deps.GetSettings != nil {
		return m.deps.GetSettings()
	}
	if m.deps.Store != nil {
		return m.deps.Store.Settings()
	}
	return config.Settings{}
}

// RuntimeOf returns the frontend state snapshot of one instance.
func (m *Manager) RuntimeOf(id string) map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stateLocked(id)
}

// GetState returns the frontend state snapshot of one instance.
func (m *Manager) GetState(id string) map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stateLocked(id)
}

// AllStates returns the state snapshot of every configured instance.
func (m *Manager) AllStates() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]any{}
	if m.deps.Store == nil {
		return out
	}
	for _, inst := range m.deps.Store.Instances() {
		out[inst.ID] = m.stateLocked(inst.ID)
	}
	return out
}

// stateLocked builds the state snapshot. The caller must hold the lock.
func (m *Manager) stateLocked(id string) map[string]any {
	rt := m.runtimeOfLocked(id)
	inst := m.findInstance(id)
	state := map[string]any{
		"id":         id,
		"status":     rt.status,
		"pid":        nil,
		"error":      rt.errText,
		"startedAt":  nil,
		"hasSession": rt.twfid != "",
		"lastAuth":   rt.lastAuth,
		"resources":  m.resourceSummaryLocked(id),
		"logFile":    "",
		"socksPort":  nil,
		"httpPort":   nil,
		"retryAt":    nil,
	}
	if rt.pid > 0 {
		state["pid"] = rt.pid
	}
	if rt.startedAt != "" {
		state["startedAt"] = rt.startedAt
	}
	if rt.nextRetryAt != nil {
		state["retryAt"] = rt.nextRetryAt.UnixMilli()
	}
	if inst != nil {
		state["logFile"] = m.logFileFor(*inst)
		state["socksPort"] = inst.SocksPort
		state["httpPort"] = inst.HTTPPort
	}
	return state
}

// IsRunning reports whether the instance is connected.
func (m *Manager) IsRunning(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.runtimeOfLocked(id).status == "running"
}

// logFileFor returns the path of the log file of one instance.
func (m *Manager) logFileFor(inst config.Instance) string {
	return filepath.Join(m.logDir, slugOf(inst)+".log")
}

// log appends one line to the instance log, redacting the secrets.
func (m *Manager) log(inst *config.Instance, line string, stderr bool) {
	clean := trimEOL(line)
	m.mu.Lock()
	rt := m.runtimeOfLocked(inst.ID)
	secrets := make([]string, 0, 2)
	if rt.twfid != "" {
		secrets = append(secrets, rt.twfid)
	}
	if m.deps.Store != nil {
		if password := m.deps.Store.GetSecret(inst.ID, "passwordEnc"); password != "" {
			secrets = append(secrets, password)
		}
	}
	clean = desktoputil.RedactText(clean, secrets)
	entry := m.now().UTC().Format(isoLayout) + " "
	if stderr {
		entry += "[stderr] "
	}
	entry += clean
	rt.logs = append(rt.logs, entry)
	if len(rt.logs) > maxLogEntries {
		rt.logs = rt.logs[len(rt.logs)-maxLogEntries:]
	}
	file := m.logFileFor(*inst)
	m.mu.Unlock()

	desktoputil.AppendRotating(file, entry+"\n", logRotateBytes, logRotateKeep)
	m.emitLog(inst.ID, entry)
}

// LogLine appends an application-level line to an instance's log.
func (m *Manager) LogLine(instanceID, line string) {
	if inst := m.findInstance(instanceID); inst != nil {
		m.log(inst, line, false)
	}
}

// trimEOL removes one trailing newline, like the JavaScript regular
// expression /\r?\n$/ does.
func trimEOL(text string) string {
	if !strings.HasSuffix(text, "\n") {
		return text
	}
	text = text[:len(text)-1]
	return strings.TrimSuffix(text, "\r")
}

// GetLogTail returns the last count log lines with the secrets redacted.
func (m *Manager) GetLogTail(id string, count int) string {
	if count <= 0 {
		count = 200
	}
	m.mu.Lock()
	rt := m.runtimeOfLocked(id)
	logs := append([]string{}, rt.logs...)
	twfid := rt.twfid
	m.mu.Unlock()

	password := ""
	if m.deps.Store != nil {
		password = m.deps.Store.GetSecret(id, "passwordEnc")
	}
	secrets := make([]string, 0, 2)
	if twfid != "" {
		secrets = append(secrets, twfid)
	}
	if password != "" {
		secrets = append(secrets, password)
	}
	start := 0
	if count < len(logs) {
		start = len(logs) - count
	}
	return desktoputil.RedactText(strings.Join(logs[start:], "\n"), secrets)
}

// setStatus updates the status of an instance and notifies the listeners.
func (m *Manager) setStatus(id string, status string, mutate func(rt *runtime)) {
	m.mu.Lock()
	rt := m.runtimeOfLocked(id)
	rt.status = status
	if mutate != nil {
		mutate(rt)
	}
	m.mu.Unlock()
	m.emitState()
}

// Resources returns the cached resource lists of every instance.
func (m *Manager) Resources() map[string]routing.ResourceSet {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]routing.ResourceSet, len(m.resources))
	for id, entry := range m.resources {
		out[id] = entry.set
	}
	return out
}

// resourceSummaryLocked builds the resource summary of one instance.
// The caller must hold the lock.
func (m *Manager) resourceSummaryLocked(id string) any {
	entry, ok := m.resources[id]
	if !ok {
		return nil
	}
	return map[string]any{
		"ranges":    len(entry.set.Ranges),
		"domains":   len(entry.set.Domains),
		"fetchedAt": entry.fetchedAt,
	}
}

// loadResourceCache reads the resource files that were written earlier.
func (m *Manager) loadResourceCache() {
	entries, err := os.ReadDir(m.resourceDir)
	if err != nil {
		return
	}
	for _, item := range entries {
		name := item.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		var payload struct {
			Ranges    []routing.IPRange `json:"ranges"`
			Domains   []string          `json:"domains"`
			FetchedAt string            `json:"fetchedAt"`
		}
		if err := desktoputil.ReadJSON(filepath.Join(m.resourceDir, name), &payload); err != nil {
			continue
		}
		if payload.Ranges == nil {
			continue
		}
		m.resources[id] = &resourceEntry{
			set:       routing.ResourceSet{Ranges: payload.Ranges, Domains: payload.Domains},
			fetchedAt: payload.FetchedAt,
		}
	}
}

// saveResourceCache stores the resource list of one instance on disk.
func (m *Manager) saveResourceCache(id string, set routing.ResourceSet) {
	fetchedAt := m.now().UTC().Format(isoLayout)
	m.mu.Lock()
	m.resources[id] = &resourceEntry{set: set, fetchedAt: fetchedAt}
	m.mu.Unlock()
	payload := map[string]any{
		"ranges":    set.Ranges,
		"domains":   set.Domains,
		"fetchedAt": fetchedAt,
	}
	_ = desktoputil.WriteJSONAtomic(filepath.Join(m.resourceDir, id+".json"), payload)
}

// BinaryVersion returns the version string of the VPN kernel.
func (m *Manager) BinaryVersion() string {
	m.mu.Lock()
	if m.binaryVersion != "" {
		version := m.binaryVersion
		m.mu.Unlock()
		return version
	}
	binary := m.deps.BinaryPath
	m.mu.Unlock()
	if binary == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	out, err := runBinaryVersion(ctx, binary)
	if err != nil {
		return ""
	}
	version := trimVersion(out)
	m.mu.Lock()
	m.binaryVersion = version
	m.mu.Unlock()
	return version
}

// Start starts one instance. When auto is true the retry counter is kept.
func (m *Manager) Start(id string, auto bool) (map[string]any, error) {
	inst := m.findInstance(id)
	if inst == nil {
		return nil, errors.New("实例不存在")
	}
	m.mu.Lock()
	rt := m.runtimeOfLocked(id)
	switch rt.status {
	case "running", "starting", "auth":
		state := m.stateLocked(id)
		m.mu.Unlock()
		return state, nil
	}
	if !inst.Enabled {
		m.mu.Unlock()
		return nil, &prelogin.AuthError{Code: "DISABLED", Message: "实例已禁用"}
	}
	m.desired[id] = true
	rt.stopping = false
	rt.errText = ""
	if !auto {
		m.clearRetryLocked(id)
		rt.restarts = 0
	}
	rt.status = "starting"
	m.mu.Unlock()
	m.emitState()

	state, err := m.runStart(inst)
	if err != nil {
		return m.handleStartError(inst, err)
	}
	return state, nil
}

// startInternal starts an instance. The tests replace it to observe the
// automatic retries without touching the network.
func (m *Manager) startInternal(id string, auto bool) (map[string]any, error) {
	m.mu.Lock()
	fn := m.startFn
	m.mu.Unlock()
	if fn != nil {
		return fn(id, auto)
	}
	return m.Start(id, auto)
}

// runStart performs the actual start sequence of one instance.
func (m *Manager) runStart(inst *config.Instance) (map[string]any, error) {
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	rt := m.runtimeOfLocked(inst.ID)
	rt.startGen++
	startGen := rt.startGen
	rt.cancelStart = cancel
	m.mu.Unlock()
	defer func() {
		cancel()
		m.mu.Lock()
		rt := m.runtimeOfLocked(inst.ID)
		if rt.startGen == startGen {
			rt.cancelStart = nil
		}
		m.mu.Unlock()
	}()

	if err := m.ensurePortsFree(inst); err != nil {
		return nil, err
	}

	var twfid, password, totpSecret, authVia string
	if inst.Protocol == "easyconnect" {
		password = m.secret(inst.ID, "passwordEnc")
		totpSecret = m.secret(inst.ID, "totpSecretEnc")
		manualTwfid := m.secret(inst.ID, "twfidEnc")

		stored := m.findInstance(inst.ID)
		if stored != nil && stored.PasswordEnc != "" && password == "" {
			m.log(inst, "已保存的密码无法解密（应用身份或 Windows 用户已变化），请编辑实例重新填写密码", false)
		} else if password == "" && manualTwfid == "" {
			m.log(inst, "未读取到密码（请编辑实例重新填写）", false)
		}

		m.setStatus(inst.ID, "auth", nil)
		loginLine := fmt.Sprintf("开始登录 %s:%d", inst.Server, inst.ServerPort)
		if inst.Username != "" {
			loginLine += fmt.Sprintf("（账号 %s）", inst.Username)
		}
		m.log(inst, loginLine, false)

		opts := prelogin.LoginOptions{
			Server:      inst.Server,
			Port:        inst.ServerPort,
			Username:    inst.Username,
			Password:    password,
			TOTPSecret:  totpSecret,
			Device:      m.deviceProfile(),
			ManualTwfid: manualTwfid,
			Log:         func(line string) { m.log(inst, line, false) },
			RequestCode: func(challenge prelogin.Challenge) (string, error) {
				return m.requestAuthCodeWithContext(ctx, inst, challenge)
			},
			Timeout:        loginTimeout,
			MaxOtpAttempts: maxOtpAttempts,
		}
		result, err := m.preloginLogin(ctx, opts)
		if err != nil && ctx.Err() != nil {
			return nil, cancelledAuthError()
		}
		if err != nil {
			var authErr *prelogin.AuthError
			if !errors.As(err, &authErr) || authErr.Code != "HID_REQUIRED" {
				return nil, err
			}
			profile, herr := hardid.Extract()
			if herr != nil || profile == nil {
				return nil, err
			}
			_ = m.storeDeviceProfile(profile)
			fromOfficial := profile.Source == "official-client-cache" || profile.Source == "official-client-log"
			if fromOfficial {
				m.log(inst, "已自动读取本机设备特征码（来自官方客户端），重试登录", false)
			} else {
				m.log(inst, "已按官方算法本机计算设备特征码，重试登录", false)
			}
			opts.Device = deviceFromProfile(profile)
			result, err = m.preloginLogin(ctx, opts)
			if err != nil {
				if ctx.Err() != nil {
					return nil, cancelledAuthError()
				}
				return nil, err
			}
		}
		twfid = result.Twfid
		authVia = result.Via
		m.mu.Lock()
		rt := m.runtimeOfLocked(inst.ID)
		rt.twfid = twfid
		rt.lastAuth = authVia
		m.mu.Unlock()
		m.saveResourceCache(inst.ID, routing.ParseRCXML(result.RCXML))
		m.emitResources()
		m.setStatus(inst.ID, "starting", nil)
	} else {
		password = m.secret(inst.ID, "passwordEnc")
		m.mu.Lock()
		rt := m.runtimeOfLocked(inst.ID)
		rt.twfid = ""
		rt.lastAuth = "atrust"
		m.mu.Unlock()
	}

	configFile, err := m.writeNativeConfig(inst)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	cancelled := ctx.Err() != nil || !m.desired[inst.ID]
	m.mu.Unlock()
	if cancelled {
		return nil, cancelledAuthError()
	}
	env := m.childEnv(twfid, password, totpSecret)
	proc, err := m.runner.Start(Spec{
		Binary:     m.deps.BinaryPath,
		Args:       []string{"-config", configFile},
		Env:        env,
		InstanceID: inst.ID,
	})
	if err != nil {
		return nil, err
	}

	exited := make(chan ExitInfo, 1)
	m.mu.Lock()
	rt = m.runtimeOfLocked(inst.ID)
	rt.child = proc
	rt.pid = proc.PID()
	rt.startedAt = m.now().UTC().Format(isoLayout)
	rt.childGen++
	gen := rt.childGen
	m.mu.Unlock()

	go m.pumpLines(inst, proc.Stdout(), false)
	go m.pumpLines(inst, proc.Stderr(), true)
	go m.watchChild(inst, gen, proc, exited)

	ready, failure := m.waitForPort(inst, exited)
	if failure != nil {
		return nil, fmt.Errorf("linkhive 启动失败（exit %s），请查看日志。", exitLabel(*failure))
	}
	if !ready {
		return nil, errors.New("等待代理端口超时，请查看日志。")
	}

	m.mu.Lock()
	rt = m.runtimeOfLocked(inst.ID)
	rt.restarts = 0
	rt.nextRetryAt = nil
	m.mu.Unlock()
	m.setStatus(inst.ID, "running", func(rt *runtime) { rt.errText = "" })

	connected := fmt.Sprintf("已连接：SOCKS 127.0.0.1:%d，HTTP 127.0.0.1:%d", inst.SocksPort, inst.HTTPPort)
	if authVia != "" {
		connected += fmt.Sprintf("，认证方式 %s", authVia)
	}
	m.log(inst, connected, false)
	return m.GetState(inst.ID), nil
}

// handleStartError mirrors the catch branch of the JavaScript start method.
func (m *Manager) handleStartError(inst *config.Instance, err error) (map[string]any, error) {
	var authErr *prelogin.AuthError
	if errors.As(err, &authErr) && authErr.Code == "AUTH_CANCELLED" {
		m.mu.Lock()
		rt := m.runtimeOfLocked(inst.ID)
		rt.errText = ""
		rt.twfid = ""
		m.mu.Unlock()

		message := authErr.Message
		if message == "" {
			message = "已取消动态口令输入"
		}
		m.log(inst, message, false)

		m.mu.Lock()
		delete(m.desired, inst.ID)
		m.clearRetryLocked(inst.ID)
		rt = m.runtimeOfLocked(inst.ID)
		rt.restarts = 0
		m.mu.Unlock()
		m.setStatus(inst.ID, "stopped", func(rt *runtime) { rt.startedAt = "" })
		m.killChild(inst.ID)
		return m.GetState(inst.ID), nil
	}

	message := desktoputil.ShortError(err)
	if errors.As(err, &authErr) {
		message = authErr.Message
	}
	m.mu.Lock()
	rt := m.runtimeOfLocked(inst.ID)
	rt.twfid = ""
	m.mu.Unlock()
	m.log(inst, "失败："+message, true)
	m.killChild(inst.ID)

	m.mu.Lock()
	retryable := m.desired[inst.ID] && ShouldAutoRetry(err)
	m.mu.Unlock()

	m.setStatus(inst.ID, "error", func(rt *runtime) { rt.errText = message })
	if retryable {
		m.scheduleRestart(inst)
	} else {
		m.mu.Lock()
		delete(m.desired, inst.ID)
		m.clearRetryLocked(inst.ID)
		rt = m.runtimeOfLocked(inst.ID)
		rt.restarts = 0
		m.mu.Unlock()
	}
	return nil, err
}

// secret reads one decrypted secret of an instance.
func (m *Manager) secret(instanceID, field string) string {
	if m.deps.Store == nil {
		return ""
	}
	return m.deps.Store.GetSecret(instanceID, field)
}

// deviceProfile returns the stored device fingerprint.
func (m *Manager) deviceProfile() *prelogin.Device {
	if m.deps.Store == nil {
		return nil
	}
	profile := m.deps.Store.GetDeviceProfile()
	if profile == nil {
		return nil
	}
	return deviceFromMap(profile)
}

// deviceFromMap converts a stored device profile into a prelogin device.
func deviceFromMap(profile map[string]any) *prelogin.Device {
	get := func(key string) string {
		value, _ := profile[key].(string)
		return value
	}
	return &prelogin.Device{
		HID:         get("hid"),
		MAC:         get("mac"),
		Host:        get("host"),
		DecodedHost: get("decodedHost"),
		Source:      get("source"),
		SourceFile:  get("sourceFile"),
	}
}

// deviceFromProfile converts an extracted hardid profile into a device.
func deviceFromProfile(profile *hardid.Profile) *prelogin.Device {
	if profile == nil {
		return nil
	}
	return &prelogin.Device{
		HID:         profile.HID,
		MAC:         profile.MAC,
		Host:        profile.Host,
		DecodedHost: profile.DecodedHost,
		Source:      profile.Source,
		SourceFile:  profile.SourceFile,
	}
}

// storeDeviceProfile persists an extracted device fingerprint.
func (m *Manager) storeDeviceProfile(profile *hardid.Profile) error {
	if m.deps.Store == nil || profile == nil {
		return nil
	}
	return m.deps.Store.SetDeviceProfile(map[string]any{
		"hid":         profile.HID,
		"mac":         profile.MAC,
		"host":        profile.Host,
		"decodedHost": profile.DecodedHost,
		"source":      profile.Source,
		"sourceFile":  profile.SourceFile,
		"updatedAt":   profile.UpdatedAt,
	})
}

// preloginLogin runs the EasyConnect prelogin using the injected function or default.
func (m *Manager) preloginLogin(ctx context.Context, opts prelogin.LoginOptions) (*prelogin.LoginResult, error) {
	if m.deps.PreloginLogin != nil {
		return m.deps.PreloginLogin(ctx, opts)
	}
	return prelogin.Login(ctx, opts)
}

// cancelledAuthError builds the error used when a start is cancelled by Stop.
func cancelledAuthError() *prelogin.AuthError {
	return &prelogin.AuthError{Code: "AUTH_CANCELLED", Message: "已取消动态口令输入"}
}

// requestAuthCodeWithContext waits for an OTP code or cancels promptly with the start context.
func (m *Manager) requestAuthCodeWithContext(ctx context.Context, inst *config.Instance, challenge prelogin.Challenge) (string, error) {
	if ctx.Err() != nil {
		return "", cancelledAuthError()
	}
	type otpResult struct {
		code string
		err  error
	}
	done := make(chan otpResult, 1)
	go func() {
		code, err := m.requestAuthCode(inst, challenge)
		done <- otpResult{code: code, err: err}
	}()
	select {
	case <-ctx.Done():
		return "", cancelledAuthError()
	case res := <-done:
		if res.err != nil {
			var authErr *prelogin.AuthError
			if errors.As(res.err, &authErr) {
				return "", authErr
			}
			return "", res.err
		}
		return res.code, nil
	}
}

// requestAuthCode asks the user for a dynamic password.
func (m *Manager) requestAuthCode(inst *config.Instance, challenge prelogin.Challenge) (string, error) {
	if m.deps.RequestAuthCode == nil {
		return "", &prelogin.AuthError{Code: "TOTP_REQUIRED", Message: "当前环境不支持弹出动态口令输入框"}
	}
	label := "动态口令"
	if challenge.Kind == "radius" {
		label = "令牌"
	}
	if challenge.Error != "" {
		m.log(inst, fmt.Sprintf("%s未通过，等待重新输入（第 %d/%d 次）", label, challenge.Attempt, challenge.MaxAttempts), false)
	} else {
		m.log(inst, fmt.Sprintf("网关要求%s，等待输入", label), false)
	}
	code, err := m.deps.RequestAuthCode(*inst, challenge)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(code), nil
}

// ensurePortsFree verifies that the local ports of the instance are free.
func (m *Manager) ensurePortsFree(inst *config.Instance) error {
	checks := []struct {
		port  int
		label string
	}{
		{inst.SocksPort, "SOCKS"},
		{inst.HTTPPort, "HTTP"},
	}
	for _, check := range checks {
		if !m.portFree(check.port) {
			return &prelogin.AuthError{
				Code:    "PORT_CONFLICT",
				Message: fmt.Sprintf("本机端口 %d 已被占用（%s），请修改实例端口设置。", check.port, check.label),
			}
		}
	}
	for _, forward := range inst.Forwards {
		if forward.Type == "udp" {
			continue
		}
		if forward.LocalPort < 1 {
			continue
		}
		if !m.portFree(forward.LocalPort) {
			return &prelogin.AuthError{
				Code:    "PORT_CONFLICT",
				Message: fmt.Sprintf("端口转发 TCP %d 已被占用，请修改该转发端口。", forward.LocalPort),
			}
		}
	}
	return nil
}

// portFree reports whether a local TCP port can be bound.
func (m *Manager) portFree(port int) bool {
	if m.deps.IsPortFree != nil {
		return m.deps.IsPortFree(port)
	}
	free, err := desktoputil.IsPortFree(port, "127.0.0.1")
	if err != nil {
		return false
	}
	return free
}

// writeNativeConfig writes the TOML configuration of the VPN kernel.
func (m *Manager) writeNativeConfig(inst *config.Instance) (string, error) {
	file := filepath.Join(m.generatedDir, inst.ID+".toml")
	if inst.Protocol == "atrust" {
		_ = desktoputil.EnsureDir(filepath.Join(m.deps.DataDir, "atrust"))
	}
	toml := BuildConfigToml(*inst, m.settings(), m.deps.DataDir)
	if err := desktoputil.WriteTextAtomic(file, toml); err != nil {
		return "", err
	}
	return file, nil
}

// childEnv builds the environment of the child process.
func (m *Manager) childEnv(twfid, password, totpSecret string) []string {
	env := make([]string, 0, len(os.Environ())+3)
	for _, entry := range os.Environ() {
		key := entry
		if idx := strings.Index(entry, "="); idx >= 0 {
			key = entry[:idx]
		}
		lower := strings.ToLower(key)
		if lower == "http_proxy" || lower == "https_proxy" || lower == "all_proxy" {
			continue
		}
		if strings.HasPrefix(key, "LINKHIVE_") {
			continue
		}
		env = append(env, entry)
	}
	if twfid != "" {
		env = append(env, "LINKHIVE_TWF_ID="+twfid)
	}
	if password != "" {
		env = append(env, "LINKHIVE_PASSWORD="+password)
	}
	if totpSecret != "" {
		env = append(env, "LINKHIVE_TOTP_SECRET="+totpSecret)
	}
	return env
}

// pumpLines forwards the output lines of the child process to the log.
func (m *Manager) pumpLines(inst *config.Instance, lines <-chan string, stderr bool) {
	for line := range lines {
		m.log(inst, line, stderr)
	}
}

// watchChild waits for the child process and applies the crash handling.
func (m *Manager) watchChild(inst *config.Instance, gen int, proc Process, exited chan<- ExitInfo) {
	info, ok := <-proc.Wait()
	if !ok {
		info = ExitInfo{}
	}
	select {
	case exited <- info:
	default:
	}
	m.handleChildExit(inst, gen, info)
}

// handleChildExit applies the crash handling of an exited child process.
func (m *Manager) handleChildExit(inst *config.Instance, gen int, info ExitInfo) {
	m.mu.Lock()
	rt := m.runtimeOfLocked(inst.ID)
	if rt.childGen != gen {
		// The child was replaced already; its exit is not interesting.
		m.mu.Unlock()
		return
	}
	rt.child = nil
	rt.pid = 0
	stopping := rt.stopping
	status := rt.status
	desired := m.desired[inst.ID]
	m.mu.Unlock()

	if stopping {
		m.mu.Lock()
		m.runtimeOfLocked(inst.ID).stopping = false
		m.mu.Unlock()
		m.setStatus(inst.ID, "stopped", func(rt *runtime) { rt.startedAt = "" })
		return
	}
	if status == "starting" || status == "auth" {
		// The start sequence reports the failure itself.
		return
	}
	if desired {
		message := "进程异常退出（code=" + exitLabel(info) + "）"
		m.log(inst, message+"，准备重试", false)
		m.setStatus(inst.ID, "error", func(rt *runtime) { rt.errText = message })
		m.scheduleRestart(inst)
		return
	}
	m.setStatus(inst.ID, "stopped", func(rt *runtime) { rt.startedAt = "" })
}

// waitForPort waits until the HTTP proxy port accepts connections.
func (m *Manager) waitForPort(inst *config.Instance, exited <-chan ExitInfo) (bool, *ExitInfo) {
	deadline := time.Now().Add(m.portWaitTimeout)
	for {
		select {
		case info := <-exited:
			return false, &info
		default:
		}
		if time.Now().After(deadline) {
			return false, nil
		}
		if m.portCheck(inst.HTTPPort, "127.0.0.1") {
			return true, nil
		}
		time.Sleep(m.portPollInterval)
	}
}

// exitLabel renders the exit code of a child process.
func exitLabel(info ExitInfo) string {
	if info.Signal != "" {
		return info.Signal
	}
	return fmt.Sprintf("%d", info.Code)
}

// killChild terminates the child process of one instance.
func (m *Manager) killChild(instanceID string) {
	m.mu.Lock()
	rt := m.runtimeOfLocked(instanceID)
	proc := rt.child
	rt.child = nil
	rt.pid = 0
	rt.childGen++
	m.mu.Unlock()
	if proc != nil {
		_ = proc.Kill()
	}
}

// clearRetryLocked cancels a pending retry. The caller must hold the lock.
func (m *Manager) clearRetryLocked(instanceID string) {
	if timer, ok := m.retryTimer[instanceID]; ok {
		timer.Stop()
		delete(m.retryTimer, instanceID)
	}
	rt := m.runtimeOfLocked(instanceID)
	rt.retryGen++
	rt.nextRetryAt = nil
}

// clearRetry cancels a pending retry.
func (m *Manager) clearRetry(instanceID string) {
	m.mu.Lock()
	m.clearRetryLocked(instanceID)
	m.mu.Unlock()
}

// retryDelay returns the back off delay of the next attempt in milliseconds.
func (m *Manager) retryDelay(attempt int) int {
	if m.retryDelayFn != nil {
		return m.retryDelayFn(attempt)
	}
	return RetryDelayMs(attempt)
}

// scheduleRestart arms the automatic retry of one instance.
func (m *Manager) scheduleRestart(inst *config.Instance) {
	m.mu.Lock()
	rt := m.runtimeOfLocked(inst.ID)
	m.clearRetryLocked(inst.ID)
	if !m.desired[inst.ID] {
		m.mu.Unlock()
		return
	}
	current := m.findInstance(inst.ID)
	if current == nil || !current.Enabled {
		delete(m.desired, inst.ID)
		rt.restarts = 0
		m.mu.Unlock()
		return
	}
	delayMs := m.retryDelay(rt.restarts)
	rt.restarts++
	attempt := rt.restarts
	retryAt := m.now().Add(time.Duration(delayMs) * time.Millisecond)
	rt.nextRetryAt = &retryAt
	gen := rt.retryGen
	m.mu.Unlock()

	m.log(inst, fmt.Sprintf("将在 %d 秒后自动重试（第 %d 次）", int(math.Round(float64(delayMs)/1000.0)), attempt), false)
	m.emitState()

	timer := time.AfterFunc(time.Duration(delayMs)*time.Millisecond, func() {
		m.mu.Lock()
		rt = m.runtimeOfLocked(inst.ID)
		if rt.retryGen != gen {
			m.mu.Unlock()
			return
		}
		delete(m.retryTimer, inst.ID)
		rt.nextRetryAt = nil
		if !m.desired[inst.ID] {
			m.mu.Unlock()
			return
		}
		latest := m.findInstance(inst.ID)
		if latest == nil || !latest.Enabled {
			delete(m.desired, inst.ID)
			rt.restarts = 0
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()
		_, _ = m.startInternal(inst.ID, true)
	})

	m.mu.Lock()
	if rt.retryGen == gen {
		m.retryTimer[inst.ID] = timer
	} else {
		timer.Stop()
	}
	m.mu.Unlock()
}

// RetryNow retries every instance that should run but does not.
func (m *Manager) RetryNow(reason string) bool {
	m.mu.Lock()
	ids := make([]string, 0, len(m.desired))
	for instanceID := range m.desired {
		ids = append(ids, instanceID)
	}
	m.mu.Unlock()

	triggered := false
	for _, instanceID := range ids {
		m.mu.Lock()
		rt := m.runtimeOfLocked(instanceID)
		if rt.child != nil || rt.status == "starting" || rt.status == "auth" ||
			rt.status == "running" || rt.status == "stopping" {
			m.mu.Unlock()
			continue
		}
		inst := m.findInstance(instanceID)
		if inst == nil || !inst.Enabled {
			delete(m.desired, instanceID)
			rt.restarts = 0
			m.mu.Unlock()
			continue
		}
		m.clearRetryLocked(instanceID)
		rt.restarts = 0
		m.mu.Unlock()

		if reason != "" {
			m.log(inst, reason+"，立即重试连接", false)
		}
		triggered = true
		go func(instanceID string) {
			_, _ = m.startInternal(instanceID, true)
		}(instanceID)
	}
	return triggered
}

// Stop stops one instance.
func (m *Manager) Stop(instanceID string) error {
	inst := m.findInstance(instanceID)
	if inst == nil {
		return nil
	}
	m.mu.Lock()
	rt := m.runtimeOfLocked(instanceID)
	delete(m.desired, instanceID)
	m.clearRetryLocked(instanceID)
	rt.restarts = 0
	proc := rt.child
	cancelStart := rt.cancelStart
	m.mu.Unlock()
	if cancelStart != nil {
		cancelStart()
	}

	if proc == nil {
		m.mu.Lock()
		needs := m.runtimeOfLocked(instanceID).status != "stopped"
		m.mu.Unlock()
		if needs {
			m.setStatus(instanceID, "stopped", func(rt *runtime) { rt.startedAt = "" })
		}
		return nil
	}

	m.mu.Lock()
	m.runtimeOfLocked(instanceID).stopping = true
	m.mu.Unlock()
	m.setStatus(instanceID, "stopping", nil)
	_ = proc.Kill()

	deadline := time.Now().Add(m.stopTimeout)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		alive := m.runtimeOfLocked(instanceID).child != nil
		m.mu.Unlock()
		if !alive {
			break
		}
		time.Sleep(m.stopPollInterval)
	}

	m.mu.Lock()
	stillAlive := m.runtimeOfLocked(instanceID).child != nil
	pid := m.runtimeOfLocked(instanceID).pid
	m.mu.Unlock()
	if stillAlive {
		killProcessTree(pid)
		time.Sleep(300 * time.Millisecond)
	}

	m.mu.Lock()
	m.runtimeOfLocked(instanceID).stopping = false
	m.mu.Unlock()
	m.setStatus(instanceID, "stopped", func(rt *runtime) { rt.startedAt = "" })
	return nil
}

// StopAll stops every configured instance.
func (m *Manager) StopAll() error {
	if m.deps.Store == nil {
		return nil
	}
	for _, inst := range m.deps.Store.Instances() {
		_ = m.Stop(inst.ID)
	}
	return nil
}

// Restart stops one instance and starts it again.
func (m *Manager) Restart(instanceID string) error {
	if err := m.Stop(instanceID); err != nil {
		return err
	}
	_, err := m.Start(instanceID, false)
	return err
}

// StartAll starts every enabled instance and returns one result per instance.
func (m *Manager) StartAll(onlyAutoStart bool) ([]any, error) {
	results := []any{}
	if m.deps.Store == nil {
		return results, nil
	}
	for _, inst := range m.deps.Store.Instances() {
		if !inst.Enabled {
			continue
		}
		if onlyAutoStart && !inst.AutoStart {
			continue
		}
		state, err := m.Start(inst.ID, true)
		if err != nil {
			results = append(results, map[string]any{
				"id":    inst.ID,
				"error": desktoputil.ShortError(err),
			})
			continue
		}
		results = append(results, state)
	}
	return results, nil
}

// RefreshResources fetches the resource list of one instance and caches it.
func (m *Manager) RefreshResources(instanceID string, silent bool) (map[string]any, error) {
	inst := m.findInstance(instanceID)
	if inst == nil {
		return nil, errors.New("实例不存在")
	}
	if inst.Protocol != "easyconnect" {
		return nil, errors.New("aTrust 实例暂不支持自动同步资源，请使用手动路由。")
	}
	m.mu.Lock()
	twfid := m.runtimeOfLocked(instanceID).twfid
	m.mu.Unlock()
	if twfid == "" {
		return nil, errors.New("实例尚未建立会话，请先连接。")
	}

	m.mu.Lock()
	if call, ok := m.refreshing[instanceID]; ok {
		m.mu.Unlock()
		<-call.done
		return call.res, call.err
	}
	call := &refreshCall{done: make(chan struct{})}
	m.refreshing[instanceID] = call
	m.mu.Unlock()

	res, err := m.refreshResources(inst, twfid, silent)

	m.mu.Lock()
	call.res = res
	call.err = err
	delete(m.refreshing, instanceID)
	m.mu.Unlock()
	close(call.done)
	return res, err
}

// refreshResources performs the actual resource refresh.
func (m *Manager) refreshResources(inst *config.Instance, twfid string, silent bool) (map[string]any, error) {
	if !silent {
		m.log(inst, "刷新资源列表", false)
	}
	rc, err := prelogin.FetchRCList(context.Background(), inst.Server, inst.ServerPort, twfid, loginTimeout)
	if err != nil {
		return nil, err
	}
	if !rc.OK {
		return nil, &prelogin.AuthError{Code: "SESSION_INVALID", Message: "会话已失效，无法刷新资源。请重启该实例。"}
	}
	parsed := routing.ParseRCXML(rc.XML)

	m.mu.Lock()
	previous, hadPrevious := m.resources[inst.ID]
	changed := !hadPrevious || !sameRanges(previous.set.Ranges, parsed.Ranges) ||
		!sameDomains(previous.set.Domains, parsed.Domains)
	m.mu.Unlock()

	m.saveResourceCache(inst.ID, parsed)
	if changed {
		if silent {
			m.log(inst, fmt.Sprintf("资源列表已更新（%d 网段 / %d 域名）", len(parsed.Ranges), len(parsed.Domains)), false)
		}
		m.emitResources()
	} else if !silent {
		m.emitState()
	}

	m.mu.Lock()
	summary := m.resourceSummaryLocked(inst.ID)
	m.mu.Unlock()
	if summary == nil {
		return nil, nil
	}
	return summary.(map[string]any), nil
}

// sameRanges compares two range lists.
func sameRanges(a, b []routing.IPRange) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// sameDomains compares two domain lists.
func sameDomains(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
