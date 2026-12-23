package instance

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tiantian-org/linkhive/desktop/internal/config"
	"github.com/tiantian-org/linkhive/desktop/internal/prelogin"
	"github.com/tiantian-org/linkhive/desktop/internal/secret"
)

// ---------------------------------------------------------------------------
// test doubles
// ---------------------------------------------------------------------------

// fakeProcess is a child process that never touches the operating system.
type fakeProcess struct {
	pid    int
	stdout chan string
	stderr chan string
	wait   chan ExitInfo

	mu     sync.Mutex
	killed bool
}

func newFakeProcess(pid int) *fakeProcess {
	return &fakeProcess{
		pid:    pid,
		stdout: make(chan string, 16),
		stderr: make(chan string, 16),
		wait:   make(chan ExitInfo, 1),
	}
}

func (p *fakeProcess) PID() int { return p.pid }

func (p *fakeProcess) Kill() error {
	p.mu.Lock()
	p.killed = true
	p.mu.Unlock()
	return nil
}

func (p *fakeProcess) killedFlag() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.killed
}

func (p *fakeProcess) Wait() <-chan ExitInfo { return p.wait }

func (p *fakeProcess) Stdout() <-chan string { return p.stdout }

func (p *fakeProcess) Stderr() <-chan string { return p.stderr }

// fakeRunner is an injectable Runner that never starts a real process.
type fakeRunner struct {
	mu    sync.Mutex
	specs []Spec
	procs []*fakeProcess

	// exitImmediately makes the spawned process report an exit right away.
	exitImmediately bool
	exitCode        int
	// failStart makes Start return an error.
	failStart bool
}

func (r *fakeRunner) Start(spec Spec) (Process, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.specs = append(r.specs, spec)
	if r.failStart {
		return nil, errors.New("spawn failed")
	}
	proc := newFakeProcess(4242 + len(r.procs))
	r.procs = append(r.procs, proc)
	if r.exitImmediately {
		proc.wait <- ExitInfo{Code: r.exitCode}
	}
	return proc, nil
}

func (r *fakeRunner) lastSpec() Spec {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.specs) == 0 {
		return Spec{}
	}
	return r.specs[len(r.specs)-1]
}

func (r *fakeRunner) processCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.procs)
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

type instanceFixture struct {
	dir     string
	store   *config.Store
	manager *Manager
	runner  *fakeRunner
}

// writeStore writes a config.json with the given instances and loads it.
func writeStore(t *testing.T, dir string, instances []map[string]any) *config.Store {
	t.Helper()
	payload := map[string]any{
		"version":     config.Version,
		"settings":    map[string]any{},
		"instances":   instances,
		"manualRules": []any{},
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	store := config.NewStore(dir, secret.New())
	if _, err := store.Load(); err != nil {
		t.Fatalf("load config: %v", err)
	}
	return store
}

// newFixture builds a manager backed by a fake runner inside a temp dir.
func newFixture(t *testing.T, instances []map[string]any) *instanceFixture {
	t.Helper()
	dir := t.TempDir()
	store := writeStore(t, dir, instances)
	runner := &fakeRunner{}
	manager := NewManager(Deps{
		DataDir:    dir,
		BinaryPath: "linkhive",
		Store:      store,
		GetSettings: func() config.Settings {
			return config.Settings{}
		},
		Runner:     runner,
		IsPortFree: func(port int) bool { return true },
	})
	// Keep the automatic retries out of the way of the assertions.
	manager.retryDelayFn = func(attempt int) int { return 60 * 1000 }
	return &instanceFixture{dir: dir, store: store, manager: manager, runner: runner}
}

// atrustInstance builds an aTrust instance definition. The aTrust protocol
// does not talk to a gateway, so the tests can exercise the process
// supervision without any network access.
func atrustInstance(id string, socksPort, httpPort int) map[string]any {
	return map[string]any{
		"id":         id,
		"name":       "测试网关",
		"enabled":    true,
		"autoStart":  true,
		"protocol":   "atrust",
		"server":     "vpn.example.com",
		"serverPort": 443,
		"socksPort":  socksPort,
		"httpPort":   httpPort,
		"forwards":   []any{},
	}
}

// waitFor polls a condition until it becomes true or the timeout expires.
func waitFor(t *testing.T, timeout time.Duration, condition func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return condition()
}

// ---------------------------------------------------------------------------
// port of desktop/test/instance-manager.test.js
// ---------------------------------------------------------------------------

func TestShouldAutoRetry(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"transient failure", errors.New("请求超时（40 秒）"), true},
		{"gateway error", &prelogin.AuthError{Code: "LOGIN_AUTH", Message: "网关返回 HTTP 502"}, true},
		{"password failed", &prelogin.AuthError{Code: "PASSWORD_FAILED", Message: "pw"}, false},
		{"auth cancelled", &prelogin.AuthError{Code: "AUTH_CANCELLED", Message: "cancel"}, false},
		{"auth timeout", &prelogin.AuthError{Code: "AUTH_TIMEOUT", Message: "timeout"}, false},
		{"port conflict", &prelogin.AuthError{Code: "PORT_CONFLICT", Message: "port"}, false},
		{"totp required", &prelogin.AuthError{Code: "TOTP_REQUIRED", Message: "otp"}, false},
		{"hid failed", &prelogin.AuthError{Code: "HID_FAILED", Message: "hid"}, false},
		{"no error", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ShouldAutoRetry(tc.err); got != tc.want {
				t.Fatalf("ShouldAutoRetry(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestShouldAutoRetryCoversEveryNoRetryCode(t *testing.T) {
	for code := range noRetryCodes {
		err := &prelogin.AuthError{Code: code, Message: code}
		if ShouldAutoRetry(err) {
			t.Fatalf("code %s must not be retried automatically", code)
		}
	}
}

func TestRetryDelayMs(t *testing.T) {
	want := []int{5000, 10000, 20000, 40000, 60000}
	for attempt, expected := range want {
		if got := RetryDelayMs(attempt); got != expected {
			t.Fatalf("RetryDelayMs(%d) = %d, want %d", attempt, got, expected)
		}
	}
	if got := RetryDelayMs(50); got != 60000 {
		t.Fatalf("RetryDelayMs(50) = %d, want 60000", got)
	}
	if got := RetryDelayMs(-3); got != 5000 {
		t.Fatalf("RetryDelayMs(-3) = %d, want 5000", got)
	}
	if len(RetryDelaysMs) != 5 {
		t.Fatalf("RetryDelaysMs = %v, want five entries", RetryDelaysMs)
	}
}

func TestRetrySchedulingBacksOffCancelsAndResumes(t *testing.T) {
	fixture := newFixture(t, []map[string]any{atrustInstance("a", 1080, 8888)})
	manager := fixture.manager
	inst := fixture.store.FindInstance("a")
	if inst == nil {
		t.Fatal("instance a is missing")
	}

	manager.mu.Lock()
	manager.desired["a"] = true
	manager.runtimeOfLocked("a").status = "error"
	manager.mu.Unlock()

	manager.scheduleRestart(inst)
	manager.mu.Lock()
	timers := len(manager.retryTimer)
	restarts := manager.runtimeOfLocked("a").restarts
	next := manager.runtimeOfLocked("a").nextRetryAt
	manager.mu.Unlock()
	if timers != 1 {
		t.Fatalf("retry timers = %d, want 1", timers)
	}
	if restarts != 1 {
		t.Fatalf("restarts = %d, want 1", restarts)
	}
	if next == nil || !next.After(time.Now()) {
		t.Fatalf("nextRetryAt = %v, want a future timestamp", next)
	}

	manager.scheduleRestart(inst)
	manager.mu.Lock()
	timers = len(manager.retryTimer)
	restarts = manager.runtimeOfLocked("a").restarts
	manager.mu.Unlock()
	if timers != 1 {
		t.Fatalf("retry timers = %d, want 1", timers)
	}
	if restarts != 2 {
		t.Fatalf("restarts = %d, want 2", restarts)
	}

	manager.clearRetry("a")
	manager.mu.Lock()
	timers = len(manager.retryTimer)
	next = manager.runtimeOfLocked("a").nextRetryAt
	manager.mu.Unlock()
	if timers != 0 {
		t.Fatalf("retry timers = %d, want 0", timers)
	}
	if next != nil {
		t.Fatalf("nextRetryAt = %v, want nil", next)
	}

	// RetryNow must trigger a start for the instance that should run.
	started := make(chan string, 4)
	manager.startFn = func(id string, auto bool) (map[string]any, error) {
		started <- id
		return manager.GetState(id), nil
	}
	manager.mu.Lock()
	manager.desired["a"] = true
	manager.runtimeOfLocked("a").status = "error"
	manager.mu.Unlock()

	if !manager.RetryNow("测试恢复") {
		t.Fatal("RetryNow returned false, want true")
	}
	select {
	case id := <-started:
		if id != "a" {
			t.Fatalf("started instance = %q, want a", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RetryNow did not trigger a start")
	}
	manager.mu.Lock()
	restarts = manager.runtimeOfLocked("a").restarts
	manager.mu.Unlock()
	if restarts != 0 {
		t.Fatalf("restarts = %d, want 0 after RetryNow", restarts)
	}
}

func TestLogTailRedactsSessionTokens(t *testing.T) {
	fixture := newFixture(t, []map[string]any{atrustInstance("a", 1080, 8888)})
	manager := fixture.manager
	manager.mu.Lock()
	manager.runtimeOfLocked("a").logs = []string{
		"[stderr] Server session ID: deadbeefdeadbeefdeadbeefdeadbeef TWFID: cafebabecafebabe",
	}
	manager.mu.Unlock()

	tail := manager.GetLogTail("a", 200)
	if strings.Contains(tail, "deadbeefdeadbeefdeadbeefdeadbeef") {
		t.Fatalf("the session id leaked into the log tail: %s", tail)
	}
	if strings.Contains(tail, "cafebabecafebabe") {
		t.Fatalf("the TWFID leaked into the log tail: %s", tail)
	}
}

// ---------------------------------------------------------------------------
// generated configuration
// ---------------------------------------------------------------------------

func TestBuildConfigTomlEasyConnect(t *testing.T) {
	inst := config.Instance{
		ID:         "abcd",
		Name:       "网关",
		Protocol:   "easyconnect",
		Server:     "vpn.example.com",
		ServerPort: 443,
		Username:   "student",
		SocksPort:  1080,
		HTTPPort:   8888,
	}
	want := strings.Join([]string{
		"# generated by VPN Hub",
		`protocol = "easyconnect"`,
		`server_address = "vpn.example.com"`,
		`server_port = 443`,
		`username = "student"`,
		`socks_bind = "127.0.0.1:1080"`,
		`http_bind = "127.0.0.1:8888"`,
		`disable_keep_alive = false`,
		`disable_zju_config = true`,
		`skip_domain_resource = false`,
		`disable_multi_line = true`,
		`remote_dns_server = "auto"`,
		`secondary_dns_server = "auto"`,
		"",
	}, "\n")
	if got := BuildConfigToml(inst, config.Settings{}, "C:/data"); got != want {
		t.Fatalf("BuildConfigToml mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestBuildConfigTomlATrust(t *testing.T) {
	dataDir := filepath.Join("C:", "data")
	inst := config.Instance{
		ID:        "abcd",
		Protocol:  "atrust",
		Server:    "atrust.example.com",
		SocksPort: 1080,
		HTTPPort:  8888,
	}
	want := strings.Join([]string{
		"# generated by VPN Hub",
		`protocol = "atrust"`,
		`server_address = "atrust.example.com"`,
		`server_port = 443`,
		`socks_bind = "127.0.0.1:1080"`,
		`http_bind = "127.0.0.1:8888"`,
		`disable_keep_alive = false`,
		`login_domain = "Radius"`,
		`client_data_file = ` + tomlString(filepath.Join(dataDir, "atrust", "abcd.json")),
		"",
	}, "\n")
	if got := BuildConfigToml(inst, config.Settings{}, dataDir); got != want {
		t.Fatalf("BuildConfigToml mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestBuildConfigTomlOptionalSections(t *testing.T) {
	inst := config.Instance{
		ID:             "abcd",
		Protocol:       "atrust",
		Server:         "atrust.example.com",
		ServerPort:     8443,
		LoginDomain:    "Custom",
		AuthType:       "cert",
		ClientDataFile: filepath.Join("C:", "data", "client.json"),
		SocksPort:      1080,
		HTTPPort:       8888,
		BindInterface:  "eth0",
		Forwards: []config.Forward{
			{Type: "tcp", LocalPort: 9000, Remote: "10.0.0.1:80"},
			{Type: "udp", LocalPort: 9001, Remote: "10.0.0.2:53"},
			{Type: "tcp", LocalPort: 0, Remote: "10.0.0.3:80"},
			{Type: "tcp", LocalPort: 9002, Remote: ""},
		},
	}
	settings := config.Settings{DebugLogs: true, BindInterface: "eth1"}
	want := strings.Join([]string{
		"# generated by VPN Hub",
		`protocol = "atrust"`,
		`server_address = "atrust.example.com"`,
		`server_port = 8443`,
		`socks_bind = "127.0.0.1:1080"`,
		`http_bind = "127.0.0.1:8888"`,
		`disable_keep_alive = false`,
		`bind_interface = "eth0"`,
		`debug_dump = true`,
		`login_domain = "Custom"`,
		`auth_type = "cert"`,
		`client_data_file = ` + tomlString(filepath.Join("C:", "data", "client.json")),
		"port_forwarding = [",
		`  { network_type = "tcp", bind_address = "127.0.0.1:9000", remote_address = "10.0.0.1:80" },`,
		`  { network_type = "udp", bind_address = "127.0.0.1:9001", remote_address = "10.0.0.2:53" },`,
		"]",
		"",
	}, "\n")
	if got := BuildConfigToml(inst, settings, "C:/data"); got != want {
		t.Fatalf("BuildConfigToml mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestSlugOf(t *testing.T) {
	cases := []struct {
		name string
		inst config.Instance
		want string
	}{
		{"chinese name", config.Instance{ID: "abcd1234", Name: "测试网关"}, "测试网关-abcd"},
		{"ascii name", config.Instance{ID: "abcd1234", Name: "My VPN"}, "my-vpn-abcd"},
		{"empty name", config.Instance{ID: "abcd1234", Name: ""}, "vpn-abcd"},
		{"only symbols", config.Instance{ID: "abcd1234", Name: "***"}, "vpn-abcd"},
		{"short id", config.Instance{ID: "ab", Name: "x"}, "x-ab"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := slugOf(tc.inst); got != tc.want {
				t.Fatalf("slugOf = %q, want %q", got, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// process supervision
// ---------------------------------------------------------------------------

func TestStartSpawnsKernelWithConfigFile(t *testing.T) {
	fixture := newFixture(t, []map[string]any{atrustInstance("a", 1080, 8888)})
	manager := fixture.manager

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port

	// Point the instance at the port that is really listening.
	inst := fixture.store.FindInstance("a")
	inst.HTTPPort = port
	fixture.store.SaveInstance(map[string]any{
		"id":         "a",
		"httpPort":   port,
		"socksPort":  1080,
		"protocol":   "atrust",
		"server":     "vpn.example.com",
		"serverPort": 443,
		"enabled":    true,
		"name":       "测试网关",
		"autoStart":  true,
		"forwards":   []any{},
	})

	state, err := manager.Start("a", false)
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if state["status"] != "running" {
		t.Fatalf("status = %v, want running", state["status"])
	}

	spec := fixture.runner.lastSpec()
	if spec.Binary != "linkhive" {
		t.Fatalf("binary = %q, want linkhive", spec.Binary)
	}
	if len(spec.Args) != 2 || spec.Args[0] != "-config" {
		t.Fatalf("args = %v, want [-config <file>]", spec.Args)
	}
	configFile := spec.Args[1]
	wantFile := filepath.Join(fixture.dir, "generated", "a.toml")
	if configFile != wantFile {
		t.Fatalf("config file = %q, want %q", configFile, wantFile)
	}
	data, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatalf("read config file: %v", err)
	}
	if !strings.Contains(string(data), `protocol = "atrust"`) {
		t.Fatalf("the generated config file is wrong:\n%s", data)
	}
}

func TestStartFailsWhenKernelExitsImmediately(t *testing.T) {
	fixture := newFixture(t, []map[string]any{atrustInstance("a", 1080, 8888)})
	fixture.runner.exitImmediately = true
	fixture.runner.exitCode = 3
	manager := fixture.manager
	manager.portWaitTimeout = 500 * time.Millisecond
	manager.portPollInterval = 10 * time.Millisecond

	_, err := manager.Start("a", false)
	if err == nil {
		t.Fatal("Start returned no error")
	}
	want := "linkhive 启动失败（exit 3），请查看日志。"
	if err.Error() != want {
		t.Fatalf("error = %q, want %q", err.Error(), want)
	}

	state := manager.GetState("a")
	if state["status"] != "error" {
		t.Fatalf("status = %v, want error", state["status"])
	}
	if state["error"] != want {
		t.Fatalf("state error = %v, want %q", state["error"], want)
	}
	manager.mu.Lock()
	restarts := manager.runtimeOfLocked("a").restarts
	next := manager.runtimeOfLocked("a").nextRetryAt
	manager.mu.Unlock()
	if restarts != 1 {
		t.Fatalf("restarts = %d, want 1", restarts)
	}
	if next == nil {
		t.Fatal("nextRetryAt is nil, want a scheduled retry")
	}
}

func TestStartTimesOutWhenProxyPortStaysClosed(t *testing.T) {
	fixture := newFixture(t, []map[string]any{atrustInstance("a", 1080, 8888)})
	manager := fixture.manager
	manager.portWaitTimeout = 200 * time.Millisecond
	manager.portPollInterval = 10 * time.Millisecond

	_, err := manager.Start("a", false)
	if err == nil {
		t.Fatal("Start returned no error")
	}
	if err.Error() != "等待代理端口超时，请查看日志。" {
		t.Fatalf("error = %q, want the timeout message", err.Error())
	}
	state := manager.GetState("a")
	if state["status"] != "error" {
		t.Fatalf("status = %v, want error", state["status"])
	}
	manager.mu.Lock()
	restarts := manager.runtimeOfLocked("a").restarts
	manager.mu.Unlock()
	if restarts != 1 {
		t.Fatalf("restarts = %d, want 1", restarts)
	}
}

func TestRunningKernelCrashTriggersRetry(t *testing.T) {
	fixture := newFixture(t, []map[string]any{atrustInstance("a", 1080, 8888)})
	manager := fixture.manager

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	fixture.store.SaveInstance(map[string]any{
		"id":         "a",
		"httpPort":   port,
		"socksPort":  1080,
		"protocol":   "atrust",
		"server":     "vpn.example.com",
		"serverPort": 443,
		"enabled":    true,
		"name":       "测试网关",
		"autoStart":  true,
		"forwards":   []any{},
	})

	if _, err := manager.Start("a", false); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	state := manager.GetState("a")
	if state["status"] != "running" {
		t.Fatalf("status = %v, want running", state["status"])
	}

	fixture.runner.mu.Lock()
	proc := fixture.runner.procs[0]
	fixture.runner.mu.Unlock()
	proc.wait <- ExitInfo{Code: 7}

	if !waitFor(t, 2*time.Second, func() bool {
		return manager.GetState("a")["status"] == "error"
	}) {
		t.Fatalf("status = %v, want error after the crash", manager.GetState("a")["status"])
	}
	state = manager.GetState("a")
	if !strings.Contains(fmt.Sprint(state["error"]), "进程异常退出（code=7）") {
		t.Fatalf("state error = %v, want the crash message", state["error"])
	}
	manager.mu.Lock()
	restarts := manager.runtimeOfLocked("a").restarts
	next := manager.runtimeOfLocked("a").nextRetryAt
	manager.mu.Unlock()
	if restarts != 1 {
		t.Fatalf("restarts = %d, want 1", restarts)
	}
	if next == nil {
		t.Fatal("nextRetryAt is nil, want a scheduled retry")
	}
}

func TestStopKillsTheKernelAndResetsTheState(t *testing.T) {
	fixture := newFixture(t, []map[string]any{atrustInstance("a", 1080, 8888)})
	manager := fixture.manager

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	fixture.store.SaveInstance(map[string]any{
		"id":         "a",
		"httpPort":   port,
		"socksPort":  1080,
		"protocol":   "atrust",
		"server":     "vpn.example.com",
		"serverPort": 443,
		"enabled":    true,
		"name":       "测试网关",
		"autoStart":  true,
		"forwards":   []any{},
	})

	if _, err := manager.Start("a", false); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	fixture.runner.mu.Lock()
	proc := fixture.runner.procs[0]
	fixture.runner.mu.Unlock()

	if err := manager.Stop("a"); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if !proc.killedFlag() {
		t.Fatal("the kernel process was not killed")
	}
	state := manager.GetState("a")
	if state["status"] != "stopped" {
		t.Fatalf("status = %v, want stopped", state["status"])
	}
	if manager.IsRunning("a") {
		t.Fatal("IsRunning returned true after Stop")
	}
}

func TestStartRejectsDisabledInstance(t *testing.T) {
	fixture := newFixture(t, []map[string]any{atrustInstance("a", 1080, 8888)})
	fixture.store.SaveInstance(map[string]any{
		"id":         "a",
		"enabled":    false,
		"protocol":   "atrust",
		"server":     "vpn.example.com",
		"serverPort": 443,
		"socksPort":  1080,
		"httpPort":   8888,
		"name":       "测试网关",
		"forwards":   []any{},
	})
	manager := fixture.manager
	_, err := manager.Start("a", false)
	if err == nil {
		t.Fatal("Start returned no error")
	}
	var authErr *prelogin.AuthError
	if !errors.As(err, &authErr) || authErr.Code != "DISABLED" {
		t.Fatalf("error = %v, want a DISABLED AuthError", err)
	}
	if fixture.runner.processCount() != 0 {
		t.Fatal("a disabled instance must not spawn a process")
	}
}

func TestStartRejectsUnknownInstance(t *testing.T) {
	fixture := newFixture(t, []map[string]any{atrustInstance("a", 1080, 8888)})
	_, err := fixture.manager.Start("missing", false)
	if err == nil || err.Error() != "实例不存在" {
		t.Fatalf("error = %v, want 实例不存在", err)
	}
}

func TestEnsurePortsFreeDetectsConflicts(t *testing.T) {
	fixture := newFixture(t, []map[string]any{atrustInstance("a", 1080, 8888)})
	manager := fixture.manager
	manager.deps.IsPortFree = func(port int) bool { return port != 8888 }

	inst := fixture.store.FindInstance("a")
	err := manager.ensurePortsFree(inst)
	if err == nil {
		t.Fatal("ensurePortsFree returned no error")
	}
	var authErr *prelogin.AuthError
	if !errors.As(err, &authErr) || authErr.Code != "PORT_CONFLICT" {
		t.Fatalf("error = %v, want a PORT_CONFLICT AuthError", err)
	}
	want := "本机端口 8888 已被占用（HTTP），请修改实例端口设置。"
	if authErr.Message != want {
		t.Fatalf("message = %q, want %q", authErr.Message, want)
	}
}

func TestEnsurePortsFreeDetectsForwardConflicts(t *testing.T) {
	fixture := newFixture(t, []map[string]any{atrustInstance("a", 1080, 8888)})
	manager := fixture.manager
	manager.deps.IsPortFree = func(port int) bool { return port != 9000 }

	inst := fixture.store.FindInstance("a")
	inst.Forwards = []config.Forward{{Type: "tcp", LocalPort: 9000, Remote: "10.0.0.1:80"}}
	err := manager.ensurePortsFree(inst)
	if err == nil {
		t.Fatal("ensurePortsFree returned no error")
	}
	var authErr *prelogin.AuthError
	if !errors.As(err, &authErr) || authErr.Code != "PORT_CONFLICT" {
		t.Fatalf("error = %v, want a PORT_CONFLICT AuthError", err)
	}
	want := "端口转发 TCP 9000 已被占用，请修改该转发端口。"
	if authErr.Message != want {
		t.Fatalf("message = %q, want %q", authErr.Message, want)
	}
}

func TestLogRingBufferKeepsTheLastEntries(t *testing.T) {
	fixture := newFixture(t, []map[string]any{atrustInstance("a", 1080, 8888)})
	manager := fixture.manager
	inst := fixture.store.FindInstance("a")

	for i := 0; i < maxLogEntries+100; i++ {
		manager.log(inst, fmt.Sprintf("line %d", i), false)
	}
	manager.mu.Lock()
	logs := len(manager.runtimeOfLocked("a").logs)
	first := manager.runtimeOfLocked("a").logs[0]
	manager.mu.Unlock()
	if logs != maxLogEntries {
		t.Fatalf("ring buffer holds %d entries, want %d", logs, maxLogEntries)
	}
	if !strings.Contains(first, "line 100") {
		t.Fatalf("the oldest entry is %q, want the entry 100", first)
	}

	// The log file must exist and contain the same lines.
	logFile := filepath.Join(fixture.dir, "logs", "测试网关-a.log")
	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	if !strings.Contains(string(data), "line 499") {
		t.Fatalf("unexpected log file content")
	}
}

func TestLogRedactsPasswordAndSession(t *testing.T) {
	fixture := newFixture(t, []map[string]any{atrustInstance("a", 1080, 8888)})
	manager := fixture.manager
	inst := fixture.store.FindInstance("a")

	manager.mu.Lock()
	manager.runtimeOfLocked("a").twfid = "0123456789abcdef"
	manager.mu.Unlock()
	manager.log(inst, "TWFID=0123456789abcdef password=hunter2secret", false)

	tail := manager.GetLogTail("a", 10)
	if strings.Contains(tail, "0123456789abcdef") {
		t.Fatalf("the TWFID leaked into the log: %s", tail)
	}
	if strings.Contains(tail, "hunter2secret") {
		t.Fatalf("the password leaked into the log: %s", tail)
	}
}

func TestChildEnvDropsProxyAndLinkhiveVariables(t *testing.T) {
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("all_proxy", "socks5://127.0.0.1:1")
	t.Setenv("LINKHIVE_PASSWORD", "old")
	t.Setenv("LINKHIVE_TWF_ID", "old")

	fixture := newFixture(t, []map[string]any{atrustInstance("a", 1080, 8888)})
	env := fixture.manager.childEnv("twfidvalue", "passwordvalue", "")
	seen := map[string]string{}
	for _, entry := range env {
		idx := strings.Index(entry, "=")
		if idx < 0 {
			continue
		}
		seen[entry[:idx]] = entry[idx+1:]
	}
	for _, key := range []string{"http_proxy", "HTTPS_PROXY", "all_proxy"} {
		if _, ok := seen[key]; ok {
			t.Fatalf("the environment still contains %s", key)
		}
	}
	if seen["LINKHIVE_TWF_ID"] != "twfidvalue" {
		t.Fatalf("LINKHIVE_TWF_ID = %q, want twfidvalue", seen["LINKHIVE_TWF_ID"])
	}
	if seen["LINKHIVE_PASSWORD"] != "passwordvalue" {
		t.Fatalf("LINKHIVE_PASSWORD = %q, want passwordvalue", seen["LINKHIVE_PASSWORD"])
	}
	if _, ok := seen["LINKHIVE_TOTP_SECRET"]; ok {
		t.Fatal("LINKHIVE_TOTP_SECRET must not be set when the secret is empty")
	}
}

func TestAllStatesAndRuntimeOfUseTheRendererKeys(t *testing.T) {
	fixture := newFixture(t, []map[string]any{atrustInstance("a", 1080, 8888)})
	manager := fixture.manager

	states := manager.AllStates()
	state, ok := states["a"].(map[string]any)
	if !ok {
		t.Fatalf("AllStates is missing the instance a: %v", states)
	}
	wantKeys := []string{
		"id", "status", "pid", "error", "startedAt", "hasSession",
		"lastAuth", "resources", "logFile", "socksPort", "httpPort", "retryAt",
	}
	for _, key := range wantKeys {
		if _, ok := state[key]; !ok {
			t.Fatalf("the state snapshot is missing the key %s", key)
		}
	}
	if len(state) != len(wantKeys) {
		t.Fatalf("the state snapshot has %d keys, want %d", len(state), len(wantKeys))
	}
	if state["socksPort"] != 1080 || state["httpPort"] != 8888 {
		t.Fatalf("the state snapshot has the wrong ports: %v", state)
	}
	if state["hasSession"] != false {
		t.Fatalf("hasSession = %v, want false", state["hasSession"])
	}
	if state["resources"] != nil {
		t.Fatalf("resources = %v, want nil", state["resources"])
	}
	if !strings.HasSuffix(fmt.Sprint(state["logFile"]), "测试网关-a.log") {
		t.Fatalf("logFile = %v, want the slug based file name", state["logFile"])
	}
}
