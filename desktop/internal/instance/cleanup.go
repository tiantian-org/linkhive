package instance

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tiantian-org/linkhive/desktop/internal/desktoputil"
)

// leftoverCleanupScript builds the PowerShell script that terminates leftover kernels.
func leftoverCleanupScript(dataDir string) string {
	marker := strings.ReplaceAll(filepath.Join(dataDir, "generated"), `'`, `''`)
	return strings.Join([]string{
		"$ErrorActionPreference='SilentlyContinue'",
		`Get-CimInstance Win32_Process -Filter "Name='linkhive.exe'" |`,
		fmt.Sprintf(`Where-Object { $_.CommandLine -like '*%s*' } |`, marker),
		"ForEach-Object { Stop-Process -Id $_.ProcessId -Force }",
	}, " ")
}

// runPowerShellCleanupScript executes the cleanup script via PowerShell.
func runPowerShellCleanupScript(ctx context.Context, script string) error {
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
	cmd.SysProcAttr = hideWindow()
	return cmd.Run()
}

// CleanupLeftoverInstances removes orphaned VPN kernels left by a previous run.
func (m *Manager) CleanupLeftoverInstances() {
	if m.deps.DataDir == "" {
		return
	}
	if goruntime.GOOS == "darwin" {
		m.cleanupLeftoverDarwin()
		return
	}
	if goruntime.GOOS != "windows" {
		return
	}
	script := leftoverCleanupScript(m.deps.DataDir)
	m.mu.Lock()
	runner := m.cleanupScriptFn
	m.mu.Unlock()
	if runner == nil {
		runner = runPowerShellCleanupScript
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = runner(ctx, script)
	}()
}

// SanitizeLogs rewrites existing log files with stored secrets redacted.
func (m *Manager) SanitizeLogs() {
	logDir := m.logDir
	if logDir == "" {
		logDir = m.deps.LogPathBase
		if logDir == "" {
			logDir = filepath.Join(m.deps.DataDir, "logs")
		}
	}
	secrets := make([]string, 0, 8)
	if m.deps.Store != nil {
		for _, inst := range m.deps.Store.Instances() {
			for _, field := range []string{"passwordEnc", "totpSecretEnc", "twfidEnc"} {
				if value := m.secret(inst.ID, field); value != "" {
					secrets = append(secrets, value)
				}
			}
		}
	}
	m.mu.Lock()
	for _, rt := range m.runtimes {
		if rt.twfid != "" {
			secrets = append(secrets, rt.twfid)
		}
	}
	m.mu.Unlock()

	entries, err := os.ReadDir(logDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".log") {
			continue
		}
		file := filepath.Join(logDir, entry.Name())
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		text := string(raw)
		clean := desktoputil.RedactText(text, secrets)
		if clean != text {
			_ = desktoputil.WriteTextAtomic(file, clean)
		}
	}
}

// cleanupLeftoverDarwin terminates orphaned linkhive kernels whose -c config
// lives under <dataDir>/generated. It never matches VPNHub itself.
func (m *Manager) cleanupLeftoverDarwin() {
	dataDir := m.deps.DataDir
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/bin/ps", "-axo", "pid=,command=")
		out, err := cmd.Output()
		if err != nil {
			return
		}
		for _, pid := range leftoverDarwinPIDs(string(out), dataDir, os.Getpid()) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}()
}

var darwinKernelBinRe = regexp.MustCompile(`(?:^|[/\s])linkhive(?:-[^\s]+)?(?:\s|$)`)

// leftoverDarwinPIDs selects PIDs of linkhive processes whose command line
// references the generated config directory of dataDir.
func leftoverDarwinPIDs(psOutput, dataDir string, selfPID int) []int {
	pids := []int{}
	marker := filepath.Join(dataDir, "generated") + string(filepath.Separator)
	for _, line := range strings.Split(psOutput, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 0 || pid == selfPID {
			continue
		}
		if strings.Contains(trimmed, marker) && darwinKernelBinRe.MatchString(trimmed) {
			pids = append(pids, pid)
		}
	}
	return pids
}
