//go:build darwin

package instance

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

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
