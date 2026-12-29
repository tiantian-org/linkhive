package hardid

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// CommandRunner executes an external command and returns its standard
// output. It is injectable so that the unit tests never touch the real
// machine.
type CommandRunner func(name string, args []string) (string, error)

// commandRunner is the runner used to query the local machine.
var commandRunner CommandRunner = defaultCommandRunner

// SetCommandRunner replaces the runner used to query the local machine and
// returns a function that restores the previous one. It exists for the unit
// tests.
func SetCommandRunner(runner CommandRunner) func() {
	previous := commandRunner
	if runner == nil {
		runner = defaultCommandRunner
	}
	commandRunner = runner
	return func() {
		commandRunner = previous
	}
}

// The PowerShell snippets of the official client. They are copied verbatim so
// that the collected values stay comparable.
const (
	diskSerialScript = "$d=Get-CimInstance Win32_DiskDrive | Sort-Object Index | Where-Object { $_.SerialNumber } | Select-Object -First 1; if($d){$d.SerialNumber}"

	volumeSerialScript = `Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Sort-Object DeviceID | Where-Object { $_.VolumeSerialNumber } | Select-Object -First 1 -ExpandProperty VolumeSerialNumber`

	defaultRouteScript = "$ErrorActionPreference='SilentlyContinue';" +
		"$r=Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object { [int]$_.RouteMetric + [int]$_.ifMetric } | Select-Object -First 1;" +
		"if($r){$a=Get-NetAdapter -InterfaceIndex $r.ifIndex; if($a -and $a.MacAddress){$a.MacAddress; exit}};" +
		`$c=Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True AND DefaultIPGateway IS NOT NULL" | Sort-Object { [int]$_.IPConnectionMetric } | Select-Object -First 1;` +
		"if($c -and $c.MACAddress){$c.MACAddress}"
)

// runPowerShell executes a script and returns its trimmed output. A failing
// command yields an empty string, exactly like the Electron implementation.
func runPowerShell(runner CommandRunner, script string) string {
	if runner == nil {
		return ""
	}
	out, err := runner(powerShellPath(), []string{"-NoProfile", "-NonInteractive", "-Command", script})
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// powerShellPath returns the path of the Windows PowerShell executable.
func powerShellPath() string {
	if root := os.Getenv("SystemRoot"); root != "" {
		return filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	}
	return "powershell.exe"
}

// defaultCommandRunner runs a command with a five second timeout and without
// opening a console window.
func defaultCommandRunner(name string, args []string) (string, error) {
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		return "", errors.New("hardid: 本机信息只能在 Windows 或 macOS 上读取")
	}
	if runtime.GOOS != "windows" && strings.HasSuffix(strings.ToLower(name), "powershell.exe") {
		return "", errors.New("hardid: macOS 不使用 PowerShell")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, name, args...)
	command.SysProcAttr = hiddenSysProcAttr()
	out, err := command.Output()
	return string(out), err
}
