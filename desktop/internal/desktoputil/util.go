package desktoputil

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// RedactOptions mirrors the options object accepted by util.js redactSensitive.
type RedactOptions struct {
	// Secrets are literal values that must never appear in the output.
	Secrets []string
	// HomeDir is replaced by the HomePlaceholder when set.
	HomeDir string
	// Mask replaces every detected secret. Defaults to "***".
	Mask string
}

// HomePlaceholder replaces the user home directory in redacted output.
const HomePlaceholder = "<用户目录>"

var (
	rePNote      = regexp.MustCompile(`(?i)pNote=\S+`)
	reTWFID      = regexp.MustCompile(`(?i)\b(TWFID|twfid)\b(\s*[=:]\s*)["']?[0-9a-fA-F]{8,}["']?`)
	reSessionID  = regexp.MustCompile(`(?i)\b(Server session ID|session[_-]?id)\b(\s*[=:]\s*)["']?[0-9A-Za-z._~+/=-]{8,}["']?`)
	reHardID     = regexp.MustCompile(`(?i)\b(hid|hardid)\b(\s*[=:]\s*)["']?[0-9a-fA-F]{16,}["']?`)
	reMAC        = regexp.MustCompile(`(?i)\b([0-9A-F]{2}:){5}[0-9A-F]{2}\b`)
	reToken      = regexp.MustCompile(`(?i)\b(access[_-]?token|refresh[_-]?token|csrf[_-]?token|token)\b(\s*[=:]\s*)["']?[A-Za-z0-9._~+/=-]{8,}["']?`)
	reCredential = regexp.MustCompile(`(?i)(password|passwd|pwd|cookie|authorization)(["']?\s*[:=]\s*)["']?[^\s"',;}]+`)
)

// RedactSensitive removes passwords, session identifiers, device fingerprints,
// MAC addresses and tokens from text. The order of the substitutions matters
// and mirrors util.js exactly.
func RedactSensitive(text string, opts RedactOptions) string {
	mask := opts.Mask
	if mask == "" {
		mask = "***"
	}
	out := text
	for _, secret := range opts.Secrets {
		if secret != "" && len(secret) >= 6 {
			out = strings.ReplaceAll(out, secret, mask)
		}
	}
	out = rePNote.ReplaceAllString(out, "pNote="+mask)
	out = reTWFID.ReplaceAllString(out, "${1}${2}"+mask)
	out = reSessionID.ReplaceAllString(out, "${1}${2}"+mask)
	out = reHardID.ReplaceAllString(out, "${1}${2}"+mask)
	out = reMAC.ReplaceAllString(out, "**:**:**:**:**:**")
	out = reToken.ReplaceAllString(out, "${1}${2}"+mask)
	out = reCredential.ReplaceAllString(out, "${1}${2}"+mask)
	if opts.HomeDir != "" {
		out = strings.ReplaceAll(out, opts.HomeDir, HomePlaceholder)
	}
	return out
}

// RedactText redacts text with the default "***" mask.
func RedactText(text string, secrets []string) string {
	return RedactSensitive(text, RedactOptions{Secrets: secrets, Mask: "***"})
}

// AppendRotating appends text to file, rotating the file once it grows beyond
// maxBytes. keep describes how many rotated generations are kept.
func AppendRotating(file string, text string, maxBytes int64, keep int) {
	if maxBytes <= 0 {
		maxBytes = 2 * 1024 * 1024
	}
	if keep <= 0 {
		keep = 2
	}
	_ = EnsureDir(dirOf(file))
	if info, err := statFile(file); err == nil && info.Size() > maxBytes {
		for i := keep - 1; i >= 1; i-- {
			from := fmt.Sprintf("%s.%d", file, i)
			to := fmt.Sprintf("%s.%d", file, i+1)
			if _, err := statFile(from); err == nil {
				_ = renameQuiet(from, to)
			}
		}
		_ = renameQuiet(file, file+".1")
	}
	f, err := openAppend(file)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(text)
}

// ShortError trims an error message to 500 characters.
func ShortError(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if len(msg) > 500 {
		return msg[:500] + "…"
	}
	return msg
}

// Sleep waits for the given duration unless ctx is cancelled first.
func Sleep(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

// IsPortFree reports whether the TCP port can be bound on host.
func IsPortFree(port int, host string) (bool, error) {
	if host == "" {
		host = "127.0.0.1"
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false, nil
	}
	_ = ln.Close()
	return true, nil
}

// IsPortListening reports whether something accepts connections on host:port.
func IsPortListening(port int, host string, timeout time.Duration) bool {
	if host == "" {
		host = "127.0.0.1"
	}
	if timeout <= 0 {
		timeout = 800 * time.Millisecond
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// WaitForPort polls host:port until it accepts connections or the timeout ends.
func WaitForPort(port int, host string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if IsPortListening(port, host, 800*time.Millisecond) {
			return true
		}
		time.Sleep(400 * time.Millisecond)
	}
	return false
}

// CmdResult captures the outcome of an external command.
type CmdResult struct {
	Stdout string
	Stderr string
	Code   int
}

// ExecFile runs an external command and returns its captured output.
func ExecFile(ctx context.Context, file string, args []string, timeout time.Duration) (CmdResult, error) {
	cmd := exec.CommandContext(ctx, file, args...)
	cmd.SysProcAttr = hideWindow()
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	result := CmdResult{Stdout: stdout.String(), Stderr: stderr.String()}
	if err != nil {
		var exitErr *exec.ExitError
		if errorsAs(err, &exitErr) {
			result.Code = exitErr.ExitCode()
			return result, err
		}
		return result, err
	}
	return result, nil
}
