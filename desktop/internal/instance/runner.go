package instance

import (
	"bufio"
	"context"
	"io"
	"os/exec"
	"strings"
)

// execRunner starts the VPN kernel with os/exec.
type execRunner struct{}

// execProcess is a child process managed by execRunner.
type execProcess struct {
	cmd      *exec.Cmd
	stdoutCh chan string
	stderrCh chan string
	waitCh   chan ExitInfo
}

// Start launches the child process described by spec.
func (execRunner) Start(spec Spec) (Process, error) {
	cmd := exec.Command(spec.Binary, spec.Args...)
	cmd.Env = spec.Env
	cmd.Dir = spec.Dir
	cmd.SysProcAttr = hideWindow()

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	proc := &execProcess{
		cmd:      cmd,
		stdoutCh: make(chan string, 256),
		stderrCh: make(chan string, 256),
		waitCh:   make(chan ExitInfo, 1),
	}
	readers := make(chan struct{}, 2)
	go scanLines(stdout, proc.stdoutCh, readers)
	go scanLines(stderr, proc.stderrCh, readers)
	go func() {
		// Wait must not run before the pipes were drained, otherwise the
		// tail of the output would be lost.
		<-readers
		<-readers
		err := cmd.Wait()
		proc.waitCh <- exitInfoOf(cmd, err)
		close(proc.waitCh)
	}()
	return proc, nil
}

// PID returns the process id of the child.
func (p *execProcess) PID() int {
	if p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

// Kill terminates the child process.
func (p *execProcess) Kill() error {
	if p.cmd.Process == nil {
		return nil
	}
	return p.cmd.Process.Kill()
}

// Wait returns the channel that receives the exit information.
func (p *execProcess) Wait() <-chan ExitInfo {
	return p.waitCh
}

// Stdout returns the line oriented standard output channel.
func (p *execProcess) Stdout() <-chan string {
	return p.stdoutCh
}

// Stderr returns the line oriented standard error channel.
func (p *execProcess) Stderr() <-chan string {
	return p.stderrCh
}

// scanLines forwards the lines of a stream into out. The scanner buffer is
// raised to 1 MiB so that a very long kernel log line does not silently drop
// the rest of the output.
func scanLines(reader io.Reader, out chan<- string, done chan<- struct{}) {
	defer func() { done <- struct{}{} }()
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		out <- scanner.Text()
	}
	close(out)
}

// runBinaryVersion runs the kernel with -version and returns its output.
func runBinaryVersion(ctx context.Context, binary string) (string, error) {
	cmd := exec.CommandContext(ctx, binary, "-version")
	cmd.SysProcAttr = hideWindow()
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// trimVersion cuts the version string to the length the Electron build used.
func trimVersion(text string) string {
	version := strings.TrimSpace(text)
	if len(version) > 120 {
		return version[:120]
	}
	return version
}
