package instance

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tiantian-org/linkhive/desktop/internal/config"
	"github.com/tiantian-org/linkhive/desktop/internal/prelogin"
)

func newEasyConnectCancelFixture(t *testing.T, depsMutator func(*Deps)) (*Manager, *fakeRunner) {
	t.Helper()
	dir := t.TempDir()
	store := writeStore(t, dir, []map[string]any{{
		"id":         "ec1",
		"name":       "EC Gateway",
		"enabled":    true,
		"protocol":   "easyconnect",
		"server":     "127.0.0.1",
		"serverPort": 443,
		"username":   "alice",
		"socksPort":  11080,
		"httpPort":   18888,
		"forwards":   []any{},
	}})
	runner := &fakeRunner{}
	deps := Deps{
		DataDir:    dir,
		BinaryPath: "linkhive",
		Store:      store,
		Runner:     runner,
		IsPortFree: func(port int) bool { return true },
	}
	if depsMutator != nil {
		depsMutator(&deps)
	}
	manager := NewManager(deps)
	manager.retryDelayFn = func(attempt int) int { return 60 * 1000 }
	manager.portCheck = func(port int, host string) bool { return true }
	manager.portPollInterval = 5 * time.Millisecond
	manager.portWaitTimeout = 2 * time.Second
	t.Cleanup(func() { _ = manager.StopAll() })
	return manager, runner
}

func TestStopDuringPreloginPreventsChildStart(t *testing.T) {
	entered := make(chan struct{})
	manager, runner := newEasyConnectCancelFixture(t, func(deps *Deps) {
		deps.PreloginLogin = func(ctx context.Context, opts prelogin.LoginOptions) (*prelogin.LoginResult, error) {
			close(entered)
			select {
			case <-ctx.Done():
			case <-time.After(300 * time.Millisecond):
			}
			// Simulate a gateway call that ignores cancellation and succeeds late.
			return &prelogin.LoginResult{Twfid: "TWFID-LATE", Via: "password", RCXML: "<Resource></Resource>"}, nil
		}
	})

	done := make(chan error, 1)
	go func() {
		_, err := manager.Start("ec1", false)
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("prelogin was not entered")
	}
	if err := manager.Stop("ec1"); err != nil {
		t.Fatalf("stop: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start returned error after user Stop: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Start did not finish after Stop")
	}

	if count := runner.processCount(); count != 0 {
		t.Fatalf("Runner.Start called %d times after Stop during prelogin, want 0", count)
	}
	state := manager.GetState("ec1")
	if state["status"] != "stopped" {
		t.Fatalf("status = %v, want stopped (state=%v)", state["status"], state)
	}
	if state["retryAt"] != nil {
		t.Fatalf("retryAt = %v, want nil", state["retryAt"])
	}
	manager.mu.Lock()
	timers := len(manager.retryTimer)
	desired := manager.desired["ec1"]
	manager.mu.Unlock()
	if timers != 0 || desired {
		t.Fatalf("retryTimer count = %d, desired = %v; want 0 and false", timers, desired)
	}
}

func TestRequestCodeCancelledOnStopReturnsAuthCancelled(t *testing.T) {
	promptStarted := make(chan struct{})
	releasePrompt := make(chan struct{})
	otpResult := make(chan error, 1)
	manager, runner := newEasyConnectCancelFixture(t, func(deps *Deps) {
		deps.RequestAuthCode = func(inst config.Instance, challenge prelogin.Challenge) (string, error) {
			close(promptStarted)
			<-releasePrompt
			return "123456", nil
		}
		deps.PreloginLogin = func(ctx context.Context, opts prelogin.LoginOptions) (*prelogin.LoginResult, error) {
			type res struct {
				code string
				err  error
			}
			ch := make(chan res, 1)
			go func() {
				code, err := opts.RequestCode(prelogin.Challenge{Kind: "token", MaxAttempts: 3})
				ch <- res{code: code, err: err}
			}()
			select {
			case r := <-ch:
				otpResult <- r.err
				return nil, r.err
			case <-time.After(500 * time.Millisecond):
				err := errors.New("RequestCode did not unblock after Stop")
				otpResult <- err
				return nil, err
			}
		}
	})
	defer close(releasePrompt)

	startDone := make(chan error, 1)
	go func() {
		_, err := manager.Start("ec1", false)
		startDone <- err
	}()
	select {
	case <-promptStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("auth prompt was not started")
	}
	if err := manager.Stop("ec1"); err != nil {
		t.Fatalf("stop: %v", err)
	}

	var otpErr error
	select {
	case otpErr = <-otpResult:
	case <-time.After(2 * time.Second):
		t.Fatal("OTP result was not produced")
	}
	var authErr *prelogin.AuthError
	if !errors.As(otpErr, &authErr) || authErr.Code != "AUTH_CANCELLED" {
		t.Fatalf("RequestCode error = %v (%T), want *prelogin.AuthError with Code AUTH_CANCELLED", otpErr, otpErr)
	}
	if ShouldAutoRetry(otpErr) {
		t.Fatalf("AUTH_CANCELLED error must not auto-retry: %v", otpErr)
	}

	select {
	case <-startDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not finish after cancel")
	}
	if count := runner.processCount(); count != 0 {
		t.Fatalf("Runner.Start called %d times, want 0", count)
	}
	state := manager.GetState("ec1")
	if state["status"] != "stopped" || state["retryAt"] != nil {
		t.Fatalf("final state status = %v retryAt = %v, want stopped and nil", state["status"], state["retryAt"])
	}
}

func TestPreloginAuthErrorContract(t *testing.T) {
	t.Run("AUTH_TIMEOUT does not schedule retry", func(t *testing.T) {
		manager, runner := newEasyConnectCancelFixture(t, func(deps *Deps) {
			deps.PreloginLogin = func(ctx context.Context, opts prelogin.LoginOptions) (*prelogin.LoginResult, error) {
				return nil, &prelogin.AuthError{Code: "AUTH_TIMEOUT", Message: "动态口令输入超时"}
			}
		})
		_, err := manager.Start("ec1", false)
		if err == nil {
			t.Fatal("expected AUTH_TIMEOUT error")
		}
		if ShouldAutoRetry(err) {
			t.Fatalf("AUTH_TIMEOUT must not auto-retry: %v", err)
		}
		state := manager.GetState("ec1")
		if state["retryAt"] != nil {
			t.Fatalf("retryAt = %v, want nil", state["retryAt"])
		}
		if state["status"] == "running" || state["status"] == "starting" || state["status"] == "auth" {
			t.Fatalf("unexpected status after AUTH_TIMEOUT: %v", state["status"])
		}
		manager.mu.Lock()
		timers := len(manager.retryTimer)
		manager.mu.Unlock()
		if timers != 0 || runner.processCount() != 0 {
			t.Fatalf("retry timers = %d, processes = %d; want 0 and 0", timers, runner.processCount())
		}
	})

	t.Run("AUTH_CANCELLED ends stopped without retry", func(t *testing.T) {
		manager, runner := newEasyConnectCancelFixture(t, func(deps *Deps) {
			deps.PreloginLogin = func(ctx context.Context, opts prelogin.LoginOptions) (*prelogin.LoginResult, error) {
				return nil, &prelogin.AuthError{Code: "AUTH_CANCELLED", Message: "已取消"}
			}
		})
		state, err := manager.Start("ec1", false)
		if err != nil {
			t.Fatalf("Start error = %v, want nil for AUTH_CANCELLED", err)
		}
		if state["status"] != "stopped" || state["retryAt"] != nil {
			t.Fatalf("status = %v retryAt = %v, want stopped and nil", state["status"], state["retryAt"])
		}
		manager.mu.Lock()
		desired := manager.desired["ec1"]
		timers := len(manager.retryTimer)
		manager.mu.Unlock()
		if desired || timers != 0 || runner.processCount() != 0 {
			t.Fatalf("desired = %v, timers = %d, procs = %d; want false, 0, 0", desired, timers, runner.processCount())
		}
	})
}

func TestRequestAuthCodePreservesAuthError(t *testing.T) {
	manager, _ := newEasyConnectCancelFixture(t, func(deps *Deps) {
		deps.RequestAuthCode = func(inst config.Instance, challenge prelogin.Challenge) (string, error) {
			return "", &prelogin.AuthError{Code: "AUTH_TIMEOUT", Message: "输入超时"}
		}
	})
	inst := manager.findInstance("ec1")
	_, err := manager.requestAuthCode(inst, prelogin.Challenge{Kind: "token"})
	var authErr *prelogin.AuthError
	if !errors.As(err, &authErr) || authErr.Code != "AUTH_TIMEOUT" {
		t.Fatalf("requestAuthCode error = %v (%T), want *prelogin.AuthError AUTH_TIMEOUT", err, err)
	}
}
