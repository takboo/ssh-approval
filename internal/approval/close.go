package approval

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type CloseOptions struct {
	TaskID   string
	StateDir string
}

type CloseResult struct {
	AlreadyAbsent bool
}

// Close tears down an owned task, signals its receive session to exit, waits
// for sshd to unlink the forwarded agent socket, and removes the task dir.
// If ownership is ambiguous or the forwarded socket remains present after
// timeout, Close preserves the task directory and returns a non-zero error.
func Close(ctx context.Context, opts CloseOptions) (CloseResult, error) {
	if err := ValidateTaskID(opts.TaskID); err != nil {
		return CloseResult{}, err
	}
	stateDir := ResolveStateDir(opts.StateDir)

	if err := VerifyOwnedDir(stateDir); err != nil {
		if os.IsNotExist(err) {
			return CloseResult{AlreadyAbsent: true}, nil
		}
		return CloseResult{}, fmt.Errorf("verify state directory: %w", err)
	}

	taskDir, err := VerifyOwnedTaskDir(stateDir, opts.TaskID)
	if err != nil {
		if os.IsNotExist(err) {
			return CloseResult{AlreadyAbsent: true}, nil
		}
		return CloseResult{}, fmt.Errorf("verify task directory: %w", err)
	}

	var fwdSock string
	var fwdDev, fwdIno uint64
	st, readErr := ReadState(taskDir, opts.TaskID)
	if readErr != nil && !os.IsNotExist(readErr) {
		return CloseResult{}, fmt.Errorf("read task state: %w", readErr)
	}
	if st != nil {
		fwdSock = st.ForwardedSock
		fwdDev = st.ForwardedSockDev
		fwdIno = st.ForwardedSockIno
	}

	ctrlSock := filepath.Join(taskDir, ControlSockName)
	signaled := sendControlCommand(ctrlSock, "close", 2*time.Second) == nil

	if signaled && fwdSock == "" {
		if st2, err2 := ReadState(taskDir, opts.TaskID); err2 == nil && st2 != nil {
			fwdSock = st2.ForwardedSock
			fwdDev = st2.ForwardedSockDev
			fwdIno = st2.ForwardedSockIno
		}
	}

	if fwdSock != "" {
		gone := waitUntil(ctx, 2*time.Second, func() bool {
			return VerifySocketIdentity(fwdSock, fwdDev, fwdIno) != nil
		})
		if !gone {
			return CloseResult{}, fmt.Errorf("forwarded agent socket %q remained active after close", fwdSock)
		}
	}

	if err := RemoveOwnedTaskDir(stateDir, opts.TaskID); err != nil && !os.IsNotExist(err) {
		return CloseResult{}, fmt.Errorf("clean up task directory: %w", err)
	}
	return CloseResult{AlreadyAbsent: false}, nil
}

func waitUntil(ctx context.Context, timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		select {
		case <-ctx.Done():
			return cond()
		case <-time.After(25 * time.Millisecond):
		}
	}
	return cond()
}
