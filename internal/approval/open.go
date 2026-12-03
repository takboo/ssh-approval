package approval

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type OpenOptions struct {
	Via       string
	Host      string
	SSHConfig string
	StateDir  string
	TTL       time.Duration
	Timeout   time.Duration
}

// Open initiates a two-hop OpenSSH callback from the approver and returns a
// validated task ID once receive signals readiness.
func Open(ctx context.Context, opts OpenOptions) (string, error) {
	if err := ValidateAlias("via", opts.Via); err != nil {
		return "", err
	}
	if err := ValidateAlias("host", opts.Host); err != nil {
		return "", err
	}
	ttl := opts.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if err := ValidateTTL(ttl); err != nil {
		return "", err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 25 * time.Second
	}

	stateDir := ResolveStateDir(opts.StateDir)
	taskID, err := GenerateTaskID()
	if err != nil {
		return "", err
	}
	token, err := GenerateToken()
	if err != nil {
		return "", err
	}

	taskDir, err := CreateOwnedTaskDir(stateDir, taskID)
	if err != nil {
		return "", err
	}

	rollback := func(cause error) (string, error) {
		_ = os.Remove(filepath.Join(taskDir, ReadySockName))
		if _, closeErr := Close(context.Background(), CloseOptions{TaskID: taskID, StateDir: stateDir}); closeErr != nil {
			retryCmd := "ssh-approval close " + taskID
			if opts.StateDir != "" {
				retryCmd += " --state-dir " + shellQuote(opts.StateDir)
			}
			return "", fmt.Errorf("%w (rollback for %s failed: %v; retry with: %s)", cause, taskID, closeErr, retryCmd)
		}
		return "", cause
	}

	ttlSec := TTLSeconds(ttl)
	now := time.Now().UTC()
	state := &TaskState{
		Version:         StateVersion,
		TaskID:          taskID,
		Status:          StatusPending,
		Via:             opts.Via,
		Host:            opts.Host,
		SSHConfig:       opts.SSHConfig,
		DefaultAuthSock: os.Getenv("SSH_AUTH_SOCK"),
		TokenSHA256:     HashToken(token),
		CreatedAt:       now,
		ExpiresAt:       now.Add(time.Duration(ttlSec) * time.Second),
	}
	if err := WriteStateAtomic(taskDir, state); err != nil {
		return rollback(err)
	}

	readySock := filepath.Join(taskDir, ReadySockName)
	readyLn, err := listenPrivateUnix(readySock)
	if err != nil {
		return rollback(fmt.Errorf("listen readiness socket: %w", err))
	}
	defer func() {
		_ = readyLn.Close()
		_ = os.Remove(readySock)
	}()

	readyCh := make(chan error, 1)
	go func() {
		readyCh <- waitReadySignal(readyLn)
	}()

	remoteCmd := fmt.Sprintf("open %s %s %s %s", taskID, token, opts.Host, strconv.Itoa(ttlSec))

	sshArgs := make([]string, 0, 34)
	if opts.SSHConfig != "" {
		sshArgs = append(sshArgs, "-F", opts.SSHConfig)
	}
	sshArgs = append(sshArgs,
		"-o", "IdentityAgent=none",
		"-o", "ForwardAgent=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "BatchMode=yes",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "ControlPersist=no",
		"-o", "PreferredAuthentications=publickey",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "GSSAPIAuthentication=no",
		"-o", "ProxyJump=none",
		"-o", "ProxyCommand=none",
		"-o", "PKCS11Provider=none",
		"-o", "ForkAfterAuthentication=no",
		"-o", "ConnectTimeout=15",
		"--", opts.Via, remoteCmd,
	)

	openCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := validateTriggerSSH(openCtx, sshArgs); err != nil {
		msg := strings.ReplaceAll(err.Error(), token, "<redacted>")
		return rollback(fmt.Errorf("trigger ssh policy check failed: %s", msg))
	}

	cmd := exec.CommandContext(openCtx, "ssh", sshArgs...)
	cmd.Env = stripEnvKeys(os.Environ(), "SSH_AUTH_SOCK")
	var triggerOut bytes.Buffer
	cmd.Stdout = &triggerOut
	cmd.Stderr = &triggerOut

	if err := cmd.Start(); err != nil {
		return rollback(fmt.Errorf("start trigger ssh: %w", err))
	}

	sshDone := make(chan error, 1)
	go func() {
		sshDone <- cmd.Wait()
	}()

	var readyErr error
	var sshErr error
	sshFinished := false

	select {
	case readyErr = <-readyCh:
		if readyErr != nil {
			cancel()
			<-sshDone
			return rollback(fmt.Errorf("callback readiness failed: %w", readyErr))
		}
	case sshErr = <-sshDone:
		sshFinished = true
		if sshErr != nil {
			_ = readyLn.Close()
			msg := strings.ReplaceAll(sanitizeCommandError(sshErr, triggerOut.String()), token, "<redacted>")
			return rollback(fmt.Errorf("approver trigger failed: %s", msg))
		}
		select {
		case readyErr = <-readyCh:
			if readyErr != nil {
				return rollback(fmt.Errorf("callback readiness failed: %w", readyErr))
			}
		case <-time.After(5 * time.Second):
			_ = readyLn.Close()
			return rollback(errors.New("timed out waiting for callback receive readiness"))
		case <-openCtx.Done():
			_ = readyLn.Close()
			return rollback(errors.New("timed out waiting for callback receive readiness"))
		}
	case <-openCtx.Done():
		_ = readyLn.Close()
		<-sshDone
		if ctx.Err() != nil {
			return rollback(ctx.Err())
		}
		return rollback(errors.New("timed out waiting for approver callback"))
	}

	if !sshFinished {
		select {
		case sshErr = <-sshDone:
		case <-time.After(5 * time.Second):
			cancel()
			sshErr = <-sshDone
		}
		if sshErr != nil {
			msg := strings.ReplaceAll(sanitizeCommandError(sshErr, triggerOut.String()), token, "<redacted>")
			return rollback(fmt.Errorf("approver trigger exited with error: %s", msg))
		}
	}

	st, err := ReadState(taskDir, taskID)
	if err != nil || st.Status != StatusReady {
		return rollback(errors.New("task did not reach ready state"))
	}
	if err := sendControlCommand(filepath.Join(taskDir, ControlSockName), "ping", 2*time.Second); err != nil {
		return rollback(fmt.Errorf("task control channel check failed: %w", err))
	}
	return taskID, nil
}

func waitReadySignal(ln net.Listener) error {
	conn, err := ln.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(io.LimitReader(conn, 256)).ReadString('\n')
	if err != nil {
		return err
	}
	if strings.TrimSpace(line) != "READY" {
		return fmt.Errorf("unexpected readiness signal %q", strings.TrimSpace(line))
	}
	return nil
}

func sanitizeCommandError(err error, output string) string {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line != "" {
			if len(line) > 200 {
				line = line[:200] + "..."
			}
			return line
		}
	}
	return err.Error()
}
