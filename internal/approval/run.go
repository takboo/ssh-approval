package approval

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type RunOptions struct {
	TaskID    string
	StateDir  string
	SSHConfig string
	Program   string
	Args      []string
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
}

type SSHExecOptions struct {
	TaskID    string
	StateDir  string
	SSHConfig string
	RunLease  string
	Args      []string
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
}

func publicControlReason(msg string) string {
	switch msg {
	case "task expired",
		"task agent socket unavailable",
		"forwarded agent socket unavailable",
		"forwarded agent unresponsive":
		return msg
	default:
		return "task session is not active"
	}
}

func checkTaskAvailability(ctx context.Context, taskDir string, state *TaskState, now time.Time) (string, error) {
	if state.Status != StatusReady {
		reason := fmt.Sprintf("task is not ready (status=%s)", state.Status)
		return reason, fmt.Errorf("task %s is not ready (status=%s)", state.TaskID, state.Status)
	}
	if !now.Before(state.ExpiresAt) {
		return "task has expired", fmt.Errorf("task %s has expired", state.TaskID)
	}
	wantAgentSock := filepath.Join(taskDir, AgentSockName)
	if state.AgentSock != wantAgentSock {
		return "task has unexpected agent socket path", fmt.Errorf("task %s has unexpected agent socket path", state.TaskID)
	}
	if SameSocketFile(state.AgentSock, state.DefaultAuthSock) {
		return "task agent socket matches local default agent", fmt.Errorf("task %s agent socket matches local default agent", state.TaskID)
	}
	if err := VerifySocketIdentity(state.AgentSock, state.AgentSockDev, state.AgentSockIno); err != nil {
		return "task agent socket unavailable", fmt.Errorf("task %s agent socket unavailable: %w", state.TaskID, err)
	}
	if !IsForwardedAgentName(state.ForwardedSock) {
		return "task has invalid forwarded agent path", fmt.Errorf("task %s has invalid forwarded agent path", state.TaskID)
	}
	if SameSocketFile(state.ForwardedSock, state.DefaultAuthSock) {
		return "task forwarded socket matches local default agent", fmt.Errorf("task %s forwarded socket matches local default agent", state.TaskID)
	}
	if err := VerifySocketIdentity(state.ForwardedSock, state.ForwardedSockDev, state.ForwardedSockIno); err != nil {
		return "task forwarded agent unavailable", fmt.Errorf("task %s forwarded agent unavailable: %w", state.TaskID, err)
	}

	ctrlSock := filepath.Join(taskDir, ControlSockName)
	if err := sendControlCommandContext(ctx, ctrlSock, "ping", 3*time.Second); err != nil {
		if ctx != nil && ctx.Err() != nil {
			return "", fmt.Errorf("task %s is not active: %w", state.TaskID, err)
		}
		var ctrlErr *controlResponseError
		if errors.As(err, &ctrlErr) {
			return publicControlReason(ctrlErr.msg), fmt.Errorf("task %s is not active: %w", state.TaskID, err)
		}
		return "task session is not active", fmt.Errorf("task %s is not active: %w", state.TaskID, err)
	}
	if !time.Now().UTC().Before(state.ExpiresAt) {
		return "task has expired", fmt.Errorf("task %s has expired", state.TaskID)
	}
	return "", nil
}

func loadAndVerifyActiveTask(ctx context.Context, stateDir, taskID string) (*TaskState, error) {
	if err := ValidateTaskID(taskID); err != nil {
		return nil, err
	}
	taskDir, err := VerifyOwnedTaskDir(stateDir, taskID)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("task %s is closed or does not exist", taskID)
		}
		return nil, fmt.Errorf("verify task %s: %w", taskID, err)
	}

	state, err := ReadState(taskDir, taskID)
	if err != nil {
		return nil, fmt.Errorf("read task %s state: %w", taskID, err)
	}
	if _, err := checkTaskAvailability(ctx, taskDir, state, time.Now().UTC()); err != nil {
		return nil, err
	}
	return state, nil
}

// Run executes a command bound to an active, unexpired task's forwarded agent
// socket with anti-fallback SSH preflight and environment, returning the child
// exit code.
func Run(ctx context.Context, opts RunOptions) (int, error) {
	if opts.Program == "" {
		return 1, errors.New("command program is required")
	}
	stateDir := ResolveStateDir(opts.StateDir)
	state, err := loadAndVerifyActiveTask(ctx, stateDir, opts.TaskID)
	if err != nil {
		return 1, err
	}

	if filepath.Base(opts.Program) == "ssh" {
		return runGuardedSSH(ctx, state, opts.SSHConfig, opts.Args, opts.Stdin, opts.Stdout, opts.Stderr)
	}

	gitSSHConfig := opts.SSHConfig
	if gitSSHConfig == "" {
		gitSSHConfig = state.SSHConfig
	}
	lease, err := newSSHRunLease()
	if err != nil {
		return 1, err
	}
	defer lease.remove()
	stop, err := lease.listen(ctx)
	if err != nil {
		return 1, err
	}
	defer stop()
	gitSSHCmd, err := buildGitSSHExecCommand(opts.TaskID, stateDir, gitSSHConfig, lease.path)
	if err != nil {
		return 1, err
	}

	cmd := exec.CommandContext(ctx, opts.Program, opts.Args...)
	cmd.Stdin = opts.Stdin
	cmd.Stdout = opts.Stdout
	cmd.Stderr = opts.Stderr
	cmd.Env = buildChildEnv(os.Environ(), state.AgentSock, gitSSHCmd)

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 1, err
	}
	return 0, nil
}

// SSHExec is invoked via GIT_SSH_COMMAND to apply the same active-task checks
// and `ssh -G` preflight guard to every Git-spawned SSH connection.
func SSHExec(ctx context.Context, opts SSHExecOptions) (int, error) {
	if opts.RunLease != "" {
		ownerCtx, stop, err := joinSSHRunLease(ctx, opts.RunLease)
		if err != nil {
			return 1, err
		}
		defer stop()
		ctx = ownerCtx
	}
	stateDir := ResolveStateDir(opts.StateDir)
	state, err := loadAndVerifyActiveTask(ctx, stateDir, opts.TaskID)
	if err != nil {
		return 1, err
	}
	return runGuardedSSH(ctx, state, opts.SSHConfig, opts.Args, opts.Stdin, opts.Stdout, opts.Stderr)
}

func runGuardedSSH(ctx context.Context, state *TaskState, optsSSHConfig string, userArgs []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		return 1, err
	}
	sshPath, err = filepath.Abs(sshPath)
	if err != nil {
		return 1, err
	}
	config := optsSSHConfig
	if config == "" {
		config = state.SSHConfig
	}
	env := append(stripEnvKeys(os.Environ(), "SSH_AUTH_SOCK"), "SSH_AUTH_SOCK="+state.AgentSock)
	var scripts sshJumpScripts
	defer scripts.remove()
	injected, err := prepareBusinessSSH(ctx, sshPath, state.AgentSock, config, userArgs, env, &scripts)
	if err != nil {
		return 1, fmt.Errorf("ssh policy check failed: %w", err)
	}

	cmd := exec.CommandContext(ctx, sshPath, injected...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Env = env
	if scripts.dir != "" {
		stop, err := scripts.lease.listen(ctx)
		if err != nil {
			return 1, err
		}
		defer stop()
		cmd.Env = posixSSHEnv(env)
		cmd.WaitDelay = 2 * time.Second
	}

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 1, err
	}
	return 0, nil
}

func buildGitSSHExecCommand(taskID, stateDir, sshConfig, lease string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve executable for GIT_SSH_COMMAND: %w", err)
	}
	parts := []string{
		shellQuote(exe),
		"ssh-exec",
		"--task", shellQuote(taskID),
		"--state-dir", shellQuote(stateDir),
		"--run-lease", shellQuote(lease),
	}
	if sshConfig != "" {
		parts = append(parts, "--ssh-config", shellQuote(sshConfig))
	}
	parts = append(parts, "--")
	return strings.Join(parts, " "), nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func buildChildEnv(base []string, agentSock, gitSSHCmd string) []string {
	env := stripEnvKeys(base, "SSH_AUTH_SOCK", "GIT_SSH_COMMAND")
	env = append(env, "SSH_AUTH_SOCK="+agentSock)
	env = append(env, "GIT_SSH_COMMAND="+gitSSHCmd)
	return env
}
