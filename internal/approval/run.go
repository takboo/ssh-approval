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
	Args      []string
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
}

func loadAndVerifyActiveTask(stateDir, taskID string) (*TaskState, error) {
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
	if state.Status != StatusReady {
		return nil, fmt.Errorf("task %s is not ready (status=%s)", taskID, state.Status)
	}
	if !time.Now().UTC().Before(state.ExpiresAt) {
		return nil, fmt.Errorf("task %s has expired", taskID)
	}
	wantAgentSock := filepath.Join(taskDir, AgentSockName)
	if state.AgentSock != wantAgentSock {
		return nil, fmt.Errorf("task %s has unexpected agent socket path", taskID)
	}
	if SameSocketFile(state.AgentSock, state.DefaultAuthSock) {
		return nil, fmt.Errorf("task %s agent socket matches local default agent", taskID)
	}
	if err := VerifySocketIdentity(state.AgentSock, state.AgentSockDev, state.AgentSockIno); err != nil {
		return nil, fmt.Errorf("task %s agent socket unavailable: %w", taskID, err)
	}
	if !IsForwardedAgentName(state.ForwardedSock) {
		return nil, fmt.Errorf("task %s has invalid forwarded agent path", taskID)
	}
	if SameSocketFile(state.ForwardedSock, state.DefaultAuthSock) {
		return nil, fmt.Errorf("task %s forwarded socket matches local default agent", taskID)
	}
	if err := VerifySocketIdentity(state.ForwardedSock, state.ForwardedSockDev, state.ForwardedSockIno); err != nil {
		return nil, fmt.Errorf("task %s forwarded agent unavailable: %w", taskID, err)
	}

	ctrlSock := filepath.Join(taskDir, ControlSockName)
	if err := sendControlCommand(ctrlSock, "ping", 3*time.Second); err != nil {
		return nil, fmt.Errorf("task %s is not active: %w", taskID, err)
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
	state, err := loadAndVerifyActiveTask(stateDir, opts.TaskID)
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
	gitSSHCmd, err := buildGitSSHExecCommand(opts.TaskID, stateDir, gitSSHConfig)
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
	stateDir := ResolveStateDir(opts.StateDir)
	state, err := loadAndVerifyActiveTask(stateDir, opts.TaskID)
	if err != nil {
		return 1, err
	}
	return runGuardedSSH(ctx, state, opts.SSHConfig, opts.Args, opts.Stdin, opts.Stdout, opts.Stderr)
}

func runGuardedSSH(ctx context.Context, state *TaskState, optsSSHConfig string, userArgs []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	antiOpts := antiFallbackSSHOptions(state.AgentSock)
	injected := make([]string, 0, len(antiOpts)+2+len(userArgs))
	injected = append(injected, antiOpts...)

	if !callerHasSSHConfigFlag(userArgs) {
		effectiveCfg := optsSSHConfig
		if effectiveCfg == "" {
			effectiveCfg = state.SSHConfig
		}
		if effectiveCfg != "" {
			injected = append(injected, "-F", effectiveCfg)
		}
	}
	injected = append(injected, userArgs...)

	if err := validateGuardedSSH(ctx, injected, state.AgentSock); err != nil {
		return 1, fmt.Errorf("ssh policy check failed: %w", err)
	}

	cmd := exec.CommandContext(ctx, "ssh", injected...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Env = append(stripEnvKeys(os.Environ(), "SSH_AUTH_SOCK"), "SSH_AUTH_SOCK="+state.AgentSock)

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 1, err
	}
	return 0, nil
}

func buildGitSSHExecCommand(taskID, stateDir, sshConfig string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve executable for GIT_SSH_COMMAND: %w", err)
	}
	parts := []string{
		shellQuote(exe),
		"ssh-exec",
		"--task", shellQuote(taskID),
		"--state-dir", shellQuote(stateDir),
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
