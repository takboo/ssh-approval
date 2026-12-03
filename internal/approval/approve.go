package approval

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

type ApproveOptions struct {
	To              string
	Agent           string
	SSHConfig       string
	RemoteBin       string
	StateDir        string
	OriginalCommand string
	Timeout         time.Duration
}

// Approve runs as the forced command on the approver host. It strictly
// validates SSH_ORIGINAL_COMMAND, verifies the configured agent socket and
// resolved OpenSSH callback policy, and launches a detached callback ssh
// forwarding that agent back to the executor.
func Approve(ctx context.Context, opts ApproveOptions) error {
	if err := ValidateAlias("to", opts.To); err != nil {
		return err
	}
	if opts.Agent == "" {
		return errors.New("agent socket path is required")
	}
	if _, _, err := VerifyOwnedSocket(opts.Agent); err != nil {
		return fmt.Errorf("invalid agent socket: %w", err)
	}
	remoteBin := opts.RemoteBin
	if remoteBin == "" {
		remoteBin = "ssh-approval"
	}
	if err := ValidateSafeRemotePath("remote-bin", remoteBin); err != nil {
		return err
	}
	if opts.StateDir != "" {
		if err := ValidateSafeRemotePath("state-dir", opts.StateDir); err != nil {
			return err
		}
	}

	origRaw := opts.OriginalCommand
	if origRaw == "" {
		origRaw = os.Getenv("SSH_ORIGINAL_COMMAND")
	}
	orig, err := ParseOriginalCommand(origRaw)
	if err != nil {
		return fmt.Errorf("invalid trigger request: %w", err)
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}

	remoteCmd := fmt.Sprintf("%s receive --task %s --token %s", remoteBin, orig.TaskID, orig.Token)
	if opts.StateDir != "" {
		remoteCmd += " --state-dir " + opts.StateDir
	}

	sshArgs := []string{"-n", "-T"}
	if opts.SSHConfig != "" {
		sshArgs = append(sshArgs, "-F", opts.SSHConfig)
	}
	sshArgs = append(sshArgs, antiFallbackSSHOptions(opts.Agent)...)
	sshArgs = append(sshArgs,
		"-o", "ForwardAgent="+opts.Agent,
		"-o", "ExitOnForwardFailure=yes",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=3",
		"--", opts.To, remoteCmd,
	)

	if err := validateCallbackSSH(ctx, sshArgs, opts.Agent); err != nil {
		msg := strings.ReplaceAll(err.Error(), orig.Token, "<redacted>")
		return fmt.Errorf("callback ssh policy check failed: %s", msg)
	}

	// Unlinked temp file captures early stderr without ever causing SIGPIPE
	// after approve exits and leaves the detached callback ssh running.
	errFile, err := os.CreateTemp("", "sa-cb-*")
	if err != nil {
		return fmt.Errorf("prepare callback stderr: %w", err)
	}
	_ = os.Remove(errFile.Name())
	defer errFile.Close()

	cmd := exec.Command("ssh", sshArgs...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Env = append(stripEnvKeys(os.Environ(), "SSH_AUTH_SOCK"), "SSH_AUTH_SOCK="+opts.Agent)
	cmd.Stdin = nil
	cmd.Stderr = errFile

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("callback stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start callback ssh: %w", err)
	}

	readReady := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(stdoutPipe)
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) == "READY" {
				readReady <- nil
				return
			}
		}
		if err := sc.Err(); err != nil {
			readReady <- err
			return
		}
		readReady <- io.EOF
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case err := <-readReady:
		if err == nil {
			_ = stdoutPipe.Close()
			return nil
		}
		_ = stdoutPipe.Close()
		waitCh := make(chan error, 1)
		go func() {
			waitCh <- cmd.Wait()
		}()
		select {
		case waitErr := <-waitCh:
			msg := strings.ReplaceAll(readSanitizedFileError(errFile, waitErr, err), orig.Token, "<redacted>")
			return fmt.Errorf("callback ssh failed: %s", msg)
		case <-timer.C:
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-waitCh
			return errors.New("callback ssh timed out waiting for READY")
		case <-ctx.Done():
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-waitCh
			return ctx.Err()
		}
	case <-timer.C:
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = stdoutPipe.Close()
		_ = cmd.Wait()
		return errors.New("callback ssh timed out waiting for READY")
	case <-ctx.Done():
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = stdoutPipe.Close()
		_ = cmd.Wait()
		return ctx.Err()
	}
}

func readSanitizedFileError(f *os.File, waitErr, readErr error) string {
	if _, err := f.Seek(0, io.SeekStart); err == nil {
		data, _ := io.ReadAll(io.LimitReader(f, 4096))
		if msg := sanitizeCommandError(errors.New(""), string(data)); msg != "" {
			return msg
		}
	}
	if waitErr != nil {
		return waitErr.Error()
	}
	return readErr.Error()
}
