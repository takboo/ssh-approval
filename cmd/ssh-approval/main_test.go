package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode"

	"ssh-approval/internal/approval"
)

type failingWriter struct {
	err error
}

func (w failingWriter) Write(_ []byte) (int, error) {
	return 0, w.err
}

func TestCLI(t *testing.T) {
	tests := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"default help", nil, 0, usage},
		{"long help", []string{"--help"}, 0, usage},
		{"short help", []string{"-h"}, 0, usage},
		{"help command", []string{"help"}, 0, usage},
		{"version flag", []string{"--version"}, 0, "ssh-approval " + version + "\n"},
		{"version command", []string{"version"}, 0, "ssh-approval " + version + "\n"},
		{"unknown command", []string{"unknown"}, 2, ""},
		{"extra argument", []string{"--version", "extra"}, 2, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr strings.Builder
			if got := run(test.args, &stdout, &stderr); got != test.code {
				t.Errorf("exit code = %d, want %d", got, test.code)
			}
			if got := stdout.String(); got != test.want {
				t.Errorf("stdout = %q, want %q", got, test.want)
			}
			if test.code == 0 && stderr.Len() != 0 {
				t.Errorf("unexpected stderr: %q", stderr.String())
			}
			if test.code != 0 && !strings.Contains(stderr.String(), "--help") {
				t.Errorf("missing usage hint in stderr: %q", stderr.String())
			}
		})
	}
}

func TestSubcommandUsageErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		code int
	}{
		{"open exceeds max ttl", []string{"open", "--via", "approver", "--host", "target", "--ttl", "31m"}, 1},
		{"open zero ttl", []string{"open", "--via", "approver", "--host", "target", "--ttl", "0s"}, 1},
		{"open missing via", []string{"open", "--host", "target"}, 1},
		{"status missing task id", []string{"status"}, 2},
		{"status extra positional", []string{"status", "t-0123456789abcdef", "extra"}, 2},
		{"status unknown flag", []string{"status", "t-0123456789abcdef", "--bogus"}, 2},
		{"status missing state-dir value", []string{"status", "t-0123456789abcdef", "--state-dir"}, 2},
		{"status empty state-dir equals", []string{"status", "t-0123456789abcdef", "--state-dir="}, 2},
		{"status traversal task id", []string{"status", "../victim"}, 1},
		{"run missing separator", []string{"run", "t-0123456789abcdef", "echo", "hi"}, 2},
		{"run missing task id", []string{"run", "--", "echo", "hi"}, 2},
		{"close missing task id", []string{"close"}, 2},
		{"close traversal task id", []string{"close", "../victim"}, 1},
		{"approve missing args", []string{"approve"}, 1},
		{"receive missing args", []string{"receive"}, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr strings.Builder
			got := run(tc.args, &stdout, &stderr)
			if got != tc.code {
				t.Errorf("run(%v) = %d, want %d (stderr=%q)", tc.args, got, tc.code, stderr.String())
			}
			if stderr.Len() == 0 {
				t.Errorf("expected error output on stderr for %v", tc.args)
			}
		})
	}
}

func startStatusTestSocket(t *testing.T, sockPath, pingResp string) {
	t.Helper()
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen %s: %v", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		t.Fatalf("chmod %s: %v", sockPath, err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	})
	if pingResp == "" {
		return
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				line, err := bufio.NewReader(conn).ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimSpace(line) == "ping" {
					_, _ = conn.Write([]byte(pingResp + "\n"))
				}
			}(c)
		}
	}()
}

func TestStatusCLI(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "sac-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	stateDir := filepath.Join(root, "state")
	if err := approval.EnsureStateDir(stateDir); err != nil {
		t.Fatalf("EnsureStateDir: %v", err)
	}

	defaultSock := filepath.Join(root, "default.sock")
	startStatusTestSocket(t, defaultSock, "")
	fwdSock := filepath.Join(root, "s.clitest.sshd.5000")
	startStatusTestSocket(t, fwdSock, "")
	fwdDev, fwdIno, err := approval.VerifyOwnedSocket(fwdSock)
	if err != nil {
		t.Fatalf("VerifyOwnedSocket fwdSock: %v", err)
	}

	// Active task fixture.
	activeID := "t-0123456789abcde1"
	activeDir, err := approval.CreateOwnedTaskDir(stateDir, activeID)
	if err != nil {
		t.Fatalf("CreateOwnedTaskDir active: %v", err)
	}
	agentSock := filepath.Join(activeDir, approval.AgentSockName)
	startStatusTestSocket(t, agentSock, "")
	agentDev, agentIno, err := approval.VerifyOwnedSocket(agentSock)
	if err != nil {
		t.Fatalf("VerifyOwnedSocket agentSock: %v", err)
	}
	startStatusTestSocket(t, filepath.Join(activeDir, approval.ControlSockName), "OK")

	createdAt := time.Now().UTC().Add(-20 * time.Second).Truncate(time.Second)
	expiresAt := time.Now().UTC().Add(15 * time.Minute).Truncate(time.Second)
	activeState := &approval.TaskState{
		Version:          approval.StateVersion,
		TaskID:           activeID,
		Status:           approval.StatusReady,
		Via:              "approver",
		Host:             "target",
		SSHConfig:        filepath.Join(root, "ssh_config"),
		DefaultAuthSock:  defaultSock,
		AgentSock:        agentSock,
		AgentSockDev:     agentDev,
		AgentSockIno:     agentIno,
		ForwardedSock:    fwdSock,
		ForwardedSockDev: fwdDev,
		ForwardedSockIno: fwdIno,
		TokenSHA256:      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		CreatedAt:        createdAt,
		ExpiresAt:        expiresAt,
	}
	if err := approval.WriteStateAtomic(activeDir, activeState); err != nil {
		t.Fatalf("WriteStateAtomic active: %v", err)
	}

	assertNoLeaks := func(t *testing.T, out string) {
		t.Helper()
		for _, secret := range []string{
			activeState.TokenSHA256, activeState.AgentSock, activeState.ForwardedSock,
			activeState.DefaultAuthSock, activeState.SSHConfig,
			"token_sha256", "agent_sock", "forwarded_sock", "default_auth_sock", "ssh_config",
		} {
			if strings.Contains(out, secret) {
				t.Errorf("status output leaked %q:\n%s", secret, out)
			}
		}
	}

	// Plain output with flags before and after <taskID>.
	for _, args := range [][]string{
		{"status", activeID, "--state-dir", stateDir},
		{"status", "--state-dir", stateDir, activeID},
		{"status", "--state-dir=" + stateDir, activeID},
		{"status", activeID, "--state-dir=" + stateDir},
	} {
		var stdout, stderr strings.Builder
		code := run(args, &stdout, &stderr)
		if code != 0 || stderr.Len() != 0 {
			t.Fatalf("run(%v) = %d, stderr=%q, want code=0 empty stderr", args, code, stderr.String())
		}
		out := stdout.String()
		for _, wantLine := range []string{
			"task_id: " + activeID + "\n",
			"via: approver\n",
			"host: target\n",
			"state: ready\n",
			"available: true\n",
			"remaining: ",
			"expires_at: " + expiresAt.Format(time.RFC3339) + "\n",
		} {
			if !strings.Contains(out, wantLine) {
				t.Errorf("run(%v) stdout missing %q:\n%s", args, wantLine, out)
			}
		}
		if strings.Contains(out, "reason:") {
			t.Errorf("run(%v) active status must omit reason:\n%s", args, out)
		}
		assertNoLeaks(t, out)
	}

	// JSON output with --json before and after <taskID>.
	for _, args := range [][]string{
		{"status", "--json", "--state-dir", stateDir, activeID},
		{"status", activeID, "--state-dir=" + stateDir, "--json"},
	} {
		var stdout, stderr strings.Builder
		code := run(args, &stdout, &stderr)
		if code != 0 || stderr.Len() != 0 {
			t.Fatalf("run(%v) = %d, stderr=%q, want code=0 empty stderr", args, code, stderr.String())
		}
		var parsed approval.TaskStatus
		if err := json.Unmarshal([]byte(stdout.String()), &parsed); err != nil {
			t.Fatalf("unmarshal json for %v: %v (raw=%q)", args, err, stdout.String())
		}
		if parsed.TaskID != activeID || parsed.Via != "approver" || parsed.Host != "target" ||
			parsed.State != approval.StatusReady || !parsed.Available || parsed.Reason != "" ||
			parsed.RemainingSeconds <= 0 || !parsed.ExpiresAt.Equal(expiresAt) || !parsed.CreatedAt.Equal(createdAt) {
			t.Fatalf("unexpected JSON status for %v: %+v", args, parsed)
		}
		assertNoLeaks(t, stdout.String())
	}

	// R2-F3: Failing stdout write on an active task (plain and --json) exits 1 with sanitized stderr.
	writeErr := &os.PathError{Op: "write", Path: "/secret/stdout/path", Err: syscall.ENOSPC}
	for _, args := range [][]string{
		{"status", activeID, "--state-dir", stateDir},
		{"status", activeID, "--state-dir", stateDir, "--json"},
	} {
		var stderr strings.Builder
		code := runWithContext(context.Background(), args, strings.NewReader(""), failingWriter{err: writeErr}, &stderr)
		if code != 1 || stderr.String() != "status: write output failed\n" {
			t.Fatalf("runWithContext(%v) on failing stdout = (code=%d, stderr=%q), want (1, %q)", args, code, stderr.String(), "status: write output failed\n")
		}
	}

	// Unavailable (expired) task: writes structured output to stdout, empty stderr, exits 1.
	expiredID := "t-0123456789abcde2"
	expiredDir, err := approval.CreateOwnedTaskDir(stateDir, expiredID)
	if err != nil {
		t.Fatalf("CreateOwnedTaskDir expired: %v", err)
	}
	expiredAt := time.Now().UTC().Add(-1 * time.Minute).Truncate(time.Second)
	expiredState := *activeState
	expiredState.TaskID = expiredID
	expiredState.AgentSock = filepath.Join(expiredDir, approval.AgentSockName)
	expiredState.CreatedAt = expiredAt.Add(-5 * time.Minute)
	expiredState.ExpiresAt = expiredAt
	if err := approval.WriteStateAtomic(expiredDir, &expiredState); err != nil {
		t.Fatalf("WriteStateAtomic expired: %v", err)
	}

	{
		var stdout, stderr strings.Builder
		code := run([]string{"status", expiredID, "--state-dir", stateDir}, &stdout, &stderr)
		if code != 1 || stderr.Len() != 0 {
			t.Fatalf("expired plain status: code=%d stderr=%q, want code=1 empty stderr", code, stderr.String())
		}
		out := stdout.String()
		for _, wantLine := range []string{
			"task_id: " + expiredID + "\n",
			"via: approver\n",
			"host: target\n",
			"state: ready\n",
			"available: false\n",
			"remaining: 0s\n",
			"expires_at: " + expiredAt.Format(time.RFC3339) + "\n",
			"reason: task has expired\n",
		} {
			if !strings.Contains(out, wantLine) {
				t.Errorf("expired plain status missing %q:\n%s", wantLine, out)
			}
		}
		assertNoLeaks(t, out)
	}

	{
		var stdout, stderr strings.Builder
		code := run([]string{"status", expiredID, "--state-dir", stateDir, "--json"}, &stdout, &stderr)
		if code != 1 || stderr.Len() != 0 {
			t.Fatalf("expired json status: code=%d stderr=%q, want code=1 empty stderr", code, stderr.String())
		}
		var parsed approval.TaskStatus
		if err := json.Unmarshal([]byte(stdout.String()), &parsed); err != nil {
			t.Fatalf("unmarshal expired json: %v", err)
		}
		if parsed.Available || parsed.Remaining != "0s" || parsed.RemainingSeconds != 0 || parsed.Reason != "task has expired" {
			t.Fatalf("unexpected expired JSON status: %+v", parsed)
		}
		assertNoLeaks(t, stdout.String())
	}

	// Closed / non-existent task: error on stderr, empty stdout, exit 1.
	{
		var stdout, stderr strings.Builder
		code := run([]string{"status", "t-0123456789abcde9", "--state-dir", stateDir}, &stdout, &stderr)
		if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "closed or does not exist") {
			t.Fatalf("missing task status: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	}

	// FIFO state.json: fails closed promptly on stderr, empty stdout, exit 1.
	fifoID := "t-0123456789abcde3"
	fifoDir, err := approval.CreateOwnedTaskDir(stateDir, fifoID)
	if err != nil {
		t.Fatalf("CreateOwnedTaskDir fifo: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(fifoDir, approval.StateFileName), 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	{
		var stdout, stderr strings.Builder
		code := run([]string{"status", fifoID, "--state-dir", stateDir}, &stdout, &stderr)
		if code != 1 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("fifo status: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if strings.Contains(stderr.String(), fifoDir) || strings.Contains(stderr.String(), stateDir) {
			t.Fatalf("fifo status stderr leaked path: %q", stderr.String())
		}
	}

	// R1-F1: Arbitrary control peer ERR is mapped to fixed public reason, never leaked.
	arbID := "t-0123456789abcde6"
	arbDir, err := approval.CreateOwnedTaskDir(stateDir, arbID)
	if err != nil {
		t.Fatalf("CreateOwnedTaskDir arb: %v", err)
	}
	arbAgentSock := filepath.Join(arbDir, approval.AgentSockName)
	startStatusTestSocket(t, arbAgentSock, "")
	arbAgentDev, arbAgentIno, err := approval.VerifyOwnedSocket(arbAgentSock)
	if err != nil {
		t.Fatalf("VerifyOwnedSocket arbAgentSock: %v", err)
	}
	startStatusTestSocket(t, filepath.Join(arbDir, approval.ControlSockName), "ERR /tmp/secret/agent.sock")
	arbState := *activeState
	arbState.TaskID = arbID
	arbState.AgentSock = arbAgentSock
	arbState.AgentSockDev = arbAgentDev
	arbState.AgentSockIno = arbAgentIno
	if err := approval.WriteStateAtomic(arbDir, &arbState); err != nil {
		t.Fatalf("WriteStateAtomic arb: %v", err)
	}
	{
		var stdout, stderr strings.Builder
		code := run([]string{"status", arbID, "--state-dir", stateDir}, &stdout, &stderr)
		if code != 1 || stderr.Len() != 0 {
			t.Fatalf("arbitrary peer ERR status: code=%d stderr=%q, want code=1 empty stderr", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "reason: task session is not active\n") || strings.Contains(stdout.String(), "/tmp/secret/agent.sock") {
			t.Fatalf("arbitrary peer ERR stdout unexpected or leaked:\n%s", stdout.String())
		}
	}

	// R1-F2: Symlink --state-dir with direct, trailing '/', and trailing '/.' all fail closed with empty stdout and no target path leak.
	symStateDir := filepath.Join(root, "sym-state")
	if err := os.Symlink(stateDir, symStateDir); err != nil {
		t.Fatalf("symlink stateDir: %v", err)
	}
	for _, spelling := range []string{symStateDir, symStateDir + "/", symStateDir + "/."} {
		var stdout, stderr strings.Builder
		code := run([]string{"status", activeID, "--state-dir", spelling}, &stdout, &stderr)
		if code != 1 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("symlink state-dir %q: code=%d stdout=%q stderr=%q, want code=1 empty stdout non-empty stderr", spelling, code, stdout.String(), stderr.String())
		}
		if strings.Contains(stderr.String(), stateDir) || strings.Contains(stderr.String(), symStateDir) {
			t.Fatalf("symlink state-dir %q stderr leaked path: %q", spelling, stderr.String())
		}
	}

	// R1-F3: Delayed OK reply completing after ExpiresAt reports expired and exits 1.
	delayedID := "t-0123456789abcde7"
	delayedDir, err := approval.CreateOwnedTaskDir(stateDir, delayedID)
	if err != nil {
		t.Fatalf("CreateOwnedTaskDir delayed: %v", err)
	}
	delayedAgentSock := filepath.Join(delayedDir, approval.AgentSockName)
	startStatusTestSocket(t, delayedAgentSock, "")
	delayedAgentDev, delayedAgentIno, err := approval.VerifyOwnedSocket(delayedAgentSock)
	if err != nil {
		t.Fatalf("VerifyOwnedSocket delayedAgentSock: %v", err)
	}
	delayedCtrlSock := filepath.Join(delayedDir, approval.ControlSockName)
	delayedLn, err := net.Listen("unix", delayedCtrlSock)
	if err != nil {
		t.Fatalf("listen delayed ctrl: %v", err)
	}
	if err := os.Chmod(delayedCtrlSock, 0o600); err != nil {
		_ = delayedLn.Close()
		t.Fatalf("chmod delayed ctrl: %v", err)
	}
	t.Cleanup(func() {
		_ = delayedLn.Close()
		_ = os.Remove(delayedCtrlSock)
	})
	delayedExpiresAt := time.Now().UTC().Add(150 * time.Millisecond)
	var delayedPingSeen atomic.Bool
	go func() {
		for {
			c, err := delayedLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
					return
				}
				delayedPingSeen.Store(true)
				if wait := time.Until(delayedExpiresAt) + 30*time.Millisecond; wait > 0 {
					time.Sleep(wait)
				}
				_, _ = conn.Write([]byte("OK\n"))
			}(c)
		}
	}()
	delayedState := *activeState
	delayedState.TaskID = delayedID
	delayedState.AgentSock = delayedAgentSock
	delayedState.AgentSockDev = delayedAgentDev
	delayedState.AgentSockIno = delayedAgentIno
	delayedState.CreatedAt = time.Now().UTC().Add(-time.Minute)
	delayedState.ExpiresAt = delayedExpiresAt
	if err := approval.WriteStateAtomic(delayedDir, &delayedState); err != nil {
		t.Fatalf("WriteStateAtomic delayed: %v", err)
	}
	{
		var stdout, stderr strings.Builder
		code := run([]string{"status", delayedID, "--state-dir", stateDir, "--json"}, &stdout, &stderr)
		if !delayedPingSeen.Load() {
			t.Fatal("expected delayed expiry CLI test to reach ping before hard expiry")
		}
		if code != 1 || stderr.Len() != 0 {
			t.Fatalf("delayed expiry status: code=%d stderr=%q, want code=1 empty stderr", code, stderr.String())
		}
		var parsed approval.TaskStatus
		if err := json.Unmarshal([]byte(stdout.String()), &parsed); err != nil {
			t.Fatalf("unmarshal delayed expiry json: %v (raw=%q)", err, stdout.String())
		}
		if parsed.Available || parsed.Remaining != "0s" || parsed.RemainingSeconds != 0 || parsed.Reason != "task has expired" {
			t.Fatalf("unexpected delayed expiry JSON status: %+v", parsed)
		}
	}

	// R1-F4: Minimal and unsupported-version state records fail closed on stderr with empty stdout and exit 1.
	for _, tc := range []struct {
		id  string
		raw string
	}{
		{"t-0123456789abcde8", `{"task_id":"t-0123456789abcde8"}`},
		{"t-0123456789abcdea", `{"version":99,"task_id":"t-0123456789abcdea","status":"ready","via":"approver","host":"target","created_at":"` + createdAt.Format(time.RFC3339) + `","expires_at":"` + expiresAt.Format(time.RFC3339) + `"}`},
	} {
		dir, err := approval.CreateOwnedTaskDir(stateDir, tc.id)
		if err != nil {
			t.Fatalf("CreateOwnedTaskDir %s: %v", tc.id, err)
		}
		if err := os.WriteFile(filepath.Join(dir, approval.StateFileName), []byte(tc.raw), 0o600); err != nil {
			t.Fatalf("write invalid state %s: %v", tc.id, err)
		}
		var stdout, stderr strings.Builder
		code := run([]string{"status", tc.id, "--state-dir", stateDir}, &stdout, &stderr)
		if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "invalid or unsupported") {
			t.Fatalf("invalid state %s: code=%d stdout=%q stderr=%q", tc.id, code, stdout.String(), stderr.String())
		}
		if strings.Contains(stderr.String(), dir) || strings.Contains(stderr.String(), stateDir) {
			t.Fatalf("invalid state %s stderr leaked path: %q", tc.id, stderr.String())
		}
	}

	// R1-F5: Unreadable (0000) state.json and malformed timestamp return sanitized stderr without leaking paths or raw values.
	unreadableID := "t-0123456789abcdeb"
	unreadableDir, err := approval.CreateOwnedTaskDir(stateDir, unreadableID)
	if err != nil {
		t.Fatalf("CreateOwnedTaskDir unreadable: %v", err)
	}
	unreadablePath := filepath.Join(unreadableDir, approval.StateFileName)
	if err := os.WriteFile(unreadablePath, []byte(`{"task_id":"`+unreadableID+`"}`), 0o000); err != nil {
		t.Fatalf("write unreadable state.json: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadablePath, 0o600) })
	{
		var stdout, stderr strings.Builder
		code := run([]string{"status", unreadableID, "--state-dir", stateDir}, &stdout, &stderr)
		if code != 1 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("unreadable status: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if strings.Contains(stderr.String(), unreadablePath) || strings.Contains(stderr.String(), unreadableDir) {
			t.Fatalf("unreadable status stderr leaked path: %q", stderr.String())
		}
	}

	badTSID := "t-0123456789abcdec"
	badTSDir, err := approval.CreateOwnedTaskDir(stateDir, badTSID)
	if err != nil {
		t.Fatalf("CreateOwnedTaskDir badTS: %v", err)
	}
	badTSPath := filepath.Join(badTSDir, approval.StateFileName)
	if err := os.WriteFile(badTSPath, []byte(`{"version":1,"task_id":"`+badTSID+`","status":"ready","via":"approver","host":"target","created_at":"`+createdAt.Format(time.RFC3339)+`","expires_at":"SECRET_RAW_BAD_TS"}`), 0o600); err != nil {
		t.Fatalf("write badTS state.json: %v", err)
	}
	{
		var stdout, stderr strings.Builder
		code := run([]string{"status", badTSID, "--state-dir", stateDir}, &stdout, &stderr)
		if code != 1 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("badTS status: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if strings.Contains(stderr.String(), badTSPath) || strings.Contains(stderr.String(), badTSDir) || strings.Contains(stderr.String(), "SECRET_RAW_BAD_TS") {
			t.Fatalf("badTS status stderr leaked path or raw value: %q", stderr.String())
		}
	}
}

func TestStatusPlainTextHygiene(t *testing.T) {
	if got := sanitizePlainField("approver-1.example"); got != "approver-1.example" {
		t.Fatalf("sanitizePlainField altered valid value: %q", got)
	}
	if got := sanitizePlainField("a\nb\rc\x1b[31m\x7f"); strings.ContainsFunc(got, unicode.IsControl) {
		t.Fatalf("sanitizePlainField left control char: %q", got)
	}

	root, err := os.MkdirTemp("/tmp", "sah-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	stateDir := filepath.Join(root, "state")
	if err := approval.EnsureStateDir(stateDir); err != nil {
		t.Fatalf("EnsureStateDir: %v", err)
	}

	defaultSock := filepath.Join(root, "default.sock")
	startStatusTestSocket(t, defaultSock, "")
	fwdSock := filepath.Join(root, "s.hygiene.sshd.5001")
	startStatusTestSocket(t, fwdSock, "")
	fwdDev, fwdIno, err := approval.VerifyOwnedSocket(fwdSock)
	if err != nil {
		t.Fatalf("VerifyOwnedSocket fwdSock: %v", err)
	}

	// 1. Tampered state.json fails closed with sanitized stderr and empty stdout.
	tamperedID := "t-0123456789abcde4"
	tamperedDir, err := approval.CreateOwnedTaskDir(stateDir, tamperedID)
	if err != nil {
		t.Fatalf("CreateOwnedTaskDir tampered: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	tamperedState := &approval.TaskState{
		Version:          approval.StateVersion,
		TaskID:           tamperedID,
		Status:           "pending\navailable: true",
		Via:              "approver\x1b[31m\ninjected: 1",
		Host:             "target\rspoof",
		DefaultAuthSock:  defaultSock,
		AgentSock:        filepath.Join(tamperedDir, approval.AgentSockName),
		ForwardedSock:    fwdSock,
		ForwardedSockDev: fwdDev,
		ForwardedSockIno: fwdIno,
		CreatedAt:        now.Add(-10 * time.Second),
		ExpiresAt:        now.Add(10 * time.Minute),
	}
	if err := approval.WriteStateAtomic(tamperedDir, tamperedState); err != nil {
		t.Fatalf("WriteStateAtomic tampered: %v", err)
	}

	{
		var stdout, stderr strings.Builder
		code := run([]string{"status", tamperedID, "--state-dir", stateDir}, &stdout, &stderr)
		if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "invalid or unsupported") {
			t.Fatalf("tampered status: code=%d stdout=%q stderr=%q, want code=1 empty stdout sanitized stderr", code, stdout.String(), stderr.String())
		}
		errOut := strings.TrimSuffix(stderr.String(), "\n")
		if strings.ContainsFunc(errOut, unicode.IsControl) {
			t.Errorf("tampered status stderr contains control char: %q", stderr.String())
		}
		for _, forbidden := range []string{"available: true", "injected: 1", "spoof", tamperedDir, stateDir} {
			if strings.Contains(errOut, forbidden) {
				t.Errorf("tampered status stderr leaked %q: %q", forbidden, stderr.String())
			}
		}
	}

	// 2. Oversized (>256B without newline) control response fails cleanly in CLI status.
	longID := "t-0123456789abcde5"
	longDir, err := approval.CreateOwnedTaskDir(stateDir, longID)
	if err != nil {
		t.Fatalf("CreateOwnedTaskDir long: %v", err)
	}
	agentSock := filepath.Join(longDir, approval.AgentSockName)
	startStatusTestSocket(t, agentSock, "")
	agentDev, agentIno, err := approval.VerifyOwnedSocket(agentSock)
	if err != nil {
		t.Fatalf("VerifyOwnedSocket agentSock: %v", err)
	}
	ctrlSock := filepath.Join(longDir, approval.ControlSockName)
	ln, err := net.Listen("unix", ctrlSock)
	if err != nil {
		t.Fatalf("listen %s: %v", ctrlSock, err)
	}
	if err := os.Chmod(ctrlSock, 0o600); err != nil {
		_ = ln.Close()
		t.Fatalf("chmod %s: %v", ctrlSock, err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		_ = os.Remove(ctrlSock)
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
					return
				}
				_, _ = conn.Write([]byte(strings.Repeat("X", 512)))
			}(c)
		}
	}()
	longState := &approval.TaskState{
		Version:          approval.StateVersion,
		TaskID:           longID,
		Status:           approval.StatusReady,
		Via:              "approver",
		Host:             "target",
		DefaultAuthSock:  defaultSock,
		AgentSock:        agentSock,
		AgentSockDev:     agentDev,
		AgentSockIno:     agentIno,
		ForwardedSock:    fwdSock,
		ForwardedSockDev: fwdDev,
		ForwardedSockIno: fwdIno,
		CreatedAt:        now.Add(-10 * time.Second),
		ExpiresAt:        now.Add(10 * time.Minute),
	}
	if err := approval.WriteStateAtomic(longDir, longState); err != nil {
		t.Fatalf("WriteStateAtomic long: %v", err)
	}

	{
		var stdout, stderr strings.Builder
		code := run([]string{"status", longID, "--state-dir", stateDir}, &stdout, &stderr)
		if code != 1 || stderr.Len() != 0 {
			t.Fatalf("oversized ctrl status: code=%d stderr=%q, want code=1 empty stderr", code, stderr.String())
		}
		out := stdout.String()
		if !strings.Contains(out, "reason: task session is not active\n") {
			t.Fatalf("expected clean fallback reason, got:\n%s", out)
		}
		for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			if strings.ContainsFunc(line, unicode.IsControl) {
				t.Errorf("oversized ctrl status line contains control char: %q", line)
			}
		}
	}

	// 3. Stdout write failure (both plain and --json) returns exit 1 and writes a sanitized error to stderr.
	writeFailID := "t-0123456789abcde7"
	writeFailDir, err := approval.CreateOwnedTaskDir(stateDir, writeFailID)
	if err != nil {
		t.Fatalf("CreateOwnedTaskDir writeFail: %v", err)
	}
	writeFailAgentSock := filepath.Join(writeFailDir, approval.AgentSockName)
	startStatusTestSocket(t, writeFailAgentSock, "")
	writeFailAgentDev, writeFailAgentIno, err := approval.VerifyOwnedSocket(writeFailAgentSock)
	if err != nil {
		t.Fatalf("VerifyOwnedSocket writeFailAgentSock: %v", err)
	}
	startStatusTestSocket(t, filepath.Join(writeFailDir, approval.ControlSockName), "OK")
	writeFailState := &approval.TaskState{
		Version:          approval.StateVersion,
		TaskID:           writeFailID,
		Status:           approval.StatusReady,
		Via:              "approver",
		Host:             "target",
		DefaultAuthSock:  defaultSock,
		AgentSock:        writeFailAgentSock,
		AgentSockDev:     writeFailAgentDev,
		AgentSockIno:     writeFailAgentIno,
		ForwardedSock:    fwdSock,
		ForwardedSockDev: fwdDev,
		ForwardedSockIno: fwdIno,
		CreatedAt:        now.Add(-10 * time.Second),
		ExpiresAt:        now.Add(10 * time.Minute),
	}
	if err := approval.WriteStateAtomic(writeFailDir, writeFailState); err != nil {
		t.Fatalf("WriteStateAtomic writeFail: %v", err)
	}

	writeErr := &os.PathError{Op: "write", Path: "/secret/stdout/path", Err: syscall.ENOSPC}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"plain", []string{"status", writeFailID, "--state-dir", stateDir}},
		{"json", []string{"status", writeFailID, "--state-dir", stateDir, "--json"}},
	} {
		t.Run("stdout_write_failure_"+tc.name, func(t *testing.T) {
			var stderr strings.Builder
			code := runWithContext(context.Background(), tc.args, strings.NewReader(""), failingWriter{err: writeErr}, &stderr)
			if code != 1 {
				t.Fatalf("runWithContext(%v) on failing stdout = %d, want 1 (stderr=%q)", tc.args, code, stderr.String())
			}
			if stderr.String() != "status: write output failed\n" {
				t.Fatalf("runWithContext(%v) stderr = %q, want %q", tc.args, stderr.String(), "status: write output failed\n")
			}
		})
	}
}
