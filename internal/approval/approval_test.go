package approval

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestValidation(t *testing.T) {
	for _, bad := range []time.Duration{-time.Second, 0, 500 * time.Millisecond, 31 * time.Minute} {
		if err := ValidateTTL(bad); err == nil {
			t.Errorf("expected ValidateTTL(%s) to fail", bad)
		}
	}
	if err := ValidateTTL(time.Second); err != nil {
		t.Fatalf("expected 1s ttl to pass: %v", err)
	}
	if err := ValidateTTL(30 * time.Minute); err != nil {
		t.Fatalf("expected 30m ttl to pass: %v", err)
	}

	for _, a := range []string{"", "-oProxyCommand=id", "host name", "a;b", "a/b"} {
		if err := ValidateAlias("host", a); err == nil {
			t.Errorf("expected bad alias %q to fail", a)
		}
	}
	for _, a := range []string{"approver", "target.example", "dev@box-1", "mac_b"} {
		if err := ValidateAlias("host", a); err != nil {
			t.Errorf("expected good alias %q to pass: %v", a, err)
		}
	}
	for _, id := range []string{"", "../t-0123456789abcdef", "t-0123456789abcdef/..", "t-short", "x-0123456789abcdef"} {
		if err := ValidateTaskID(id); err == nil {
			t.Errorf("expected bad task ID %q to fail", id)
		}
	}

	validTok := "0123456789abcdef0123456789abcdef"
	validID := "t-0123456789abcdef"
	orig, err := ParseOriginalCommand("open " + validID + " " + validTok + " target 1800")
	if err != nil || orig.TaskID != validID || orig.Token != validTok || orig.Host != "target" || orig.TTL != 30*time.Minute {
		t.Fatalf("ParseOriginalCommand valid failed: orig=%+v err=%v", orig, err)
	}
	badOrigs := []string{
		"", "shell",
		"open " + validID + " " + validTok + " target 1801",
		"open " + validID + " " + validTok + " target 0",
		"open " + validID + " " + validTok + " target -60",
		"open " + validID + " " + validTok + " target 9223372037",
		"open " + validID + " " + validTok + " target 9223372036854775807",
		"open " + validID + " " + validTok + " -badhost 60",
		"open " + validID + " " + validTok + " target 60 extra",
		"open " + validID + " " + validTok + " target 60\nid",
	}
	for _, raw := range badOrigs {
		if _, err := ParseOriginalCommand(raw); err == nil {
			t.Errorf("expected invalid original command %q to fail", raw)
		}
	}
}

func TestOwnershipAndSymlinkSafety(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "sau-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	stateDir := filepath.Join(root, "state")
	if err := EnsureStateDir(stateDir); err != nil {
		t.Fatalf("EnsureStateDir: %v", err)
	}
	victimDir := filepath.Join(root, "victim")
	if err := os.Mkdir(victimDir, 0o700); err != nil {
		t.Fatalf("mkdir victim: %v", err)
	}
	sentinel := filepath.Join(victimDir, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	// 1. Symlink taskDir and stateDir + traversal taskID refused without touching victim.
	symlinkTaskID := "t-1111111111111111"
	if err := os.Symlink(victimDir, filepath.Join(stateDir, symlinkTaskID)); err != nil {
		t.Fatalf("symlink taskDir: %v", err)
	}
	if _, err := Close(context.Background(), CloseOptions{TaskID: symlinkTaskID, StateDir: stateDir}); err == nil {
		t.Fatal("expected Close on symlink taskDir to fail")
	}
	if _, err := Run(context.Background(), RunOptions{TaskID: symlinkTaskID, StateDir: stateDir, Program: "true"}); err == nil {
		t.Fatal("expected Run on symlink taskDir to fail")
	}
	symlinkStateDir := filepath.Join(root, "state-link")
	if err := os.Symlink(stateDir, symlinkStateDir); err != nil {
		t.Fatalf("symlink stateDir: %v", err)
	}
	if _, err := Close(context.Background(), CloseOptions{TaskID: "t-2222222222222222", StateDir: symlinkStateDir}); err == nil {
		t.Fatal("expected Close on symlink stateDir to fail")
	}
	if _, err := Close(context.Background(), CloseOptions{TaskID: "../victim", StateDir: stateDir}); err == nil {
		t.Fatal("expected Close on traversal taskID to fail")
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("victim sentinel affected: %v", err)
	}

	// 2. Symlink state.json refused by ReadState and Close.
	symStateID := "t-2222222222222221"
	symStateDir, err := CreateOwnedTaskDir(stateDir, symStateID)
	if err != nil {
		t.Fatalf("CreateOwnedTaskDir: %v", err)
	}
	if err := os.Symlink(sentinel, filepath.Join(symStateDir, StateFileName)); err != nil {
		t.Fatalf("symlink state.json: %v", err)
	}
	if _, err := ReadState(symStateDir, symStateID); err == nil {
		t.Fatal("expected ReadState on symlink state.json to fail")
	}
	if _, err := Close(context.Background(), CloseOptions{TaskID: symStateID, StateDir: stateDir}); err == nil {
		t.Fatal("expected Close on symlink state.json to fail")
	}

	// 3. Pre-existing symlink at temp state path refused without modifying target.
	tmpSymID := "t-2222222222222223"
	tmpSymDir, err := CreateOwnedTaskDir(stateDir, tmpSymID)
	if err != nil {
		t.Fatalf("CreateOwnedTaskDir: %v", err)
	}
	tmpName := "state.json.tmp.0123456789abcdef"
	if err := os.Symlink(sentinel, filepath.Join(tmpSymDir, tmpName)); err != nil {
		t.Fatalf("symlink tmp state: %v", err)
	}
	if err := writeStateAtomicWithTmpName(tmpSymDir, tmpName, &TaskState{Version: StateVersion, TaskID: tmpSymID}); err == nil {
		t.Fatal("expected writeStateAtomicWithTmpName to refuse symlink")
	}
	if got, _ := os.ReadFile(sentinel); string(got) != "keep" {
		t.Fatalf("sentinel modified via temp symlink: %q", string(got))
	}

	// 4. FIFO at state.json fails ReadState and Close immediately without blocking.
	fifoID := "t-2222222222222224"
	fifoDir, err := CreateOwnedTaskDir(stateDir, fifoID)
	if err != nil {
		t.Fatalf("CreateOwnedTaskDir fifo: %v", err)
	}
	fifoPath := filepath.Join(fifoDir, StateFileName)
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, err := ReadState(fifoDir, fifoID); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected ReadState on FIFO to fail")
		}
	case <-time.After(time.Second):
		t.Fatal("ReadState hung on FIFO")
	}
	go func() {
		_, err := Close(context.Background(), CloseOptions{TaskID: fifoID, StateDir: stateDir})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected Close on FIFO to fail")
		}
	case <-time.After(time.Second):
		t.Fatal("Close hung on FIFO")
	}

	// 5. Foreign file inside owned taskDir preserves scene; repeated Close on absent task is idempotent.
	foreignID := "t-3333333333333333"
	foreignDir, err := CreateOwnedTaskDir(stateDir, foreignID)
	if err != nil {
		t.Fatalf("CreateOwnedTaskDir: %v", err)
	}
	foreignFile := filepath.Join(foreignDir, "unrelated.txt")
	if err := os.WriteFile(foreignFile, []byte("keep"), 0o600); err != nil {
		t.Fatalf("write foreign file: %v", err)
	}
	if _, err := Close(context.Background(), CloseOptions{TaskID: foreignID, StateDir: stateDir}); err == nil {
		t.Fatal("expected Close to refuse foreign file")
	}
	if _, err := os.Stat(foreignFile); err != nil {
		t.Fatalf("foreign file was removed: %v", err)
	}
	res, err := Close(context.Background(), CloseOptions{TaskID: "t-5555555555555555", StateDir: stateDir})
	if err != nil || !res.AlreadyAbsent {
		t.Fatalf("expected AlreadyAbsent=true, err=nil; got %+v %v", res, err)
	}

	// 6. Lingering AgentSock fails Close and preserves state.json for retry.
	lingeringID := "t-6666666666666666"
	lingeringDir, err := CreateOwnedTaskDir(stateDir, lingeringID)
	if err != nil {
		t.Fatalf("CreateOwnedTaskDir lingering: %v", err)
	}
	lingeringSock := filepath.Join(root, "s.linger.sshd.9999")
	startTinyProbeAgent(t, lingeringSock)
	dev, ino, err := VerifyOwnedSocket(lingeringSock)
	if err != nil {
		t.Fatalf("VerifyOwnedSocket: %v", err)
	}
	if err := WriteStateAtomic(lingeringDir, &TaskState{
		Version: StateVersion, TaskID: lingeringID, Status: StatusReady,
		ForwardedSock: lingeringSock, ForwardedSockDev: dev, ForwardedSockIno: ino,
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Minute),
	}); err != nil {
		t.Fatalf("WriteStateAtomic: %v", err)
	}
	shortCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, err := Close(shortCtx, CloseOptions{TaskID: lingeringID, StateDir: stateDir}); err == nil || !strings.Contains(err.Error(), "remained active") {
		t.Fatalf("expected Close to fail on lingering socket, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(lingeringDir, StateFileName)); err != nil {
		t.Fatalf("expected lingering state.json to be preserved: %v", err)
	}
}

func startTinyProbeAgent(t *testing.T, sockPath string) {
	t.Helper()
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen %s: %v", sockPath, err)
	}
	_ = os.Chmod(sockPath, 0o600)
	t.Cleanup(func() { _ = ln.Close(); _ = os.Remove(sockPath) })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lb [4]byte
				if _, err := io.ReadFull(conn, lb[:]); err != nil {
					return
				}
				n := binary.BigEndian.Uint32(lb[:])
				if n == 0 || n > 1024 {
					return
				}
				msg := make([]byte, n)
				if _, err := io.ReadFull(conn, msg); err != nil {
					return
				}
				if msg[0] == sshAgentRequestIdentities {
					_, _ = conn.Write([]byte{0, 0, 0, 5, sshAgentIdentitiesAnswer, 0, 0, 0, 0})
				}
			}(c)
		}
	}()
}

func TestSelectForwardedAgentRecoveryAndNearestSSHD(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "saa-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	defaultSock := filepath.Join(root, "bitwarden.sock")
	fwdSock1 := filepath.Join(root, "s.abc123.sshd.4242")
	fwdSock2 := filepath.Join(root, "agent.4243")
	startTinyProbeAgent(t, defaultSock)
	startTinyProbeAgent(t, fwdSock1)
	startTinyProbeAgent(t, fwdSock2)

	euid := os.Geteuid()
	procs := map[int]procEntry{
		500: {ppid: 400, uid: euid, comm: "fish"},
		400: {ppid: 300, uid: euid, comm: "sshd-session"},
		300: {ppid: 200, uid: euid, comm: "sshd"},
		200: {ppid: 100, uid: euid, comm: "sshd-session"},
		100: {ppid: 1, uid: 0, comm: "launchd"},
	}
	if nearest, ok := findNearestOwnedSSHD(500, euid, procs); !ok || nearest != 400 {
		t.Fatalf("findNearestOwnedSSHD = (%d, %v), want (400, true)", nearest, ok)
	}
	if got, _, _, err := selectForwardedAgent(defaultSock, defaultSock, []string{fwdSock1}, true, nil); err != nil || got != fwdSock1 {
		t.Fatalf("clobbered recovery = (%q, %v), want %q", got, err, fwdSock1)
	}
	if _, _, _, err := selectForwardedAgent(defaultSock, defaultSock, []string{fwdSock1, fwdSock2}, true, nil); err == nil {
		t.Fatal("expected ambiguous candidates to fail closed")
	}
	if _, _, _, err := selectForwardedAgent(fwdSock1, defaultSock, nil, true, nil); err == nil {
		t.Fatal("expected zero candidates on nearest sshd to fail closed")
	}
	if _, _, _, err := selectForwardedAgent(fwdSock1, defaultSock, nil, false, errors.New("lsof failed")); err == nil {
		t.Fatal("expected !inspected to fail closed")
	}
}

func TestSSHGuardChecks(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "sag-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	agentSock := filepath.Join(root, "s.guard.sshd.1000")
	startTinyProbeAgent(t, agentSock)
	diskKey := filepath.Join(root, "disk_key")
	if err := os.WriteFile(diskKey, []byte("dummy"), 0o600); err != nil {
		t.Fatalf("write dummy disk_key: %v", err)
	}

	base := func(extra ...string) []string {
		args := append([]string{}, extra...)
		args = append(args, antiFallbackSSHOptions(agentSock)...)
		args = append(args, "-F", "/dev/null", "guarded", "true")
		return args
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"explicit IdentityFile", append(antiFallbackSSHOptions(agentSock), "-F", "/dev/null", "-i", diskKey, "guarded", "true"), "IdentityFile"},
		{"active ProxyCommand", base("-o", "ProxyCommand=ssh jump -W %h:%p"), "ProxyCommand"},
		{"active PKCS11Provider", base("-o", "PKCS11Provider=/usr/lib/pkcs11.so"), "PKCS11Provider"},
		{"active ForkAfterAuthentication", base("-o", "ForkAfterAuthentication=yes"), "ForkAfterAuthentication"},
		{"ControlPath whitespace none", append(antiFallbackSSHOptions(agentSock), "-F", "/dev/null", "-S", " none ", "guarded", "true"), "ControlPath"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateGuardedSSH(context.Background(), tc.args, agentSock)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validateGuardedSSH(%s) = %v, want substring %q", tc.name, err, tc.want)
			}
		})
	}
}
