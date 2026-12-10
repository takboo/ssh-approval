package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ssh-approval/internal/approval"
)

const (
	sshAgentFailure           byte = 5
	sshAgentRequestIdentities byte = 11
	sshAgentIdentitiesAnswer  byte = 12
	sshAgentSignRequest       byte = 13
	sshAgentSignResponse      byte = 14
)

var (
	builtBinOnce sync.Once
	builtBinPath string
	builtBinErr  error
)

func getCompiledCLI(t *testing.T) string {
	t.Helper()
	builtBinOnce.Do(func() {
		dir, err := os.MkdirTemp("/tmp", "sab-*")
		if err != nil {
			builtBinErr = err
			return
		}
		bin := filepath.Join(dir, "ssh-approval")
		buildArgs := []string{"build"}
		if cliRaceEnabled {
			buildArgs = append(buildArgs, "-race")
		}
		buildArgs = append(buildArgs, "-o", bin, ".")
		cmd := exec.Command("go", buildArgs...)
		if out, err := cmd.CombinedOutput(); err != nil {
			builtBinErr = fmt.Errorf("go build: %w\n%s", err, out)
			return
		}
		builtBinPath = bin
	})
	if builtBinErr != nil {
		t.Fatalf("compile ssh-approval CLI: %v", builtBinErr)
	}
	return builtBinPath
}

func TestMain(m *testing.M) {
	code := m.Run()
	if builtBinPath != "" {
		_ = os.RemoveAll(filepath.Dir(builtBinPath))
	}
	os.Exit(code)
}

type mockAgentKey struct {
	comment string
	pubBlob []byte
	privKey ed25519.PrivateKey
}

type mockSSHAgent struct {
	sockPath string
	keys     []mockAgentKey
	listener net.Listener

	reject        atomic.Bool
	signCount     atomic.Int64
	approvedCount atomic.Int64
	keySigns      []atomic.Int64

	mu          sync.Mutex
	conns       map[net.Conn]struct{}
	closed      bool
	closedCh    chan struct{}
	holdRelease <-chan struct{}
	holdEntered chan<- struct{}
	wg          sync.WaitGroup
}

func sshEncodeString(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out[:4], uint32(len(b)))
	copy(out[4:], b)
	return out
}

func sshReadString(b []byte) ([]byte, []byte, error) {
	if len(b) < 4 {
		return nil, nil, errors.New("truncated ssh string length")
	}
	n := binary.BigEndian.Uint32(b[:4])
	if uint64(len(b)-4) < uint64(n) {
		return nil, nil, errors.New("truncated ssh string payload")
	}
	return b[4 : 4+n], b[4+n:], nil
}

func generateMockAgentKey(t *testing.T, comment string) mockAgentKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	pubBlob := append(sshEncodeString([]byte("ssh-ed25519")), sshEncodeString(pub)...)
	return mockAgentKey{comment: comment, pubBlob: pubBlob, privKey: priv}
}

func loadOpenSSHEd25519Key(t *testing.T, keyPath, comment string) mockAgentKey {
	t.Helper()
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key %s: %v", keyPath, err)
	}
	var b64 strings.Builder
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-----") {
			continue
		}
		b64.WriteString(line)
	}
	blob, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		t.Fatalf("decode key %s: %v", keyPath, err)
	}
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(blob, []byte(magic)) {
		t.Fatalf("key %s missing openssh-key-v1 header", keyPath)
	}
	rest := blob[len(magic):]
	for range 3 { // ciphername, kdfname, kdfoptions
		if _, rest, err = sshReadString(rest); err != nil {
			t.Fatalf("parse key %s header: %v", keyPath, err)
		}
	}
	if len(rest) < 4 || binary.BigEndian.Uint32(rest[:4]) != 1 {
		t.Fatalf("key %s expected 1 key", keyPath)
	}
	rest = rest[4:]
	pubBlob, rest, err := sshReadString(rest)
	if err != nil {
		t.Fatalf("parse key %s pubBlob: %v", keyPath, err)
	}
	privBlock, _, err := sshReadString(rest)
	if err != nil || len(privBlock) < 8 {
		t.Fatalf("parse key %s privBlock: %v", keyPath, err)
	}
	privRest := privBlock[8:] // checkint1, checkint2
	keyType, privRest, err := sshReadString(privRest)
	if err != nil || string(keyType) != "ssh-ed25519" {
		t.Fatalf("parse key %s type=%q err=%v", keyPath, string(keyType), err)
	}
	pub32, privRest, err := sshReadString(privRest)
	if err != nil || len(pub32) != ed25519.PublicKeySize {
		t.Fatalf("parse key %s pub32 len=%d err=%v", keyPath, len(pub32), err)
	}
	priv64, _, err := sshReadString(privRest)
	if err != nil || len(priv64) != ed25519.PrivateKeySize {
		t.Fatalf("parse key %s priv64 len=%d err=%v", keyPath, len(priv64), err)
	}
	return mockAgentKey{
		comment: comment,
		pubBlob: append([]byte(nil), pubBlob...),
		privKey: ed25519.PrivateKey(append([]byte(nil), priv64...)),
	}
}

func newMockSSHAgent(t *testing.T, sockPath, comment string) *mockSSHAgent {
	t.Helper()
	return newMultiKeyMockSSHAgent(t, sockPath, []mockAgentKey{generateMockAgentKey(t, comment)})
}

func newMultiKeyMockSSHAgent(t *testing.T, sockPath string, keys []mockAgentKey) *mockSSHAgent {
	t.Helper()
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen mock agent %s: %v", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		ln.Close()
		t.Fatalf("chmod mock agent %s: %v", sockPath, err)
	}
	a := &mockSSHAgent{
		sockPath: sockPath,
		keys:     append([]mockAgentKey(nil), keys...),
		keySigns: make([]atomic.Int64, len(keys)),
		listener: ln,
		conns:    make(map[net.Conn]struct{}),
		closedCh: make(chan struct{}),
	}
	a.wg.Add(1)
	go a.serve()
	t.Cleanup(a.Close)
	return a
}

func (a *mockSSHAgent) Sock() string             { return a.sockPath }
func (a *mockSSHAgent) SignCount() int64         { return a.signCount.Load() }
func (a *mockSSHAgent) ApprovedSignCount() int64 { return a.approvedCount.Load() }
func (a *mockSSHAgent) SetReject(v bool)         { a.reject.Store(v) }
func (a *mockSSHAgent) SetHold(release <-chan struct{}, entered chan<- struct{}) {
	a.mu.Lock()
	a.holdRelease = release
	a.holdEntered = entered
	a.mu.Unlock()
}
func (a *mockSSHAgent) AuthorizedKey() string {
	return a.AuthorizedKeyAt(0)
}
func (a *mockSSHAgent) AuthorizedKeyAt(idx int) string {
	k := a.keys[idx]
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(k.pubBlob) + " " + k.comment
}

func (a *mockSSHAgent) Close() {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	close(a.closedCh)
	_ = a.listener.Close()
	for c := range a.conns {
		_ = c.Close()
	}
	a.mu.Unlock()
	a.wg.Wait()
	_ = os.Remove(a.sockPath)
}

func (a *mockSSHAgent) serve() {
	defer a.wg.Done()
	for {
		conn, err := a.listener.Accept()
		if err != nil {
			return
		}
		a.mu.Lock()
		if a.closed {
			a.mu.Unlock()
			_ = conn.Close()
			return
		}
		a.conns[conn] = struct{}{}
		a.mu.Unlock()

		a.wg.Add(1)
		go func(c net.Conn) {
			defer a.wg.Done()
			defer func() {
				a.mu.Lock()
				delete(a.conns, c)
				a.mu.Unlock()
				_ = c.Close()
			}()
			a.handleConn(c)
		}(conn)
	}
}

func (a *mockSSHAgent) handleConn(c net.Conn) {
	var lenBuf [4]byte
	for {
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			return
		}
		msgLen := binary.BigEndian.Uint32(lenBuf[:])
		if msgLen == 0 || msgLen > 1<<20 {
			return
		}
		msg := make([]byte, msgLen)
		if _, err := io.ReadFull(c, msg); err != nil {
			return
		}
		resp := a.handleMessage(msg)
		var outLen [4]byte
		binary.BigEndian.PutUint32(outLen[:], uint32(len(resp)))
		if _, err := c.Write(outLen[:]); err != nil {
			return
		}
		if _, err := c.Write(resp); err != nil {
			return
		}
	}
}

func (a *mockSSHAgent) handleMessage(msg []byte) []byte {
	switch msg[0] {
	case sshAgentRequestIdentities:
		var buf bytes.Buffer
		buf.WriteByte(sshAgentIdentitiesAnswer)
		var nkeys [4]byte
		binary.BigEndian.PutUint32(nkeys[:], uint32(len(a.keys)))
		buf.Write(nkeys[:])
		for _, k := range a.keys {
			buf.Write(sshEncodeString(k.pubBlob))
			buf.Write(sshEncodeString([]byte(k.comment)))
		}
		return buf.Bytes()

	case sshAgentSignRequest:
		a.signCount.Add(1)
		a.mu.Lock()
		release, entered := a.holdRelease, a.holdEntered
		a.mu.Unlock()
		if release != nil {
			if entered != nil {
				select {
				case entered <- struct{}{}:
				default:
				}
			}
			select {
			case <-release:
			case <-a.closedCh:
				return []byte{sshAgentFailure}
			}
		}
		keyBlob, rest, err := sshReadString(msg[1:])
		if err != nil {
			return []byte{sshAgentFailure}
		}
		var matched *mockAgentKey
		for i := range a.keys {
			if bytes.Equal(keyBlob, a.keys[i].pubBlob) {
				a.keySigns[i].Add(1)
				matched = &a.keys[i]
				break
			}
		}
		if matched == nil || a.reject.Load() {
			return []byte{sshAgentFailure}
		}
		data, _, err := sshReadString(rest)
		if err != nil {
			return []byte{sshAgentFailure}
		}
		sig := ed25519.Sign(matched.privKey, data)
		sigBlob := append(sshEncodeString([]byte("ssh-ed25519")), sshEncodeString(sig)...)
		a.approvedCount.Add(1)
		return append([]byte{sshAgentSignResponse}, sshEncodeString(sigBlob)...)

	default:
		return []byte{sshAgentFailure}
	}
}

type testSSHD struct {
	name    string
	port    int
	cmd     *exec.Cmd
	logPath string
}

func findSSHD(t *testing.T) string {
	t.Helper()
	for _, candidate := range []string{"/usr/sbin/sshd", "sshd"} {
		if p, err := exec.LookPath(candidate); err == nil {
			return p
		}
	}
	t.Fatal("sshd not found")
	return ""
}

func allocatePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate ephemeral port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func generateSSHKey(t *testing.T, keyPath string) string {
	t.Helper()
	cmd := exec.Command("ssh-keygen", "-t", "ed25519", "-N", "", "-f", keyPath, "-q")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen %s: %v\n%s", keyPath, err, out)
	}
	pub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatalf("read pubkey %s.pub: %v", keyPath, err)
	}
	return strings.TrimSpace(string(pub))
}

func startTestSSHD(t *testing.T, root, name, authKeys string, extraArgs ...string) *testSSHD {
	t.Helper()
	sshdPath := findSSHD(t)
	hostKey := filepath.Join(root, name+"_hk")
	generateSSHKey(t, hostKey)

	authKeysPath := filepath.Join(root, name+"_ak")
	if err := os.WriteFile(authKeysPath, []byte(authKeys+"\n"), 0o600); err != nil {
		t.Fatalf("write authorized_keys for %s: %v", name, err)
	}

	port := allocatePort(t)
	logPath := filepath.Join(root, name+"_sshd.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("create sshd log %s: %v", logPath, err)
	}
	srv := &testSSHD{name: name, port: port, logPath: logPath}
	sshdArgs := []string{
		"-D", "-e",
		"-f", "/dev/null",
		"-p", fmt.Sprintf("%d", port),
		"-h", hostKey,
		"-o", "ListenAddress=127.0.0.1",
		"-o", "PidFile=none",
		"-o", "AuthorizedKeysFile=" + authKeysPath,
		"-o", "StrictModes=no",
		"-o", "UsePAM=no",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "PubkeyAuthentication=yes",
		"-o", "AllowAgentForwarding=yes",
		"-o", "PrintMotd=no",
		"-o", "PrintLastLog=no",
	}
	sshdArgs = append(sshdArgs, extraArgs...)
	cmd := exec.Command(sshdPath, sshdArgs...)
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("start sshd %s: %v", name, err)
	}
	_ = logFile.Close()
	srv.cmd = cmd

	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		if t.Failed() {
			if data, err := os.ReadFile(logPath); err == nil {
				t.Logf("sshd[%s] stderr:\n%s", name, string(data))
			}
		}
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return srv
		}
		time.Sleep(25 * time.Millisecond)
	}
	data, _ := os.ReadFile(logPath)
	t.Fatalf("sshd %s did not start listening on %s\nstderr:\n%s", name, addr, string(data))
	return nil
}

type e2eEnv struct {
	t             *testing.T
	root          string
	binPath       string
	stateDir      string
	sshConfig     string
	diskKeyConfig string
	targetPort    int
	defaultAgent  *mockSSHAgent
	approverAgent *mockSSHAgent
}

func newE2EEnv(t *testing.T, withAuthorizedDiskKey bool) *e2eEnv {
	t.Helper()
	return newE2EEnvWithApproverKeys(t, withAuthorizedDiskKey, nil)
}

func newE2EEnvWithApproverKeys(t *testing.T, withAuthorizedDiskKey bool, keys []mockAgentKey) *e2eEnv {
	t.Helper()
	root, err := os.MkdirTemp("/tmp", "sa-*")
	if err != nil {
		t.Fatalf("mkdirtemp /tmp/sa-*: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	binPath := getCompiledCLI(t)
	stateDir := filepath.Join(root, "st")
	defaultAgent := newMockSSHAgent(t, filepath.Join(root, "d.sock"), "default-agent")
	if len(keys) == 0 {
		keys = []mockAgentKey{generateMockAgentKey(t, "approver-agent")}
	}
	approverAgent := newMultiKeyMockSSHAgent(t, filepath.Join(root, "a.sock"), keys)

	triggerKeyPath := filepath.Join(root, "trig")
	triggerPub := generateSSHKey(t, triggerKeyPath)

	targetKeys := []string{defaultAgent.AuthorizedKey(), approverAgent.AuthorizedKey()}
	var diskKeyPath string
	if withAuthorizedDiskKey {
		diskKeyPath = filepath.Join(root, "disk_key")
		targetKeys = append(targetKeys, generateSSHKey(t, diskKeyPath))
	}

	cfgPath := filepath.Join(root, "cfg")
	executorSSHD := startTestSSHD(t, root, "exec", approverAgent.AuthorizedKey())
	targetSSHD := startTestSSHD(t, root, "targ", strings.Join(targetKeys, "\n"))
	forcedCmd := fmt.Sprintf(
		"%s approve --to executor --agent %s --ssh-config %s --remote-bin %s --state-dir %s",
		binPath, approverAgent.Sock(), cfgPath, binPath, stateDir,
	)
	approverSSHD := startTestSSHD(t, root, "appr", fmt.Sprintf(`restrict,command="%s" %s`, forcedCmd, triggerPub))

	u, err := user.Current()
	if err != nil {
		t.Fatalf("current user: %v", err)
	}
	baseCfg := fmt.Sprintf(`Host *
  User %s
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  GlobalKnownHostsFile /dev/null
  LogLevel ERROR
  IdentityAgent %s

Host approver
  HostName 127.0.0.1
  Port %d
  IdentityFile %s
  IdentitiesOnly yes
  IdentityAgent none

Host executor
  HostName 127.0.0.1
  Port %d

Host target
  HostName 127.0.0.1
  Port %d
  IdentityAgent %s
`, u.Username, defaultAgent.Sock(), approverSSHD.port, triggerKeyPath, executorSSHD.port, targetSSHD.port, defaultAgent.Sock())
	if err := os.WriteFile(cfgPath, []byte(baseCfg), 0o600); err != nil {
		t.Fatalf("write ssh config: %v", err)
	}

	var diskKeyConfig string
	if withAuthorizedDiskKey {
		diskKeyConfig = filepath.Join(root, "cfg_disk")
		if err := os.WriteFile(diskKeyConfig, []byte(baseCfg+fmt.Sprintf("  IdentityFile %s\n", diskKeyPath)), 0o600); err != nil {
			t.Fatalf("write disk-key ssh config: %v", err)
		}
	}

	return &e2eEnv{
		t:             t,
		root:          root,
		binPath:       binPath,
		stateDir:      stateDir,
		sshConfig:     cfgPath,
		diskKeyConfig: diskKeyConfig,
		targetPort:    targetSSHD.port,
		defaultAgent:  defaultAgent,
		approverAgent: approverAgent,
	}
}

func (e *e2eEnv) commandEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "SSH_AUTH_SOCK=") && !strings.HasPrefix(kv, "GIT_") {
			env = append(env, kv)
		}
	}
	return append(env, "SSH_AUTH_SOCK="+e.defaultAgent.Sock(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
}

func (e *e2eEnv) runCLIContext(ctx context.Context, args ...string) (string, string, int, error) {
	cmd := exec.CommandContext(ctx, e.binPath, args...)
	cmd.Env = e.commandEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return stdout.String(), stderr.String(), -1, ctxErr
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return stdout.String(), stderr.String(), exitErr.ExitCode(), nil
		}
		return stdout.String(), stderr.String(), -1, err
	}
	return stdout.String(), stderr.String(), 0, nil
}

func (e *e2eEnv) runCLI(args ...string) (string, string, int) {
	e.t.Helper()
	stdout, stderr, code, err := e.runCLIContext(context.Background(), args...)
	if err != nil {
		e.t.Fatalf("exec %v failed: %v", args, err)
	}
	return stdout, stderr, code
}

func (e *e2eEnv) runLocalGit(args ...string) string {
	e.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Env = e.commandEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		e.t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

type taskStateView struct {
	Status        string    `json:"status"`
	AgentSock     string    `json:"agent_sock"`
	ForwardedSock string    `json:"forwarded_sock"`
	ExpiresAt     time.Time `json:"expires_at"`
}

func (e *e2eEnv) readTaskState(taskID string) taskStateView {
	e.t.Helper()
	data, err := os.ReadFile(filepath.Join(e.stateDir, taskID, "state.json"))
	if err != nil {
		e.t.Fatalf("read state.json for %s: %v", taskID, err)
	}
	var st taskStateView
	if err := json.Unmarshal(data, &st); err != nil {
		e.t.Fatalf("unmarshal state.json for %s: %v", taskID, err)
	}
	return st
}

func waitForGone(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected %s to be removed within %s, but it still exists", path, timeout)
}

func killCallbackSSHForTask(t *testing.T, taskID string) {
	t.Helper()
	out, err := exec.Command("ps", "-eo", "pid=,args=").Output()
	if err != nil {
		t.Fatalf("ps failed: %v", err)
	}
	needle := "receive --task " + taskID
	killed := 0
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, needle) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || filepath.Base(fields[1]) != "ssh" {
			continue
		}
		if pid, err := strconv.Atoi(fields[0]); err == nil && syscall.Kill(pid, syscall.SIGKILL) == nil {
			killed++
		}
	}
	if killed == 0 {
		t.Fatalf("could not find callback ssh process for task %s", taskID)
	}
}

func TestE2EOpenRunClose(t *testing.T) {
	env := newE2EEnv(t, false)

	stdout, stderr, code := env.runCLI(
		"open", "--via", "approver", "--host", "target",
		"--ssh-config", env.sshConfig, "--state-dir", env.stateDir,
	)
	if code != 0 {
		t.Fatalf("open failed (code=%d): %s", code, stderr)
	}
	taskID := strings.TrimSpace(stdout)
	t.Cleanup(func() { _, _, _ = env.runCLI("close", taskID, "--state-dir", env.stateDir) })
	st := env.readTaskState(taskID)
	wantAgentSock := filepath.Join(env.stateDir, taskID, "a.sock")
	if st.AgentSock != wantAgentSock || st.ForwardedSock == "" || st.ForwardedSock == env.defaultAgent.Sock() {
		t.Fatalf("unexpected task sockets: %+v", st)
	}
	afterOpen := env.approverAgent.ApprovedSignCount()
	if afterOpen < 1 || env.defaultAgent.SignCount() != 0 {
		t.Fatalf("unexpected signs after open: approver=%d default=%d", afterOpen, env.defaultAgent.SignCount())
	}

	// Run #1: direct ssh.
	stdout, stderr, code = env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "ok1")
	if code != 0 || strings.TrimSpace(stdout) != "ok1" {
		t.Fatalf("run #1 failed (code=%d) stdout=%q stderr=%q", code, stdout, stderr)
	}
	afterRun1 := env.approverAgent.ApprovedSignCount()
	if afterRun1 <= afterOpen || env.defaultAgent.SignCount() != 0 {
		t.Fatalf("unexpected signs after run #1: approver=%d default=%d", afterRun1, env.defaultAgent.SignCount())
	}

	// Reuse the task for another SSH connection, Git signing, and Git SSH.
	stdout, stderr, code = env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "ok2")
	if code != 0 || strings.TrimSpace(stdout) != "ok2" {
		t.Fatalf("run #2 failed (code=%d) stdout=%q stderr=%q", code, stdout, stderr)
	}
	if env.approverAgent.ApprovedSignCount() <= afterRun1 || env.defaultAgent.SignCount() != 0 {
		t.Fatalf("unexpected signs after run #2: approver=%d default=%d", env.approverAgent.ApprovedSignCount(), env.defaultAgent.SignCount())
	}
	repo := filepath.Join(env.root, "repo")
	env.runLocalGit("init", "--quiet", "--template=", repo)
	const signer = "fixture@example.invalid"
	publicKey := env.approverAgent.AuthorizedKey() + "\n"
	publicKeyPath := filepath.Join(env.root, "signer.pub")
	allowedSignersPath := filepath.Join(env.root, "allowed-signers")
	if err := os.WriteFile(publicKeyPath, []byte(publicKey), 0o600); err != nil {
		t.Fatalf("write public signing key: %v", err)
	}
	if err := os.WriteFile(allowedSignersPath, []byte(signer+" "+publicKey), 0o600); err != nil {
		t.Fatalf("write allowed signers: %v", err)
	}
	beforeSign := env.approverAgent.ApprovedSignCount()
	stdout, stderr, code = env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "git", "-C", repo,
		"-c", "user.name=SSH Approval Fixture", "-c", "user.email="+signer,
		"-c", "gpg.format=ssh", "-c", "user.signingkey="+publicKeyPath,
		"commit", "--allow-empty", "-S", "-m", "fixture")
	if code != 0 {
		t.Fatalf("Git commit -S failed (code=%d) stdout=%q stderr=%q", code, stdout, stderr)
	}
	commit := env.runLocalGit("-C", repo, "rev-parse", "HEAD")
	env.runLocalGit("-C", repo, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+allowedSignersPath, "verify-commit", commit)
	if env.approverAgent.ApprovedSignCount() <= beforeSign || env.defaultAgent.SignCount() != 0 {
		t.Fatalf("unexpected signs for Git commit -S: approver=%d default=%d", env.approverAgent.ApprovedSignCount(), env.defaultAgent.SignCount())
	}

	beforeRemote := env.approverAgent.ApprovedSignCount()
	stdout, stderr, code = env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "git", "-C", repo, "ls-remote",
		"--upload-pack=env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null git-upload-pack", "ssh://target"+repo, "HEAD")
	if code != 0 || strings.TrimSpace(stdout) != commit+"\tHEAD" {
		t.Fatalf("Git ls-remote failed (code=%d) stdout=%q stderr=%q", code, stdout, stderr)
	}
	if env.approverAgent.ApprovedSignCount() <= beforeRemote || env.defaultAgent.SignCount() != 0 {
		t.Fatalf("unexpected signs for Git ls-remote: approver=%d default=%d", env.approverAgent.ApprovedSignCount(), env.defaultAgent.SignCount())
	}

	// Close + idempotent repeated close + cleanup verification.
	if _, stderr, code = env.runCLI("close", taskID, "--state-dir", env.stateDir); code != 0 {
		t.Fatalf("close failed (code=%d): %s", code, stderr)
	}
	waitForGone(t, filepath.Join(env.stateDir, taskID), 2*time.Second)
	waitForGone(t, st.ForwardedSock, 2*time.Second)

	stdout, stderr, code = env.runCLI("close", taskID, "--state-dir", env.stateDir)
	if code != 0 || !strings.Contains(stdout, "already closed") {
		t.Fatalf("repeated close: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Run #3 after close must fail non-zero without touching defaultAgent.
	stdout, stderr, code = env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "ok3")
	if code == 0 || strings.TrimSpace(stderr) == "" || env.defaultAgent.SignCount() != 0 {
		t.Fatalf("run #3 after close: code=%d stdout=%q stderr=%q defaultSigns=%d", code, stdout, stderr, env.defaultAgent.SignCount())
	}
}

func TestE2EBusinessProxyJump(t *testing.T) {
	const targetKey, jumpKey = 0, 1
	jumpDiskKey := filepath.Join(t.TempDir(), "jump-key")
	jumpPublicKey := generateSSHKey(t, jumpDiskKey)
	env := newE2EEnvWithApproverKeys(t, false, []mockAgentKey{
		generateMockAgentKey(t, "target"), loadOpenSSHEd25519Key(t, jumpDiskKey, "jump"),
	})
	jump := startTestSSHD(t, env.root, "jump", jumpPublicKey+"\n"+env.defaultAgent.AuthorizedKey(),
		"-o", fmt.Sprintf("PermitOpen=127.0.0.1:%d", env.targetPort))
	second := startTestSSHD(t, env.root, "second", jumpPublicKey+"\n"+env.defaultAgent.AuthorizedKey(),
		"-o", fmt.Sprintf("PermitOpen=127.0.0.1:%d", jump.port))
	baseConfig, err := os.ReadFile(env.sshConfig)
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(env.root, "unexpected-proxy-command")
	config := filepath.Join(env.root, "jump-cfg")
	if err := os.WriteFile(config, append(baseConfig, fmt.Appendf(nil, `
Host jump-fixture
  HostName 127.0.0.1
  Port %d
  ForwardAgent yes
  IdentitiesOnly yes
  IdentityFile %s.pub

Host first-fixture
  HostName 127.0.0.1
  Port %d
  IdentitiesOnly yes
  IdentityFile %s.pub

Host git-target
  HostName 127.0.0.1
  Port %d
  ProxyJump jump-fixture

Host command-target
  HostName 127.0.0.1
  Port %d
  ProxyCommand touch %s
`, jump.port, jumpDiskKey, second.port, jumpDiskKey, env.targetPort, env.targetPort, marker)...), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := env.runCLI("open", "--via", "approver", "--host", "target",
		"--ssh-config", env.sshConfig, "--state-dir", env.stateDir)
	if code != 0 {
		t.Fatalf("open failed (code=%d): %s", code, stderr)
	}
	taskID := strings.TrimSpace(stdout)
	t.Cleanup(func() { _, _, _ = env.runCLI("close", taskID, "--state-dir", env.stateDir) })
	run := func(args ...string) (string, string, int) {
		return env.runCLI(append([]string{"run", taskID, "--state-dir", env.stateDir, "--ssh-config", config, "--"}, args...)...)
	}
	counts := func() [3]int64 {
		return [3]int64{env.approverAgent.keySigns[jumpKey].Load(), env.approverAgent.keySigns[targetKey].Load(), env.defaultAgent.SignCount()}
	}
	checkSigns := func(t *testing.T, before, delta [3]int64) {
		t.Helper()
		want := [3]int64{before[0] + delta[0], before[1] + delta[1], before[2] + delta[2]}
		if got := counts(); got != want {
			t.Errorf("sign attempts (jump, target, local) = %v, want %v (started at %v)", got, want, before)
		}
	}

	t.Run("explicit_jump", func(t *testing.T) {
		shell := filepath.Join(env.root, "exec-rejecting-shell")
		if err := os.WriteFile(shell, []byte("#!/bin/sh\nprintf 'invalid proxy stream\\n'\nexit 91\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SHELL", shell)
		before := counts()
		out, stderr, code := run("ssh", "-F", config, "-J", "jump-fixture", "target", "echo", "jump-ok")
		if code != 0 || strings.TrimSpace(out) != "jump-ok" {
			t.Errorf("explicit jump: code=%d stdout=%q stderr=%q", code, out, stderr)
		}
		checkSigns(t, before, [3]int64{1, 1, 0})
	})
	t.Run("configured_git_jump", func(t *testing.T) {
		repo := filepath.Join(env.root, "repo")
		env.runLocalGit("init", "--quiet", "--template=", repo)
		env.runLocalGit("-C", repo, "-c", "user.name=SSH Approval Fixture", "-c", "user.email=fixture@example.invalid",
			"commit", "--allow-empty", "-m", "fixture")
		commit := env.runLocalGit("-C", repo, "rev-parse", "HEAD")
		before := counts()
		out, stderr, code := run("git", "-C", repo, "ls-remote",
			"--upload-pack=env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null git-upload-pack", "ssh://git-target"+repo, "HEAD")
		if code != 0 || strings.TrimSpace(out) != commit+"\tHEAD" {
			t.Errorf("configured Git jump: code=%d stdout=%q stderr=%q", code, out, stderr)
		}
		checkSigns(t, before, [3]int64{1, 1, 0})
	})
	t.Run("chain", func(t *testing.T) {
		before := counts()
		out, stderr, code := run("ssh", "target", "-oProxyJump=first-fixture,jump-fixture", "echo", "chain-ok")
		if code != 0 || strings.TrimSpace(out) != "chain-ok" {
			t.Errorf("explicit chain: code=%d stdout=%q stderr=%q", code, out, stderr)
		}
		checkSigns(t, before, [3]int64{2, 1, 0})
	})
	t.Run("jump_rejects_without_disk_or_local_fallback", func(t *testing.T) {
		before := counts()
		env.approverAgent.SetReject(true)
		defer env.approverAgent.SetReject(false)
		out, stderr, code := run("ssh", "-Jjump-fixture", "target", "echo", "escape")
		if code == 0 || out != "" || !strings.Contains(stderr, "agent refused operation") {
			t.Errorf("rejected jump: code=%d stdout=%q stderr=%q", code, out, stderr)
		}
		checkSigns(t, before, [3]int64{1, 0, 0})
	})
	t.Run("arbitrary_proxy_command_is_never_run", func(t *testing.T) {
		before := counts()
		out, stderr, code := run("ssh", "command-target", "echo", "escape")
		if code == 0 || out != "" || !strings.Contains(stderr, "ProxyCommand") {
			t.Errorf("ProxyCommand: code=%d stdout=%q stderr=%q", code, out, stderr)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Errorf("ProxyCommand marker: want no file, got %v", err)
		}
		checkSigns(t, before, [3]int64{})
	})
	for _, args := range [][]string{{"ssh", "cancel-target", "true"}, {"git", "ls-remote", "ssh://cancel-target/fixture.git", "HEAD"}} {
		t.Run("cancel_"+args[0], func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			if err := listener.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			config := filepath.Join(env.root, "cancel-"+args[0])
			fixture := fmt.Sprintf(`Host stalled-jump
  HostName 127.0.0.1
  Port %d
  ConnectTimeout 20
Host cancel-target
  HostName 127.0.0.1
  Port %d
  ProxyJump stalled-jump
`, listener.Addr().(*net.TCPAddr).Port, env.targetPort)
			if err := os.WriteFile(config, []byte(fixture), 0o600); err != nil {
				t.Fatal(err)
			}
			scriptDir := t.TempDir()
			t.Setenv("TMPDIR", scriptDir)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, env.binPath, append([]string{"run", taskID, "--ssh-config", config, "--state-dir", env.stateDir, "--"}, args...)...)
			cmd.Env = env.commandEnv()
			cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
			cmd.WaitDelay = 5 * time.Second
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			var waitErr error
			go func() {
				waitErr = cmd.Wait()
				close(done)
			}()
			defer func() {
				cancel()
				<-done
			}()
			conn, err := listener.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			input := bufio.NewReader(conn)
			banner, err := input.ReadString('\n')
			if err != nil || !strings.HasPrefix(banner, "SSH-") {
				t.Fatalf("jump banner %q: %v", banner, err)
			}
			cancel()
			select {
			case <-done:
				var exitErr *exec.ExitError
				if !errors.As(waitErr, &exitErr) || exitErr.ExitCode() <= 0 {
					t.Errorf("expected an unsuccessful CLI exit after SIGTERM, got %v", waitErr)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("wrapper did not exit after SIGTERM")
			}
			if err := conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if _, err := input.ReadByte(); err != io.EOF {
				t.Fatalf("jump TCP must close after wrapper SIGTERM; got %v", err)
			}
			if files, err := os.ReadDir(scriptDir); err != nil || len(files) != 0 {
				t.Errorf("proxy scripts left after cancellation: %v, err=%v", files, err)
			}
		})
	}
	if out, stderr, code := env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "target", "echo", "task-still-usable"); code != 0 || strings.TrimSpace(out) != "task-still-usable" {
		t.Fatalf("task should remain usable after command cancellation: %d stdout %q stderr %q", code, out, stderr)
	}
}

func TestE2EApproverRejectAndPolicyGuards(t *testing.T) {
	t.Run("business_reject_no_fallback", func(t *testing.T) {
		env := newE2EEnv(t, true)
		stdout, stderr, code := env.runCLI(
			"open", "--via", "approver", "--host", "target",
			"--ssh-config", env.sshConfig, "--state-dir", env.stateDir,
		)
		if code != 0 {
			t.Fatalf("open failed (code=%d): %s", code, stderr)
		}
		taskID := strings.TrimSpace(stdout)
		t.Cleanup(func() { _, _, _ = env.runCLI("close", taskID, "--state-dir", env.stateDir) })

		before := env.approverAgent.SignCount()
		env.approverAgent.SetReject(true)
		if stdout, _, code := env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "fail"); code == 0 {
			t.Fatalf("expected rejected sign to fail, got stdout=%q", stdout)
		}
		if env.approverAgent.SignCount() <= before || env.defaultAgent.SignCount() != 0 {
			t.Fatalf("unexpected signs on reject: approver=%d default=%d", env.approverAgent.SignCount(), env.defaultAgent.SignCount())
		}

		// Tool does not cache approval/denial: subsequent request on same open task succeeds once allowed.
		env.approverAgent.SetReject(false)
		stdout, stderr, code = env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "ok")
		if code != 0 || strings.TrimSpace(stdout) != "ok" || env.defaultAgent.SignCount() != 0 {
			t.Fatalf("run after unreject failed: code=%d stdout=%q stderr=%q default=%d", code, stdout, stderr, env.defaultAgent.SignCount())
		}
	})

	t.Run("explicit_disk_identityfile_blocked_for_ssh_and_git", func(t *testing.T) {
		env := newE2EEnv(t, true)
		stdout, stderr, code := env.runCLI(
			"open", "--via", "approver", "--host", "target",
			"--ssh-config", env.sshConfig, "--state-dir", env.stateDir,
		)
		if code != 0 {
			t.Fatalf("open failed (code=%d): %s", code, stderr)
		}
		taskID := strings.TrimSpace(stdout)
		t.Cleanup(func() { _, _, _ = env.runCLI("close", taskID, "--state-dir", env.stateDir) })

		env.approverAgent.SetReject(true)
		if _, stderr, code := env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.diskKeyConfig, "target", "echo", "nope"); code == 0 || !strings.Contains(stderr, "IdentityFile") {
			t.Fatalf("expected direct ssh disk IdentityFile rejection: code=%d stderr=%q", code, stderr)
		}
		if _, stderr, code := env.runCLI("run", taskID, "--state-dir", env.stateDir, "--ssh-config", env.diskKeyConfig, "--", "sh", "-c", `eval "$GIT_SSH_COMMAND target echo nope"`); code == 0 || !strings.Contains(stderr, "IdentityFile") {
			t.Fatalf("expected GIT_SSH_COMMAND disk IdentityFile rejection: code=%d stderr=%q", code, stderr)
		}
		if env.defaultAgent.SignCount() != 0 {
			t.Fatalf("defaultAgent signed: %d", env.defaultAgent.SignCount())
		}
	})

	t.Run("caller_controlpath_escape_blocked", func(t *testing.T) {
		env := newE2EEnv(t, false)
		cmSock := filepath.Join(env.root, "cm.sock")
		cmCmd := exec.Command("ssh", "-F", env.sshConfig, "-M", "-S", cmSock, "-N", "target")
		cmCmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+env.defaultAgent.Sock())
		if err := cmCmd.Start(); err != nil {
			t.Fatalf("start ControlMaster: %v", err)
		}
		t.Cleanup(func() {
			if cmCmd.Process != nil {
				_ = cmCmd.Process.Kill()
				_ = cmCmd.Wait()
			}
		})
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
			if _, err := os.Lstat(cmSock); err == nil {
				break
			}
		}
		if _, err := os.Lstat(cmSock); err != nil {
			t.Fatalf("ControlMaster socket did not appear: %v", err)
		}
		baseline := env.defaultAgent.SignCount()

		stdout, stderr, code := env.runCLI(
			"open", "--via", "approver", "--host", "target",
			"--ssh-config", env.sshConfig, "--state-dir", env.stateDir,
		)
		if code != 0 {
			t.Fatalf("open failed (code=%d): %s", code, stderr)
		}
		taskID := strings.TrimSpace(stdout)
		t.Cleanup(func() { _, _, _ = env.runCLI("close", taskID, "--state-dir", env.stateDir) })

		for _, sockArg := range []string{cmSock, " none "} {
			if _, stderr, code := env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "-S", sockArg, "target", "echo", "escape"); code == 0 || !strings.Contains(stderr, "ControlPath") {
				t.Fatalf("expected ControlPath rejection for -S %q: code=%d stderr=%q", sockArg, code, stderr)
			}
		}
		if env.defaultAgent.SignCount() != baseline {
			t.Fatalf("defaultAgent signed during ControlPath test")
		}
	})

	t.Run("callback_reject_during_open_cleans_up", func(t *testing.T) {
		env := newE2EEnv(t, false)
		env.approverAgent.SetReject(true)
		if stdout, stderr, code := env.runCLI(
			"open", "--via", "approver", "--host", "target",
			"--ssh-config", env.sshConfig, "--state-dir", env.stateDir,
		); code == 0 || strings.TrimSpace(stderr) == "" {
			t.Fatalf("expected open to fail on callback reject: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if entries, err := os.ReadDir(env.stateDir); err == nil && len(entries) != 0 {
			t.Fatalf("expected empty stateDir after failed open, found %d entries", len(entries))
		}
		if env.defaultAgent.SignCount() != 0 {
			t.Fatalf("defaultAgent signed: %d", env.defaultAgent.SignCount())
		}
	})
}

func TestE2EMidTaskDisconnect(t *testing.T) {
	t.Run("callback_ssh_killed", func(t *testing.T) {
		env := newE2EEnv(t, false)
		stdout, stderr, code := env.runCLI(
			"open", "--via", "approver", "--host", "target",
			"--ssh-config", env.sshConfig, "--state-dir", env.stateDir,
		)
		if code != 0 {
			t.Fatalf("open failed (code=%d): %s", code, stderr)
		}
		taskID := strings.TrimSpace(stdout)
		st := env.readTaskState(taskID)

		if stdout, stderr, code := env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "ok"); code != 0 || strings.TrimSpace(stdout) != "ok" {
			t.Fatalf("pre-drop run failed (code=%d): %s", code, stderr)
		}

		killCallbackSSHForTask(t, taskID)
		waitForGone(t, st.ForwardedSock, 3*time.Second)
		waitForGone(t, filepath.Join(env.stateDir, taskID), 3*time.Second)

		if stdout, _, code := env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "after"); code == 0 || env.defaultAgent.SignCount() != 0 {
			t.Fatalf("post-drop run: code=%d stdout=%q default=%d", code, stdout, env.defaultAgent.SignCount())
		}
	})

	t.Run("approver_agent_closed_revokes_task", func(t *testing.T) {
		env := newE2EEnv(t, false)
		stdout, stderr, code := env.runCLI(
			"open", "--via", "approver", "--host", "target",
			"--ssh-config", env.sshConfig, "--state-dir", env.stateDir,
		)
		if code != 0 {
			t.Fatalf("open failed (code=%d): %s", code, stderr)
		}
		taskID := strings.TrimSpace(stdout)
		st := env.readTaskState(taskID)

		if stdout, stderr, code := env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "ok"); code != 0 || strings.TrimSpace(stdout) != "ok" {
			t.Fatalf("initial run failed (code=%d): %s", code, stderr)
		}

		env.approverAgent.Close()

		// Next run's ping probe detects dead approver agent and revokes the task.
		if stdout, _, code := env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "dead"); code == 0 {
			t.Fatalf("expected run after approverAgent close to fail, got stdout=%q", stdout)
		}
		waitForGone(t, filepath.Join(env.stateDir, taskID), 3*time.Second)
		waitForGone(t, st.ForwardedSock, 3*time.Second)
		if env.defaultAgent.SignCount() != 0 {
			t.Fatalf("defaultAgent signed: %d", env.defaultAgent.SignCount())
		}
	})
}

func TestE2EConcurrentTasks(t *testing.T) {
	env := newE2EEnv(t, false)

	out1, err1, code1 := env.runCLI("open", "--via", "approver", "--host", "target", "--ssh-config", env.sshConfig, "--state-dir", env.stateDir)
	if code1 != 0 {
		t.Fatalf("open task1 failed: %s", err1)
	}
	task1 := strings.TrimSpace(out1)
	st1 := env.readTaskState(task1)

	out2, err2, code2 := env.runCLI("open", "--via", "approver", "--host", "target", "--ssh-config", env.sshConfig, "--state-dir", env.stateDir)
	if code2 != 0 {
		t.Fatalf("open task2 failed: %s", err2)
	}
	task2 := strings.TrimSpace(out2)
	st2 := env.readTaskState(task2)
	t.Cleanup(func() { _, _, _ = env.runCLI("close", task2, "--state-dir", env.stateDir) })

	if task1 == task2 || st1.AgentSock == st2.AgentSock || st1.ForwardedSock == st2.ForwardedSock {
		t.Fatalf("expected distinct task IDs and sockets")
	}
	if _, stderr, code := env.runCLI("close", task1, "--state-dir", env.stateDir); code != 0 {
		t.Fatalf("close task1 failed: %s", stderr)
	}
	waitForGone(t, filepath.Join(env.stateDir, task1), 2*time.Second)
	waitForGone(t, st1.ForwardedSock, 2*time.Second)

	if _, _, code := env.runCLI("run", task1, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "dead"); code == 0 {
		t.Fatal("expected closed task1 run to fail")
	}

	beforeT2 := env.approverAgent.ApprovedSignCount()
	stdout, stderr, code := env.runCLI("run", task2, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "alive")
	if code != 0 || strings.TrimSpace(stdout) != "alive" || env.approverAgent.ApprovedSignCount() <= beforeT2 || env.defaultAgent.SignCount() != 0 {
		t.Fatalf("task2 run failed: code=%d stdout=%q stderr=%q default=%d", code, stdout, stderr, env.defaultAgent.SignCount())
	}

	if _, stderr, code := env.runCLI("close", task2, "--state-dir", env.stateDir); code != 0 {
		t.Fatalf("close task2 failed: %s", stderr)
	}
	waitForGone(t, filepath.Join(env.stateDir, task2), 2*time.Second)
	waitForGone(t, st2.ForwardedSock, 2*time.Second)
}

func TestE2EPendingApprovalRevokedOnClose(t *testing.T) {
	env := newE2EEnv(t, false)
	stdout, stderr, code := env.runCLI(
		"open", "--via", "approver", "--host", "target",
		"--ssh-config", env.sshConfig, "--state-dir", env.stateDir,
	)
	if code != 0 {
		t.Fatalf("open failed (code=%d): %s", code, stderr)
	}
	taskID := strings.TrimSpace(stdout)
	st := env.readTaskState(taskID)

	// Hold the next signing request at approverAgent (simulating a pending Bitwarden prompt).
	releaseCh := make(chan struct{})
	enteredCh := make(chan struct{}, 1)
	env.approverAgent.SetHold(releaseCh, enteredCh)
	defer env.approverAgent.SetHold(nil, nil)

	type runRes struct {
		stdout, stderr string
		code           int
		err            error
	}
	runCtx, cancelRun := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelRun()
	runDone := make(chan runRes, 1)
	go func() {
		so, se, rc, err := env.runCLIContext(runCtx, "run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "pending")
		runDone <- runRes{stdout: so, stderr: se, code: rc, err: err}
	}()

	select {
	case <-enteredCh:
	case <-time.After(5 * time.Second):
		close(releaseCh)
		cancelRun()
		t.Fatal("pending run -- ssh did not reach approverAgent signing request")
	}

	// Close the task while authentication is still pending approval.
	if _, stderr, code := env.runCLI("close", taskID, "--state-dir", env.stateDir); code != 0 {
		close(releaseCh)
		cancelRun()
		t.Fatalf("close during pending approval failed (code=%d): %s", code, stderr)
	}
	waitForGone(t, filepath.Join(env.stateDir, taskID), 2*time.Second)
	waitForGone(t, st.ForwardedSock, 2*time.Second)

	// Release the held sign response; the pending ssh command must exit non-zero promptly.
	close(releaseCh)
	var res runRes
	select {
	case res = <-runDone:
	case <-time.After(5 * time.Second):
		cancelRun()
		t.Fatal("pending run -- ssh did not exit after close")
	}
	if res.err != nil {
		t.Fatalf("pending run -- ssh exec error: %v", res.err)
	}
	if res.code == 0 {
		t.Fatalf("pending run -- ssh succeeded after close: stdout=%q", res.stdout)
	}
	if env.defaultAgent.SignCount() != 0 {
		t.Fatalf("defaultAgent signed during pending-approval close: %d", env.defaultAgent.SignCount())
	}
}

func TestE2EHardExpiry(t *testing.T) {
	env := newE2EEnv(t, false)
	ttlFlag := "5s"
	if cliRaceEnabled {
		ttlFlag = "10s"
	}

	stdout, stderr, code := env.runCLI(
		"open", "--via", "approver", "--host", "target",
		"--ssh-config", env.sshConfig, "--state-dir", env.stateDir, "--ttl", ttlFlag,
	)
	if code != 0 {
		t.Fatalf("open with short ttl failed (code=%d): %s", code, stderr)
	}
	taskID := strings.TrimSpace(stdout)
	stBefore := env.readTaskState(taskID)

	stdout, stderr, code = env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "before")
	if code != 0 || strings.TrimSpace(stdout) != "before" {
		t.Fatalf("pre-expiry run failed (code=%d) stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stAfter := env.readTaskState(taskID); !stAfter.ExpiresAt.Equal(stBefore.ExpiresAt) {
		t.Fatalf("run extended ExpiresAt: before=%s after=%s", stBefore.ExpiresAt, stAfter.ExpiresAt)
	}

	if rem := time.Until(stBefore.ExpiresAt); rem > 0 {
		time.Sleep(rem + 500*time.Millisecond)
	}
	waitForGone(t, filepath.Join(env.stateDir, taskID), 3*time.Second)
	waitForGone(t, stBefore.ForwardedSock, 3*time.Second)

	if stdout, _, code := env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "after"); code == 0 || env.defaultAgent.SignCount() != 0 {
		t.Fatalf("post-expiry run: code=%d stdout=%q default=%d", code, stdout, env.defaultAgent.SignCount())
	}
}

func TestE2EMultiKeyAgentSelection(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "sa-*")
	if err != nil {
		t.Fatalf("mkdirtemp /tmp/sa-*: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	binPath := getCompiledCLI(t)
	stateDir := filepath.Join(root, "st")
	defaultAgent := newMockSSHAgent(t, filepath.Join(root, "d.sock"), "default-agent")

	// Generate key #8 on disk (leaving both private key8 and public key8.pub on disk)
	// and load 10 keys into approverAgent with key #8 at index 7 (past MaxAuthTries=6).
	key8Path := filepath.Join(root, "key8")
	key8PubLine := generateSSHKey(t, key8Path)
	key8PubPath := key8Path + ".pub"
	keys := make([]mockAgentKey, 10)
	for i := range keys {
		if i == 7 {
			keys[i] = loadOpenSSHEd25519Key(t, key8Path, "approver-key-8")
		} else {
			keys[i] = generateMockAgentKey(t, fmt.Sprintf("approver-key-%d", i+1))
		}
	}
	approverAgent := newMultiKeyMockSSHAgent(t, filepath.Join(root, "a.sock"), keys)
	key1PubPath := filepath.Join(root, "key1.pub")
	if err := os.WriteFile(key1PubPath, []byte(approverAgent.AuthorizedKeyAt(0)+"\n"), 0o600); err != nil {
		t.Fatalf("write key1.pub: %v", err)
	}

	triggerKeyPath := filepath.Join(root, "trig")
	triggerPub := generateSSHKey(t, triggerKeyPath)

	cfgPath := filepath.Join(root, "cfg")
	executorSSHD := startTestSSHD(t, root, "exec", key8PubLine, "-o", "MaxAuthTries=6")
	targetSSHD := startTestSSHD(t, root, "targ", key8PubLine, "-o", "MaxAuthTries=6")
	// unlistedSSHD authorizes only key #2 (index 1, well within MaxAuthTries=6).
	// target-unlisted configures IdentityFile key1.pub + IdentitiesOnly yes:
	// with IdentitiesOnly=no, OpenSSH would fall back to trying key #2 and succeed;
	// with IdentitiesOnly=yes honored, auth must fail non-zero.
	unlistedSSHD := startTestSSHD(t, root, "unlisted", approverAgent.AuthorizedKeyAt(1), "-o", "MaxAuthTries=6")
	forcedCmd := fmt.Sprintf(
		"%s approve --to executor --agent %s --ssh-config %s --remote-bin %s --state-dir %s",
		binPath, approverAgent.Sock(), cfgPath, binPath, stateDir,
	)
	approverSSHD := startTestSSHD(t, root, "appr", fmt.Sprintf(`restrict,command="%s" %s`, forcedCmd, triggerPub))

	u, err := user.Current()
	if err != nil {
		t.Fatalf("current user: %v", err)
	}
	cfg := fmt.Sprintf(`Host *
  User %s
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  GlobalKnownHostsFile /dev/null
  LogLevel ERROR
  IdentityAgent %s

Host approver
  HostName 127.0.0.1
  Port %d
  IdentityFile %s
  IdentitiesOnly yes
  IdentityAgent none

Host executor
  HostName 127.0.0.1
  Port %d
  IdentityFile %s
  IdentitiesOnly yes

Host target
  HostName 127.0.0.1
  Port %d
  IdentityAgent %s
  IdentityFile %s
  IdentitiesOnly yes

Host target-unlisted
  HostName 127.0.0.1
  Port %d
  IdentityAgent %s
  IdentityFile %s
  IdentitiesOnly yes
`, u.Username, defaultAgent.Sock(), approverSSHD.port, triggerKeyPath, executorSSHD.port, key8PubPath, targetSSHD.port, defaultAgent.Sock(), key8PubPath, unlistedSSHD.port, defaultAgent.Sock(), key1PubPath)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write ssh config: %v", err)
	}

	env := &e2eEnv{
		t:             t,
		root:          root,
		binPath:       binPath,
		stateDir:      stateDir,
		sshConfig:     cfgPath,
		defaultAgent:  defaultAgent,
		approverAgent: approverAgent,
	}

	stdout, stderr, code := env.runCLI(
		"open", "--via", "approver", "--host", "target",
		"--ssh-config", env.sshConfig, "--state-dir", env.stateDir,
	)
	if code != 0 {
		t.Fatalf("open with 10-key agent and MaxAuthTries=6 failed (code=%d): %s", code, stderr)
	}
	taskID := strings.TrimSpace(stdout)
	st := env.readTaskState(taskID)
	afterOpen := approverAgent.ApprovedSignCount()
	if afterOpen < 1 || defaultAgent.SignCount() != 0 {
		t.Fatalf("unexpected signs after open: approver=%d default=%d", afterOpen, defaultAgent.SignCount())
	}

	// Direct ssh run must select key #8 from approverAgent without hitting MaxAuthTries=6.
	stdout, stderr, code = env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "ok-key8")
	if code != 0 || strings.TrimSpace(stdout) != "ok-key8" {
		t.Fatalf("ssh run failed (code=%d) stdout=%q stderr=%q", code, stdout, stderr)
	}
	// GIT_SSH_COMMAND run must also succeed via key #8.
	stdout, stderr, code = env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "sh", "-c", `eval "$GIT_SSH_COMMAND target echo ok-git-key8"`)
	if code != 0 || strings.TrimSpace(stdout) != "ok-git-key8" {
		t.Fatalf("GIT_SSH_COMMAND run failed (code=%d) stdout=%q stderr=%q", code, stdout, stderr)
	}
	if approverAgent.ApprovedSignCount() < afterOpen+2 || defaultAgent.SignCount() != 0 {
		t.Fatalf("unexpected signs after runs: approver=%d default=%d", approverAgent.ApprovedSignCount(), defaultAgent.SignCount())
	}

	// While approverAgent is approving, target-unlisted restricts ssh to key #1 via
	// IdentitiesOnly yes; OpenSSH must NOT fall back to unlisted key #2 in approverAgent.
	beforeUnlisted := approverAgent.ApprovedSignCount()
	if stdout, _, code := env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target-unlisted", "echo", "unlisted-escape"); code == 0 {
		t.Fatalf("expected target-unlisted to fail under IdentitiesOnly yes, got stdout=%q", stdout)
	}
	if approverAgent.ApprovedSignCount() != beforeUnlisted || defaultAgent.SignCount() != 0 {
		t.Fatalf("unexpected signs during IdentitiesOnly restriction test: approver=%d (want %d) default=%d", approverAgent.ApprovedSignCount(), beforeUnlisted, defaultAgent.SignCount())
	}

	// Reject signing at approverAgent: must fail non-zero and never fall back to
	// sibling disk private key (key8) or defaultAgent.
	beforeReject := approverAgent.SignCount()
	approverAgent.SetReject(true)
	if stdout, _, code := env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "fallback"); code == 0 {
		t.Fatalf("expected ssh run to fail on reject without sibling disk key fallback, got stdout=%q", stdout)
	}
	if stdout, _, code := env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "sh", "-c", `eval "$GIT_SSH_COMMAND target echo fallback-git"`); code == 0 {
		t.Fatalf("expected GIT_SSH_COMMAND run to fail on reject without sibling disk key fallback, got stdout=%q", stdout)
	}
	if approverAgent.SignCount() <= beforeReject || defaultAgent.SignCount() != 0 {
		t.Fatalf("unexpected signs on reject: approver=%d default=%d", approverAgent.SignCount(), defaultAgent.SignCount())
	}

	if _, stderr, code = env.runCLI("close", taskID, "--state-dir", env.stateDir); code != 0 {
		t.Fatalf("close failed (code=%d): %s", code, stderr)
	}
	waitForGone(t, filepath.Join(env.stateDir, taskID), 2*time.Second)
	waitForGone(t, st.ForwardedSock, 2*time.Second)
}

func TestE2EStatus(t *testing.T) {
	t.Run("active_json_non_renewal_and_closed", func(t *testing.T) {
		env := newE2EEnv(t, false)
		stdout, stderr, code := env.runCLI(
			"open", "--via", "approver", "--host", "target",
			"--ssh-config", env.sshConfig, "--state-dir", env.stateDir,
		)
		if code != 0 {
			t.Fatalf("open failed (code=%d): %s", code, stderr)
		}
		taskID := strings.TrimSpace(stdout)
		stBefore := env.readTaskState(taskID)
		signsAfterOpen := env.approverAgent.SignCount()
		if signsAfterOpen < 1 || env.defaultAgent.SignCount() != 0 {
			t.Fatalf("unexpected signs after open: approver=%d default=%d", signsAfterOpen, env.defaultAgent.SignCount())
		}

		assertNoInternalLeaks := func(out string) {
			t.Helper()
			for _, secret := range []string{
				stBefore.AgentSock, stBefore.ForwardedSock, env.defaultAgent.Sock(), env.sshConfig,
				"token_sha256", "agent_sock", "forwarded_sock", "default_auth_sock", "ssh_config",
			} {
				if secret != "" && strings.Contains(out, secret) {
					t.Errorf("status output leaked %q:\n%s", secret, out)
				}
			}
		}

		// Plain status must exit 0, report metadata, omit reason, and trigger zero signing.
		stdout, stderr, code = env.runCLI("status", taskID, "--state-dir", env.stateDir)
		if code != 0 || stderr != "" {
			t.Fatalf("plain status failed: code=%d stderr=%q stdout=%q", code, stderr, stdout)
		}
		for _, wantLine := range []string{
			"task_id: " + taskID + "\n",
			"via: approver\n",
			"host: target\n",
			"state: ready\n",
			"available: true\n",
			"remaining: ",
			"expires_at: " + stBefore.ExpiresAt.UTC().Format(time.RFC3339) + "\n",
		} {
			if !strings.Contains(stdout, wantLine) {
				t.Errorf("plain status missing %q:\n%s", wantLine, stdout)
			}
		}
		if strings.Contains(stdout, "reason:") {
			t.Errorf("active plain status must omit reason:\n%s", stdout)
		}
		assertNoInternalLeaks(stdout)
		if env.approverAgent.SignCount() != signsAfterOpen || env.defaultAgent.SignCount() != 0 {
			t.Fatalf("plain status triggered signing: approver=%d (want %d) default=%d", env.approverAgent.SignCount(), signsAfterOpen, env.defaultAgent.SignCount())
		}

		// JSON status (flags before taskID) must exit 0 and match TaskStatus schema.
		stdout, stderr, code = env.runCLI("status", "--json", "--state-dir="+env.stateDir, taskID)
		if code != 0 || stderr != "" {
			t.Fatalf("json status failed: code=%d stderr=%q stdout=%q", code, stderr, stdout)
		}
		assertNoInternalLeaks(stdout)
		var js1 approval.TaskStatus
		if err := json.Unmarshal([]byte(stdout), &js1); err != nil {
			t.Fatalf("unmarshal json status #1: %v (raw=%q)", err, stdout)
		}
		if js1.TaskID != taskID || js1.Via != "approver" || js1.Host != "target" ||
			js1.State != approval.StatusReady || !js1.Available || js1.Reason != "" ||
			js1.RemainingSeconds <= 0 || !js1.ExpiresAt.Equal(stBefore.ExpiresAt.UTC()) {
			t.Fatalf("unexpected json status #1: %+v", js1)
		}
		if env.approverAgent.SignCount() != signsAfterOpen || env.defaultAgent.SignCount() != 0 {
			t.Fatalf("json status triggered signing: approver=%d (want %d) default=%d", env.approverAgent.SignCount(), signsAfterOpen, env.defaultAgent.SignCount())
		}

		// Repeated status + run must never renew hard TTL.
		if out, se, rc := env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "ok1"); rc != 0 || strings.TrimSpace(out) != "ok1" {
			t.Fatalf("run #1 failed: code=%d stdout=%q stderr=%q", rc, out, se)
		}
		time.Sleep(1100 * time.Millisecond)
		if out, se, rc := env.runCLI("run", taskID, "--state-dir", env.stateDir, "--", "ssh", "-F", env.sshConfig, "target", "echo", "ok2"); rc != 0 || strings.TrimSpace(out) != "ok2" {
			t.Fatalf("run #2 failed: code=%d stdout=%q stderr=%q", rc, out, se)
		}
		stdout, stderr, code = env.runCLI("status", taskID, "--state-dir", env.stateDir, "--json")
		if code != 0 || stderr != "" {
			t.Fatalf("json status #2 failed: code=%d stderr=%q", code, stderr)
		}
		var js2 approval.TaskStatus
		if err := json.Unmarshal([]byte(stdout), &js2); err != nil {
			t.Fatalf("unmarshal json status #2: %v", err)
		}
		stAfter := env.readTaskState(taskID)
		if !stAfter.ExpiresAt.Equal(stBefore.ExpiresAt) || !js2.ExpiresAt.Equal(stBefore.ExpiresAt.UTC()) {
			t.Fatalf("hard TTL changed across status+run: before=%s state=%s status=%s", stBefore.ExpiresAt, stAfter.ExpiresAt, js2.ExpiresAt)
		}
		if js2.RemainingSeconds > js1.RemainingSeconds {
			t.Fatalf("remaining_seconds increased: before=%d after=%d", js1.RemainingSeconds, js2.RemainingSeconds)
		}
		if env.defaultAgent.SignCount() != 0 {
			t.Fatalf("defaultAgent signed: %d", env.defaultAgent.SignCount())
		}

		// Close task and verify status reports closed/absent with exit 1.
		if _, stderr, code = env.runCLI("close", taskID, "--state-dir", env.stateDir); code != 0 {
			t.Fatalf("close failed (code=%d): %s", code, stderr)
		}
		waitForGone(t, filepath.Join(env.stateDir, taskID), 2*time.Second)
		waitForGone(t, stBefore.ForwardedSock, 2*time.Second)

		for _, args := range [][]string{
			{"status", taskID, "--state-dir", env.stateDir},
			{"status", taskID, "--state-dir", env.stateDir, "--json"},
		} {
			so, se, rc := env.runCLI(args...)
			if rc != 1 || so != "" || !strings.Contains(se, "closed or does not exist") {
				t.Fatalf("closed %v: code=%d stdout=%q stderr=%q", args, rc, so, se)
			}
		}
		if env.defaultAgent.SignCount() != 0 {
			t.Fatalf("defaultAgent signed after close: %d", env.defaultAgent.SignCount())
		}
	})

	t.Run("unavailable_after_approver_disconnect", func(t *testing.T) {
		env := newE2EEnv(t, false)
		stdout, stderr, code := env.runCLI(
			"open", "--via", "approver", "--host", "target",
			"--ssh-config", env.sshConfig, "--state-dir", env.stateDir,
		)
		if code != 0 {
			t.Fatalf("open failed (code=%d): %s", code, stderr)
		}
		taskID := strings.TrimSpace(stdout)
		st := env.readTaskState(taskID)

		if _, stderr, code := env.runCLI("status", taskID, "--state-dir", env.stateDir); code != 0 {
			t.Fatalf("pre-disconnect status failed (code=%d): %s", code, stderr)
		}

		// Shut down approverAgent; status ping detects unresponsive agent, reports
		// structured available=false with exit 1, and triggers receive teardown.
		env.approverAgent.Close()

		stdout, stderr, code = env.runCLI("status", taskID, "--state-dir", env.stateDir, "--json")
		if code != 1 || stderr != "" {
			t.Fatalf("post-disconnect status: code=%d stdout=%q stderr=%q, want code=1 empty stderr", code, stdout, stderr)
		}
		var js approval.TaskStatus
		if err := json.Unmarshal([]byte(stdout), &js); err != nil {
			t.Fatalf("unmarshal post-disconnect status: %v (raw=%q)", err, stdout)
		}
		if js.Available || js.Reason == "" || js.TaskID != taskID || js.Via != "approver" || js.Host != "target" {
			t.Fatalf("unexpected post-disconnect status: %+v", js)
		}
		if strings.Contains(stdout, st.AgentSock) || strings.Contains(stdout, st.ForwardedSock) {
			t.Errorf("post-disconnect status leaked internal socket paths: %s", stdout)
		}

		waitForGone(t, filepath.Join(env.stateDir, taskID), 3*time.Second)
		waitForGone(t, st.ForwardedSock, 3*time.Second)

		if so, se, rc := env.runCLI("status", taskID, "--state-dir", env.stateDir); rc != 1 || so != "" || !strings.Contains(se, "closed or does not exist") {
			t.Fatalf("status after teardown: code=%d stdout=%q stderr=%q", rc, so, se)
		}
		if env.defaultAgent.SignCount() != 0 {
			t.Fatalf("defaultAgent signed: %d", env.defaultAgent.SignCount())
		}
	})

	t.Run("unavailable_after_hard_expiry", func(t *testing.T) {
		env := newE2EEnv(t, false)
		ttlFlag := "5s"
		if cliRaceEnabled {
			ttlFlag = "10s"
		}
		stdout, stderr, code := env.runCLI(
			"open", "--via", "approver", "--host", "target",
			"--ssh-config", env.sshConfig, "--state-dir", env.stateDir, "--ttl", ttlFlag,
		)
		if code != 0 {
			t.Fatalf("open short ttl failed (code=%d): %s", code, stderr)
		}
		taskID := strings.TrimSpace(stdout)
		stBefore := env.readTaskState(taskID)

		stdout, stderr, code = env.runCLI("status", taskID, "--state-dir", env.stateDir, "--json")
		if code != 0 || stderr != "" {
			t.Fatalf("pre-expiry status failed: code=%d stderr=%q", code, stderr)
		}
		var js approval.TaskStatus
		if err := json.Unmarshal([]byte(stdout), &js); err != nil {
			t.Fatalf("unmarshal pre-expiry status: %v", err)
		}
		if !js.Available || !js.ExpiresAt.Equal(stBefore.ExpiresAt.UTC()) {
			t.Fatalf("unexpected pre-expiry status: %+v", js)
		}

		if rem := time.Until(stBefore.ExpiresAt); rem > 0 {
			time.Sleep(rem + 500*time.Millisecond)
		}
		waitForGone(t, filepath.Join(env.stateDir, taskID), 3*time.Second)
		waitForGone(t, stBefore.ForwardedSock, 3*time.Second)

		if so, se, rc := env.runCLI("status", taskID, "--state-dir", env.stateDir); rc != 1 || so != "" || !strings.Contains(se, "closed or does not exist") {
			t.Fatalf("post-expiry status: code=%d stdout=%q stderr=%q", rc, so, se)
		}
		if env.defaultAgent.SignCount() != 0 {
			t.Fatalf("defaultAgent signed: %d", env.defaultAgent.SignCount())
		}
	})
}
