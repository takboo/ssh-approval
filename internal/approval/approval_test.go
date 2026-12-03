package approval

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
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

func generateValidEd25519PubLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	wireStr := func(b []byte) []byte {
		out := make([]byte, 4+len(b))
		binary.BigEndian.PutUint32(out[:4], uint32(len(b)))
		copy(out[4:], b)
		return out
	}
	blob := append(wireStr([]byte("ssh-ed25519")), wireStr(pub)...)
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " test@example\n"
}

func generateTruncatedEd25519PubLine() string {
	var blob []byte
	keyType := []byte("ssh-ed25519")
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(keyType)))
	blob = append(blob, hdr[:]...)
	blob = append(blob, keyType...)
	binary.BigEndian.PutUint32(hdr[:], ed25519.PublicKeySize)
	blob = append(blob, hdr[:]...)
	blob = append(blob, 0x01) // declared 32 bytes, supplied only 1 byte
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " truncated@example\n"
}

func TestSSHGuardIdentityAndProxyChecks(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "sag-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	agentSock := filepath.Join(root, "s.guard.sshd.1000")
	startTinyProbeAgent(t, agentSock)
	validPubLine := generateValidEd25519PubLine(t)
	truncatedPubLine := generateTruncatedEd25519PubLine()

	validPub := filepath.Join(root, "valid.pub")
	if err := os.WriteFile(validPub, []byte("# comment line\n\n"+validPubLine), 0o600); err != nil {
		t.Fatalf("write valid.pub: %v", err)
	}
	diskKey := filepath.Join(root, "disk_key")
	if err := os.WriteFile(diskKey, []byte("dummy"), 0o600); err != nil {
		t.Fatalf("write dummy disk_key: %v", err)
	}
	privInPub := filepath.Join(root, "fake_priv.pub")
	if err := os.WriteFile(privInPub, []byte("# dummy PRIVATE KEY marker\n"+validPubLine), 0o600); err != nil {
		t.Fatalf("write fake_priv.pub: %v", err)
	}
	badBase64Pub := filepath.Join(root, "bad_b64.pub")
	if err := os.WriteFile(badBase64Pub, []byte("ssh-ed25519 !!!not-base64!!! test@example\n"), 0o600); err != nil {
		t.Fatalf("write bad_b64.pub: %v", err)
	}
	badWirePub := filepath.Join(root, "bad_wire.pub")
	if err := os.WriteFile(badWirePub, []byte("ssh-ed25519 "+base64.StdEncoding.EncodeToString([]byte("not-a-valid-wire-blob"))+" test@example\n"), 0o600); err != nil {
		t.Fatalf("write bad_wire.pub: %v", err)
	}
	truncPub := filepath.Join(root, "trunc.pub")
	if err := os.WriteFile(truncPub, []byte(truncatedPubLine), 0o600); err != nil {
		t.Fatalf("write trunc.pub: %v", err)
	}
	mixedPub := filepath.Join(root, "mixed.pub")
	if err := os.WriteFile(mixedPub, []byte(validPubLine+truncatedPubLine), 0o600); err != nil {
		t.Fatalf("write mixed.pub: %v", err)
	}
	knownHostsPub := filepath.Join(root, "known_hosts.pub")
	if err := os.WriteFile(knownHostsPub, []byte("ssh-ed25519 "+validPubLine), 0o600); err != nil {
		t.Fatalf("write known_hosts.pub: %v", err)
	}
	tabPub := filepath.Join(root, "tab.pub")
	if err := os.WriteFile(tabPub, []byte(strings.ReplaceAll(validPubLine, " ", "\t")), 0o600); err != nil {
		t.Fatalf("write tab.pub: %v", err)
	}
	nbspPub := filepath.Join(root, "nbsp.pub")
	if err := os.WriteFile(nbspPub, []byte(strings.Replace(validPubLine, " ", "\u00a0", 1)), 0o600); err != nil {
		t.Fatalf("write nbsp.pub: %v", err)
	}
	crlfPub := filepath.Join(root, "crlf.pub")
	if err := os.WriteFile(crlfPub, []byte("# comment\r\n"+strings.TrimSuffix(validPubLine, "\n")+"\r\n"), 0o600); err != nil {
		t.Fatalf("write crlf.pub: %v", err)
	}
	leadingCRPub := filepath.Join(root, "leading_cr.pub")
	if err := os.WriteFile(leadingCRPub, []byte("\r"+validPubLine), 0o600); err != nil {
		t.Fatalf("write leading_cr.pub: %v", err)
	}
	embeddedCRPub := filepath.Join(root, "embedded_cr.pub")
	if err := os.WriteFile(embeddedCRPub, []byte(strings.Replace(validPubLine, " test@example", "\rgarbage test@example", 1)), 0o600); err != nil {
		t.Fatalf("write embedded_cr.pub: %v", err)
	}
	symlinkPub := filepath.Join(root, "link.pub")
	if err := os.Symlink(validPub, symlinkPub); err != nil {
		t.Fatalf("symlink link.pub: %v", err)
	}
	subDir := filepath.Join(root, "real", "sub")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("mkdir real/sub: %v", err)
	}
	symlinkDir := filepath.Join(root, "symdir")
	if err := os.Symlink(subDir, symlinkDir); err != nil {
		t.Fatalf("symlink symdir: %v", err)
	}
	dotDotPub := symlinkDir + "/../valid.pub"
	fifoPub := filepath.Join(root, "fifo.pub")
	if err := syscall.Mkfifo(fifoPub, 0o600); err != nil {
		t.Fatalf("mkfifo fifo.pub: %v", err)
	}
	pctPub := filepath.Join(root, "key_%r.pub")
	if err := os.WriteFile(pctPub, []byte(validPubLine), 0o600); err != nil {
		t.Fatalf("write pct pub: %v", err)
	}
	dollarPub := filepath.Join(root, "key_$USER.pub")
	if err := os.WriteFile(dollarPub, []byte(validPubLine), 0o600); err != nil {
		t.Fatalf("write dollar pub: %v", err)
	}

	// Valid regular .pub file with IdentitiesOnly yes is accepted.
	validArgs := append(antiFallbackSSHOptions(agentSock),
		"-F", "/dev/null",
		"-o", "IdentityFile="+validPub,
		"-o", "IdentitiesOnly=yes",
		"guarded", "true",
	)
	if err := validateGuardedSSH(context.Background(), validArgs, agentSock); err != nil {
		t.Fatalf("expected valid .pub with IdentitiesOnly yes to pass: %v", err)
	}
	tabArgs := append(antiFallbackSSHOptions(agentSock),
		"-F", "/dev/null",
		"-o", "IdentityFile="+tabPub,
		"-o", "IdentitiesOnly=yes",
		"guarded", "true",
	)
	if err := validateGuardedSSH(context.Background(), tabArgs, agentSock); err != nil {
		t.Fatalf("expected ASCII tab-separated .pub to pass: %v", err)
	}
	crlfArgs := append(antiFallbackSSHOptions(agentSock),
		"-F", "/dev/null",
		"-o", "IdentityFile="+crlfPub,
		"-o", "IdentitiesOnly=yes",
		"guarded", "true",
	)
	if err := validateGuardedSSH(context.Background(), crlfArgs, agentSock); err != nil {
		t.Fatalf("expected CRLF .pub to pass: %v", err)
	}

	// Multiline remote commands must remain accepted (both direct and after --).
	multilineArgs := append(antiFallbackSSHOptions(agentSock),
		"-F", "/dev/null",
		"guarded", "echo a\necho b",
	)
	if err := validateGuardedSSH(context.Background(), multilineArgs, agentSock); err != nil {
		t.Fatalf("expected multiline remote command to pass: %v", err)
	}
	multilineAfterSep := append(antiFallbackSSHOptions(agentSock),
		"-F", "/dev/null",
		"--", "guarded", "echo a\necho b",
	)
	if err := validateGuardedSSH(context.Background(), multilineAfterSep, agentSock); err != nil {
		t.Fatalf("expected multiline remote command after -- to pass: %v", err)
	}
	multilineAfterPostDestOpt := append(antiFallbackSSHOptions(agentSock),
		"-F", "/dev/null",
		"guarded", "-p", "22", "echo a\necho b",
	)
	if err := validateGuardedSSH(context.Background(), multilineAfterPostDestOpt, agentSock); err != nil {
		t.Fatalf("expected post-destination options with multiline remote command to pass: %v", err)
	}

	base := func(extra ...string) []string {
		args := append([]string{}, extra...)
		args = append(args, antiFallbackSSHOptions(agentSock)...)
		args = append(args, "-F", "/dev/null", "guarded", "true")
		return args
	}
	withIdentityOpt := func(val string) []string {
		args := append([]string{}, antiFallbackSSHOptions(agentSock)...)
		args = append(args, "-F", "/dev/null", "-o", "IdentityFile="+val, "guarded", "true")
		return args
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"explicit private IdentityFile", append(antiFallbackSSHOptions(agentSock), "-F", "/dev/null", "-i", diskKey, "guarded", "true"), "IdentityFile"},
		{"pub containing PRIVATE KEY", withIdentityOpt(privInPub), "IdentityFile"},
		{"malformed base64 .pub", withIdentityOpt(badBase64Pub), "IdentityFile"},
		{"malformed wire blob .pub", withIdentityOpt(badWirePub), "IdentityFile"},
		{"truncated ed25519 .pub", withIdentityOpt(truncPub), "IdentityFile"},
		{"mixed valid and truncated .pub", withIdentityOpt(mixedPub), "IdentityFile"},
		{"known_hosts duplicated-alg .pub", withIdentityOpt(knownHostsPub), "IdentityFile"},
		{"unicode NBSP .pub", withIdentityOpt(nbspPub), "IdentityFile"},
		{"leading CR .pub content", withIdentityOpt(leadingCRPub), "IdentityFile"},
		{"embedded CR .pub content", withIdentityOpt(embeddedCRPub), "IdentityFile"},
		{"symlink .pub", withIdentityOpt(symlinkPub), "IdentityFile"},
		{"dotdot traversal .pub", withIdentityOpt(dotDotPub), "IdentityFile"},
		{"tilde dotdot traversal .pub", withIdentityOpt("~/sub/../valid.pub"), "IdentityFile"},
		{"percent token .pub", withIdentityOpt(pctPub), "IdentityFile"},
		{"dollar token .pub", withIdentityOpt(dollarPub), "IdentityFile"},
		{"trailing space .pub", withIdentityOpt(`"` + validPub + ` "`), "IdentityFile"},
		{"trailing CR .pub", withIdentityOpt(`"` + validPub + "\r" + `"`), "CR or LF"},
		{"embedded newline .pub", withIdentityOpt(validPub + "\nfoo"), "CR or LF"},
		{"embedded newline with space .pub", withIdentityOpt(validPub + "\nfoo bar"), "CR or LF"},
		{"attached -o embedded newline .pub", append(antiFallbackSSHOptions(agentSock), "-F", "/dev/null", "-oIdentityFile="+validPub+"\nfoo bar", "guarded", "true"), "CR or LF"},
		{"post-destination -o embedded newline .pub", append(antiFallbackSSHOptions(agentSock), "-F", "/dev/null", "guarded", "-o", "IdentityFile="+validPub+"\nfoo bar", "true"), "CR or LF"},
		{"newline in destination", append(antiFallbackSSHOptions(agentSock), "-F", "/dev/null", "bad\nhost", "true"), "CR or LF"},
		{"newline in destination after --", append(antiFallbackSSHOptions(agentSock), "-F", "/dev/null", "--", "bad\nhost", "true"), "CR or LF"},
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

	// FIFO .pub must fail promptly without blocking.
	t.Run("fifo .pub", func(t *testing.T) {
		done := make(chan error, 1)
		go func() {
			done <- validateGuardedSSH(context.Background(), withIdentityOpt(fifoPub), agentSock)
		}()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "IdentityFile") {
				t.Fatalf("validateGuardedSSH(fifo .pub) = %v, want IdentityFile error", err)
			}
		case <-time.After(time.Second):
			t.Fatal("validateGuardedSSH hung on FIFO .pub")
		}
	})

	// Tilde expansion with clean homeDir succeeds, while tokens/control chars/.. in homeDir are rejected.
	if err := verifyPublicKeyOnlyIdentityFileWithHome(context.Background(), "~/valid.pub", root); err != nil {
		t.Fatalf("expected ~/valid.pub under clean homeDir to pass: %v", err)
	}
	for _, badHome := range []string{
		filepath.Join(root, "home_%r"),
		filepath.Join(root, "home_$USER"),
		filepath.Join(root, "home\r"),
		root + "/a/../b",
	} {
		if err := verifyPublicKeyOnlyIdentityFileWithHome(context.Background(), "~/valid.pub", badHome); err == nil || !strings.Contains(err.Error(), "expanded path") {
			t.Errorf("expected ~/valid.pub with unsafe homeDir %q to fail expanded path check, got %v", badHome, err)
		}
	}

	// Direct verifyPublicKeyOnlyIdentityFile checks for control chars, whitespace, and '..' traversal.
	for _, bad := range []string{
		validPub + " ",
		" " + validPub,
		validPub + "\r",
		validPub + "\nfoo",
		validPub + "\nfoo bar",
		validPub + "\t",
		validPub + "\x00",
		dotDotPub,
		"~/sub/../valid.pub",
	} {
		if err := verifyPublicKeyOnlyIdentityFile(context.Background(), bad); err == nil {
			t.Errorf("expected verifyPublicKeyOnlyIdentityFile(%q) to fail", bad)
		}
	}
}
