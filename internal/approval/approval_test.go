package approval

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
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode"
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
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"/", "/"},
		{"///", "/"},
		{"/.", "/"},
		{"/.//", "/"},
		{".", "."},
		{"./", "."},
		{"./.", "."},
		{"/tmp/sym/", "/tmp/sym"},
		{"/tmp/sym/.", "/tmp/sym"},
		{"/tmp/sym/./", "/tmp/sym"},
		{"/tmp/sym/.//.", "/tmp/sym"},
		{"/tmp/regularfile/..", "/tmp/regularfile/.."},
		{"/tmp/regularfile/../", "/tmp/regularfile/.."},
		{"/tmp/missing/..", "/tmp/missing/.."},
	} {
		if got := trimTrailingDirLookup(tc.in); got != tc.want {
			t.Fatalf("trimTrailingDirLookup(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	symlinkStateDir := filepath.Join(root, "state-link")
	if err := os.Symlink(stateDir, symlinkStateDir); err != nil {
		t.Fatalf("symlink stateDir: %v", err)
	}
	for _, spelling := range []string{
		symlinkStateDir,
		symlinkStateDir + "/",
		symlinkStateDir + "/.",
		symlinkStateDir + "/./",
		symlinkStateDir + "/.//.",
	} {
		if err := VerifyOwnedDir(spelling); err == nil || os.IsNotExist(err) {
			t.Fatalf("expected VerifyOwnedDir(%q) on symlink stateDir to fail closed, got %v", spelling, err)
		}
		if err := EnsureStateDir(spelling); err == nil || os.IsNotExist(err) {
			t.Fatalf("expected EnsureStateDir(%q) on symlink stateDir to fail closed, got %v", spelling, err)
		}
		if _, err := Close(context.Background(), CloseOptions{TaskID: "t-2222222222222222", StateDir: spelling}); err == nil {
			t.Fatalf("expected Close on symlink stateDir %q to fail", spelling)
		}
		if _, err := Status(context.Background(), StatusOptions{TaskID: "t-2222222222222222", StateDir: spelling}); err == nil || strings.Contains(err.Error(), "closed or does not exist") {
			t.Fatalf("expected Status on symlink stateDir %q to fail closed, got %v", spelling, err)
		}
	}

	// '..' path segments (including <regular-file>/.. and <dir>/<symlink>/..) must fail closed
	// without collapsing segments or switching directories after validation.
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"..", true},
		{"../x", true},
		{"/a/sym/..", true},
		{"/a/sym/../", true},
		{"/a/file/..", true},
		{"a/../b", true},
		{"", false},
		{".", false},
		{"..hidden", false},
		{"a..b", false},
		{"/tmp/..hidden/state", false},
		{"/tmp/a/.", false},
	} {
		if got := hasDotDotSegment(tc.in); got != tc.want {
			t.Fatalf("hasDotDotSegment(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	regularFile := filepath.Join(stateDir, "not-a-dir")
	if err := os.WriteFile(regularFile, []byte("file"), 0o600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	for _, badStateDir := range []string{
		regularFile + "/..",
		regularFile + "/../",
	} {
		if err := VerifyOwnedDir(badStateDir); err == nil || os.IsNotExist(err) {
			t.Fatalf("expected VerifyOwnedDir(%q) to fail closed, got %v", badStateDir, err)
		}
		if err := EnsureStateDir(badStateDir); err == nil || os.IsNotExist(err) {
			t.Fatalf("expected EnsureStateDir(%q) to fail closed, got %v", badStateDir, err)
		}
		if st, err := Status(context.Background(), StatusOptions{TaskID: "t-2222222222222222", StateDir: badStateDir}); err == nil || st != (TaskStatus{}) || strings.Contains(err.Error(), "closed or does not exist") {
			t.Fatalf("expected Status on %q to fail closed with empty status, got (%+v, %v)", badStateDir, st, err)
		}
		if _, err := Close(context.Background(), CloseOptions{TaskID: "t-2222222222222222", StateDir: badStateDir}); err == nil || os.IsNotExist(err) {
			t.Fatalf("expected Close on %q to fail closed, got %v", badStateDir, err)
		}
	}

	// Symlink followed by '..' (<dir>/sym/.. where sym -> <other>/sub): kernel resolves to <other>
	// while filepath.Join(<dir>/sym/.., taskID) would lexically collapse to <dir>/<taskID>.
	// All state-dir entry points must fail closed and leave both directories untouched.
	lexicalDir := filepath.Join(root, "lexical")
	otherDir := filepath.Join(root, "other")
	otherSubDir := filepath.Join(otherDir, "sub")
	if err := os.MkdirAll(lexicalDir, 0o700); err != nil {
		t.Fatalf("mkdir lexicalDir: %v", err)
	}
	if err := os.MkdirAll(otherSubDir, 0o700); err != nil {
		t.Fatalf("mkdir otherSubDir: %v", err)
	}
	switchSym := filepath.Join(lexicalDir, "sym")
	if err := os.Symlink(otherSubDir, switchSym); err != nil {
		t.Fatalf("symlink switchSym: %v", err)
	}
	dotDotTaskID := "t-2222222222222229"
	now := time.Now().UTC().Truncate(time.Second)
	for _, baseDir := range []string{lexicalDir, otherDir} {
		tDir, err := CreateOwnedTaskDir(baseDir, dotDotTaskID)
		if err != nil {
			t.Fatalf("CreateOwnedTaskDir(%s, %s): %v", baseDir, dotDotTaskID, err)
		}
		if err := WriteStateAtomic(tDir, &TaskState{
			Version:   StateVersion,
			TaskID:    dotDotTaskID,
			Status:    StatusReady,
			Via:       "approver",
			Host:      "target",
			CreatedAt: now.Add(-time.Minute),
			ExpiresAt: now.Add(10 * time.Minute),
		}); err != nil {
			t.Fatalf("WriteStateAtomic(%s): %v", tDir, err)
		}
	}
	for _, dotDotStateDir := range []string{
		switchSym + "/..",
		switchSym + "/../",
	} {
		if err := VerifyOwnedDir(dotDotStateDir); err == nil || os.IsNotExist(err) {
			t.Fatalf("expected VerifyOwnedDir(%q) to fail closed, got %v", dotDotStateDir, err)
		}
		if _, err := VerifyOwnedTaskDir(dotDotStateDir, dotDotTaskID); err == nil || os.IsNotExist(err) {
			t.Fatalf("expected VerifyOwnedTaskDir(%q, %q) to fail closed, got %v", dotDotStateDir, dotDotTaskID, err)
		}
		if err := EnsureStateDir(dotDotStateDir); err == nil || os.IsNotExist(err) {
			t.Fatalf("expected EnsureStateDir(%q) to fail closed, got %v", dotDotStateDir, err)
		}
		st, err := Status(context.Background(), StatusOptions{TaskID: dotDotTaskID, StateDir: dotDotStateDir})
		if err == nil || st != (TaskStatus{}) || strings.Contains(err.Error(), "closed or does not exist") {
			t.Fatalf("expected Status(%q) to fail closed with empty TaskStatus, got (%+v, %v)", dotDotStateDir, st, err)
		}
		for _, secret := range []string{root, lexicalDir, otherDir, switchSym} {
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("Status(%q) error leaked internal path %q: %v", dotDotStateDir, secret, err)
			}
		}
		if _, err := Close(context.Background(), CloseOptions{TaskID: dotDotTaskID, StateDir: dotDotStateDir}); err == nil || os.IsNotExist(err) {
			t.Fatalf("expected Close(%q) to fail closed, got %v", dotDotStateDir, err)
		}
	}
	for _, baseDir := range []string{lexicalDir, otherDir} {
		statePath := filepath.Join(baseDir, dotDotTaskID, StateFileName)
		if _, err := os.Lstat(statePath); err != nil {
			t.Fatalf("expected %s to remain untouched after refused Close, got %v", statePath, err)
		}
	}

	// Directory names merely starting with ".." (e.g. "..hidden") are not ".." segments and remain accepted.
	hiddenStateDir := filepath.Join(root, "..hidden")
	if err := EnsureStateDir(hiddenStateDir); err != nil {
		t.Fatalf("expected EnsureStateDir(%q) to succeed, got %v", hiddenStateDir, err)
	}
	if err := VerifyOwnedDir(hiddenStateDir); err != nil {
		t.Fatalf("expected VerifyOwnedDir(%q) to succeed, got %v", hiddenStateDir, err)
	}
	hiddenTaskID := "t-222222222222222a"
	if _, err := CreateOwnedTaskDir(hiddenStateDir, hiddenTaskID); err != nil {
		t.Fatalf("expected CreateOwnedTaskDir(%q, %q) to succeed, got %v", hiddenStateDir, hiddenTaskID, err)
	}
	if _, err := VerifyOwnedTaskDir(hiddenStateDir, hiddenTaskID); err != nil {
		t.Fatalf("expected VerifyOwnedTaskDir(%q, %q) to succeed, got %v", hiddenStateDir, hiddenTaskID, err)
	}
	if res, err := Close(context.Background(), CloseOptions{TaskID: hiddenTaskID, StateDir: hiddenStateDir}); err != nil || res.AlreadyAbsent {
		t.Fatalf("expected Close on ..hidden state dir to succeed, got (%+v, %v)", res, err)
	}
	if err := VerifyOwnedDir(""); err == nil {
		t.Fatal("expected VerifyOwnedDir(\"\") to fail")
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

func startFakeControlServer(t *testing.T, sockPath, pingResp string) func() {
	t.Helper()
	ln, err := listenPrivateUnix(sockPath)
	if err != nil {
		t.Fatalf("listen fake control %s: %v", sockPath, err)
	}
	stop := func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}
	t.Cleanup(stop)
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
					return
				}
				_, _ = conn.Write([]byte("ERR unknown command\n"))
			}(c)
		}
	}()
	return stop
}

func TestStatus(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "sas-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	stateDir := filepath.Join(root, "state")
	if err := EnsureStateDir(stateDir); err != nil {
		t.Fatalf("EnsureStateDir: %v", err)
	}

	defaultSock := filepath.Join(root, "default.sock")
	startTinyProbeAgent(t, defaultSock)
	fwdSock := filepath.Join(root, "s.fakehash.sshd.4321")
	startTinyProbeAgent(t, fwdSock)
	fwdDev, fwdIno, err := VerifyOwnedSocket(fwdSock)
	if err != nil {
		t.Fatalf("VerifyOwnedSocket fwdSock: %v", err)
	}

	setupReadyTask := func(t *testing.T, taskID string, mutate func(taskDir string, st *TaskState), pingResp string) (string, *TaskState) {
		t.Helper()
		taskDir, err := CreateOwnedTaskDir(stateDir, taskID)
		if err != nil {
			t.Fatalf("CreateOwnedTaskDir %s: %v", taskID, err)
		}
		agentSock := filepath.Join(taskDir, AgentSockName)
		startTinyProbeAgent(t, agentSock)
		agentDev, agentIno, err := VerifyOwnedSocket(agentSock)
		if err != nil {
			t.Fatalf("VerifyOwnedSocket agentSock: %v", err)
		}
		if pingResp != "" {
			startFakeControlServer(t, filepath.Join(taskDir, ControlSockName), pingResp)
		}
		now := time.Now().UTC().Truncate(time.Second)
		st := &TaskState{
			Version:          StateVersion,
			TaskID:           taskID,
			Status:           StatusReady,
			Via:              "approver",
			Host:             "target",
			SSHConfig:        filepath.Join(root, "secret_ssh_config"),
			DefaultAuthSock:  defaultSock,
			AgentSock:        agentSock,
			AgentSockDev:     agentDev,
			AgentSockIno:     agentIno,
			ForwardedSock:    fwdSock,
			ForwardedSockDev: fwdDev,
			ForwardedSockIno: fwdIno,
			TokenSHA256:      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			CreatedAt:        now.Add(-15 * time.Second),
			ExpiresAt:        now.Add(10 * time.Minute),
			ReceivePID:       os.Getpid(),
		}
		if mutate != nil {
			mutate(taskDir, st)
		}
		if err := WriteStateAtomic(taskDir, st); err != nil {
			t.Fatalf("WriteStateAtomic %s: %v", taskID, err)
		}
		return taskDir, st
	}

	t.Run("active_ready_task_readonly_and_sanitized", func(t *testing.T) {
		taskID := "t-1000000000000001"
		taskDir, wantState := setupReadyTask(t, taskID, nil, "OK")
		beforeBytes, err := os.ReadFile(filepath.Join(taskDir, StateFileName))
		if err != nil {
			t.Fatalf("read state before: %v", err)
		}

		got, err := Status(context.Background(), StatusOptions{TaskID: taskID, StateDir: stateDir})
		if err != nil {
			t.Fatalf("Status active task: %v", err)
		}
		if !got.Available || got.Reason != "" {
			t.Fatalf("expected available=true reason='', got %+v", got)
		}
		if got.TaskID != taskID || got.Via != "approver" || got.Host != "target" || got.State != StatusReady {
			t.Fatalf("unexpected status metadata: %+v", got)
		}
		if got.RemainingSeconds <= 0 || got.Remaining == "0s" {
			t.Fatalf("expected positive remaining TTL, got %+v", got)
		}
		if !got.ExpiresAt.Equal(wantState.ExpiresAt) || !got.CreatedAt.Equal(wantState.CreatedAt) {
			t.Fatalf("timestamps mismatch: got=%+v want=%+v", got, wantState)
		}

		afterBytes, err := os.ReadFile(filepath.Join(taskDir, StateFileName))
		if err != nil {
			t.Fatalf("read state after: %v", err)
		}
		if !bytes.Equal(beforeBytes, afterBytes) {
			t.Fatalf("Status modified state.json")
		}

		rawJSON, err := json.Marshal(got)
		if err != nil {
			t.Fatalf("marshal TaskStatus: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal(rawJSON, &m); err != nil {
			t.Fatalf("unmarshal TaskStatus map: %v", err)
		}
		for _, forbiddenKey := range []string{"token_sha256", "agent_sock", "forwarded_sock", "default_auth_sock", "ssh_config", "reason"} {
			if _, exists := m[forbiddenKey]; exists {
				t.Errorf("unexpected JSON key %q in active TaskStatus: %s", forbiddenKey, string(rawJSON))
			}
		}
		for _, secret := range []string{wantState.TokenSHA256, wantState.AgentSock, wantState.ForwardedSock, wantState.DefaultAuthSock, wantState.SSHConfig} {
			if strings.Contains(string(rawJSON), secret) {
				t.Errorf("TaskStatus JSON leaked sensitive value %q: %s", secret, string(rawJSON))
			}
		}
	})

	t.Run("cancelled_context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := Status(ctx, StatusOptions{TaskID: "t-1000000000000001", StateDir: stateDir}); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})

	t.Run("missing_and_invalid_tasks", func(t *testing.T) {
		if _, err := Status(context.Background(), StatusOptions{TaskID: "../victim", StateDir: stateDir}); err == nil {
			t.Fatal("expected invalid taskID to fail")
		}
		if _, err := Status(context.Background(), StatusOptions{TaskID: "t-9999999999999991", StateDir: filepath.Join(root, "no-such-dir")}); err == nil || !strings.Contains(err.Error(), "closed or does not exist") {
			t.Fatalf("expected missing stateDir to report closed/missing, got %v", err)
		}
		if _, err := Status(context.Background(), StatusOptions{TaskID: "t-9999999999999992", StateDir: stateDir}); err == nil || !strings.Contains(err.Error(), "closed or does not exist") {
			t.Fatalf("expected missing taskDir to report closed/missing, got %v", err)
		}
		emptyTaskID := "t-9999999999999993"
		if _, err := CreateOwnedTaskDir(stateDir, emptyTaskID); err != nil {
			t.Fatalf("CreateOwnedTaskDir empty: %v", err)
		}
		if _, err := Status(context.Background(), StatusOptions{TaskID: emptyTaskID, StateDir: stateDir}); err == nil || !strings.Contains(err.Error(), "closed or does not exist") {
			t.Fatalf("expected missing state.json to report closed/missing, got %v", err)
		}
	})

	t.Run("symlink_perms_and_fifo_fail_closed", func(t *testing.T) {
		symStateDir := filepath.Join(root, "sym-state")
		if err := os.Symlink(stateDir, symStateDir); err != nil {
			t.Fatalf("symlink stateDir: %v", err)
		}
		for _, spelling := range []string{
			symStateDir,
			symStateDir + "/",
			symStateDir + "/.",
			symStateDir + "/./",
		} {
			_, err := Status(context.Background(), StatusOptions{TaskID: "t-1000000000000001", StateDir: spelling})
			if err == nil || strings.Contains(err.Error(), "closed or does not exist") {
				t.Fatalf("expected symlink stateDir %q fail-closed error, got %v", spelling, err)
			}
			if strings.Contains(err.Error(), symStateDir) || strings.Contains(err.Error(), stateDir) {
				t.Fatalf("symlink stateDir %q error leaked path: %v", spelling, err)
			}
		}

		symTaskID := "t-2000000000000001"
		if err := os.Symlink(root, filepath.Join(stateDir, symTaskID)); err != nil {
			t.Fatalf("symlink taskDir: %v", err)
		}
		if _, err := Status(context.Background(), StatusOptions{TaskID: symTaskID, StateDir: stateDir}); err == nil || strings.Contains(err.Error(), "closed or does not exist") {
			t.Fatalf("expected symlink taskDir fail-closed error, got %v", err)
		} else if strings.Contains(err.Error(), stateDir) || strings.Contains(err.Error(), root) {
			t.Fatalf("symlink taskDir error leaked path: %v", err)
		}

		symStateFileID := "t-2000000000000002"
		symStateFileDir, err := CreateOwnedTaskDir(stateDir, symStateFileID)
		if err != nil {
			t.Fatalf("CreateOwnedTaskDir: %v", err)
		}
		dummy := filepath.Join(root, "dummy.json")
		if err := os.WriteFile(dummy, []byte("{}"), 0o600); err != nil {
			t.Fatalf("write dummy: %v", err)
		}
		if err := os.Symlink(dummy, filepath.Join(symStateFileDir, StateFileName)); err != nil {
			t.Fatalf("symlink state.json: %v", err)
		}
		if _, err := Status(context.Background(), StatusOptions{TaskID: symStateFileID, StateDir: stateDir}); err == nil || strings.Contains(err.Error(), "closed or does not exist") {
			t.Fatalf("expected symlink state.json fail-closed error, got %v", err)
		} else if strings.Contains(err.Error(), symStateFileDir) || strings.Contains(err.Error(), dummy) {
			t.Fatalf("symlink state.json error leaked path: %v", err)
		}

		unsafeModeID := "t-2000000000000003"
		unsafeModeDir, err := CreateOwnedTaskDir(stateDir, unsafeModeID)
		if err != nil {
			t.Fatalf("CreateOwnedTaskDir unsafeMode: %v", err)
		}
		if err := os.WriteFile(filepath.Join(unsafeModeDir, StateFileName), []byte(`{"task_id":"`+unsafeModeID+`"}`), 0o644); err != nil {
			t.Fatalf("write unsafe state.json: %v", err)
		}
		if _, err := Status(context.Background(), StatusOptions{TaskID: unsafeModeID, StateDir: stateDir}); err == nil || !strings.Contains(err.Error(), "unreadable or invalid") {
			t.Fatalf("expected sanitized unsafe state.json error, got %v", err)
		} else if strings.Contains(err.Error(), unsafeModeDir) || strings.Contains(err.Error(), stateDir) {
			t.Fatalf("unsafe state.json error leaked path: %v", err)
		}

		unreadableID := "t-2000000000000005"
		unreadableDir, err := CreateOwnedTaskDir(stateDir, unreadableID)
		if err != nil {
			t.Fatalf("CreateOwnedTaskDir unreadable: %v", err)
		}
		unreadablePath := filepath.Join(unreadableDir, StateFileName)
		if err := os.WriteFile(unreadablePath, []byte(`{"task_id":"`+unreadableID+`"}`), 0o000); err != nil {
			t.Fatalf("write unreadable state.json: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(unreadablePath, 0o600) })
		if _, err := Status(context.Background(), StatusOptions{TaskID: unreadableID, StateDir: stateDir}); err == nil || !strings.Contains(err.Error(), "unreadable or invalid") {
			t.Fatalf("expected sanitized unreadable state.json error, got %v", err)
		} else if strings.Contains(err.Error(), unreadablePath) || strings.Contains(err.Error(), unreadableDir) {
			t.Fatalf("unreadable state.json error leaked path: %v", err)
		}

		badTSID := "t-2000000000000006"
		badTSDir, err := CreateOwnedTaskDir(stateDir, badTSID)
		if err != nil {
			t.Fatalf("CreateOwnedTaskDir badTS: %v", err)
		}
		badTSPath := filepath.Join(badTSDir, StateFileName)
		if err := os.WriteFile(badTSPath, []byte(`{"version":1,"task_id":"`+badTSID+`","status":"ready","via":"approver","host":"target","created_at":"2026-01-01T00:00:00Z","expires_at":"SECRET_RAW_BAD_TS"}`), 0o600); err != nil {
			t.Fatalf("write badTS state.json: %v", err)
		}
		if _, err := Status(context.Background(), StatusOptions{TaskID: badTSID, StateDir: stateDir}); err == nil || !strings.Contains(err.Error(), "unreadable or invalid") {
			t.Fatalf("expected sanitized bad timestamp error, got %v", err)
		} else if strings.Contains(err.Error(), badTSPath) || strings.Contains(err.Error(), "SECRET_RAW_BAD_TS") {
			t.Fatalf("bad timestamp error leaked path or raw value: %v", err)
		}

		fifoID := "t-2000000000000004"
		fifoDir, err := CreateOwnedTaskDir(stateDir, fifoID)
		if err != nil {
			t.Fatalf("CreateOwnedTaskDir fifo: %v", err)
		}
		if err := syscall.Mkfifo(filepath.Join(fifoDir, StateFileName), 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := Status(context.Background(), StatusOptions{TaskID: fifoID, StateDir: stateDir})
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected FIFO state.json to fail")
			}
		case <-time.After(time.Second):
			t.Fatal("Status hung on FIFO state.json")
		}
	})

	t.Run("unavailable_states_return_structured_status_without_path_leaks", func(t *testing.T) {
		assertUnavailable := func(t *testing.T, taskID string, st TaskStatus, err error, wantReasonSubstr string, forbiddenPaths ...string) {
			t.Helper()
			if err != nil {
				t.Fatalf("Status(%s) returned error %v, want nil error with Available=false", taskID, err)
			}
			if st.Available {
				t.Fatalf("Status(%s) expected Available=false, got %+v", taskID, st)
			}
			if !strings.Contains(st.Reason, wantReasonSubstr) {
				t.Fatalf("Status(%s) reason=%q, want substring %q", taskID, st.Reason, wantReasonSubstr)
			}
			if st.TaskID != taskID || st.Via != "approver" || st.Host != "target" {
				t.Fatalf("Status(%s) missing metadata: %+v", taskID, st)
			}
			for _, p := range forbiddenPaths {
				if p != "" && strings.Contains(st.Reason, p) {
					t.Errorf("Status(%s) reason %q leaked internal path %q", taskID, st.Reason, p)
				}
			}
		}

		// 1. Pending state
		idPending := "t-3000000000000001"
		_, stPending := setupReadyTask(t, idPending, func(_ string, st *TaskState) {
			st.Status = StatusPending
		}, "OK")
		got, err := Status(context.Background(), StatusOptions{TaskID: idPending, StateDir: stateDir})
		assertUnavailable(t, idPending, got, err, "not ready", stPending.AgentSock, stPending.ForwardedSock)
		if got.State != StatusPending {
			t.Fatalf("expected state=pending, got %q", got.State)
		}

		// 2. Expired task (clamps remaining to 0s and does not modify state.json)
		idExpired := "t-3000000000000002"
		dirExpired, stExpired := setupReadyTask(t, idExpired, func(_ string, st *TaskState) {
			st.CreatedAt = time.Now().UTC().Add(-10 * time.Minute)
			st.ExpiresAt = time.Now().UTC().Add(-2 * time.Minute)
		}, "OK")
		beforeExp, _ := os.ReadFile(filepath.Join(dirExpired, StateFileName))
		got, err = Status(context.Background(), StatusOptions{TaskID: idExpired, StateDir: stateDir})
		assertUnavailable(t, idExpired, got, err, "expired", stExpired.AgentSock, stExpired.ForwardedSock)
		if got.Remaining != "0s" || got.RemainingSeconds != 0 {
			t.Fatalf("expected expired remaining=0s/0, got %q/%d", got.Remaining, got.RemainingSeconds)
		}
		afterExp, _ := os.ReadFile(filepath.Join(dirExpired, StateFileName))
		if !bytes.Equal(beforeExp, afterExp) {
			t.Fatal("Status modified expired state.json")
		}

		// 3. Missing agent socket
		idMissingAgent := "t-3000000000000003"
		_, stMissingAgent := setupReadyTask(t, idMissingAgent, func(_ string, st *TaskState) {
			_ = os.Remove(st.AgentSock)
		}, "OK")
		got, err = Status(context.Background(), StatusOptions{TaskID: idMissingAgent, StateDir: stateDir})
		assertUnavailable(t, idMissingAgent, got, err, "agent socket unavailable", stMissingAgent.AgentSock, stMissingAgent.ForwardedSock)

		// 4. Forwarded socket matches default agent
		idDefaultFwd := "t-3000000000000004"
		_, stDefaultFwd := setupReadyTask(t, idDefaultFwd, func(_ string, st *TaskState) {
			st.DefaultAuthSock = st.ForwardedSock
		}, "OK")
		got, err = Status(context.Background(), StatusOptions{TaskID: idDefaultFwd, StateDir: stateDir})
		assertUnavailable(t, idDefaultFwd, got, err, "local default agent", stDefaultFwd.AgentSock, stDefaultFwd.ForwardedSock)

		// 5. Missing forwarded socket
		idMissingFwd := "t-3000000000000005"
		_, stMissingFwd := setupReadyTask(t, idMissingFwd, func(_ string, st *TaskState) {
			st.ForwardedSock = filepath.Join(root, "s.gone.sshd.9999")
		}, "OK")
		got, err = Status(context.Background(), StatusOptions{TaskID: idMissingFwd, StateDir: stateDir})
		assertUnavailable(t, idMissingFwd, got, err, "forwarded agent unavailable", stMissingFwd.AgentSock, stMissingFwd.ForwardedSock)

		// 6. Control socket absent / unreachable
		idNoCtrl := "t-3000000000000006"
		dirNoCtrl, stNoCtrl := setupReadyTask(t, idNoCtrl, nil, "")
		got, err = Status(context.Background(), StatusOptions{TaskID: idNoCtrl, StateDir: stateDir})
		assertUnavailable(t, idNoCtrl, got, err, "not active", stNoCtrl.AgentSock, stNoCtrl.ForwardedSock, filepath.Join(dirNoCtrl, ControlSockName))

		// 7. Control server reports forwarded agent unresponsive
		idUnresp := "t-3000000000000007"
		_, stUnresp := setupReadyTask(t, idUnresp, nil, "ERR forwarded agent unresponsive")
		got, err = Status(context.Background(), StatusOptions{TaskID: idUnresp, StateDir: stateDir})
		assertUnavailable(t, idUnresp, got, err, "forwarded agent unresponsive", stUnresp.AgentSock, stUnresp.ForwardedSock)

		// 8. Control server reports task expired (clamps remaining to 0s)
		idCtrlExp := "t-3000000000000008"
		_, stCtrlExp := setupReadyTask(t, idCtrlExp, nil, "ERR task expired")
		got, err = Status(context.Background(), StatusOptions{TaskID: idCtrlExp, StateDir: stateDir})
		assertUnavailable(t, idCtrlExp, got, err, "task expired", stCtrlExp.AgentSock, stCtrlExp.ForwardedSock)
		if got.Remaining != "0s" || got.RemainingSeconds != 0 {
			t.Fatalf("expected control-expired remaining=0s/0, got %q/%d", got.Remaining, got.RemainingSeconds)
		}

		// 9. Control server reports other known receive reasons faithfully.
		for idx, wantReason := range []string{
			"task agent socket unavailable",
			"forwarded agent socket unavailable",
		} {
			idKnown := "t-300000000000001" + string(rune('0'+idx))
			_, stKnown := setupReadyTask(t, idKnown, nil, "ERR "+wantReason)
			got, err = Status(context.Background(), StatusOptions{TaskID: idKnown, StateDir: stateDir})
			assertUnavailable(t, idKnown, got, err, wantReason, stKnown.AgentSock, stKnown.ForwardedSock)
			if got.Reason != wantReason {
				t.Fatalf("Status(%s) reason=%q, want exact %q", idKnown, got.Reason, wantReason)
			}
		}

		// 10. Arbitrary control peer diagnostic ERR is never echoed verbatim.
		idArbitraryErr := "t-3000000000000009"
		_, stArbitrary := setupReadyTask(t, idArbitraryErr, nil, "ERR /tmp/secret/agent.sock")
		got, err = Status(context.Background(), StatusOptions{TaskID: idArbitraryErr, StateDir: stateDir})
		assertUnavailable(t, idArbitraryErr, got, err, "task session is not active", stArbitrary.AgentSock, stArbitrary.ForwardedSock, "/tmp/secret/agent.sock")
		if got.Reason != "task session is not active" {
			t.Fatalf("arbitrary peer ERR reason=%q, want %q", got.Reason, "task session is not active")
		}
	})

	t.Run("control_response_limit_and_control_char_hygiene", func(t *testing.T) {
		startRawControlServer := func(t *testing.T, sockPath string, payload []byte) {
			t.Helper()
			ln, err := listenPrivateUnix(sockPath)
			if err != nil {
				t.Fatalf("listen raw control %s: %v", sockPath, err)
			}
			t.Cleanup(func() {
				_ = ln.Close()
				_ = os.Remove(sockPath)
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
						_, _ = conn.Write(payload)
					}(c)
				}
			}()
		}

		// 1. Peer sends > 256 bytes without newline: bounded read fails cleanly.
		idLong := "t-4000000000000001"
		dirLong, _ := setupReadyTask(t, idLong, nil, "")
		longSock := filepath.Join(dirLong, ControlSockName)
		startRawControlServer(t, longSock, bytes.Repeat([]byte("A"), 512))
		err := sendControlCommandContext(context.Background(), longSock, "ping", 2*time.Second)
		if err == nil {
			t.Fatal("expected >256-byte control response without newline to fail")
		}
		var ctrlErr *controlResponseError
		if errors.As(err, &ctrlErr) {
			t.Fatalf("expected non-controlResponseError for oversized response, got %v", err)
		}
		got, err := Status(context.Background(), StatusOptions{TaskID: idLong, StateDir: stateDir})
		if err != nil || got.Available || got.Reason != "task session is not active" {
			t.Fatalf("Status oversized control response = (%+v, %v), want Available=false Reason='task session is not active'", got, err)
		}

		// 2. Peer sends ERR with ANSI escape or CR control chars: rejected cleanly.
		for i, raw := range [][]byte{
			[]byte("ERR bad\x1b[31mred\n"),
			[]byte("ERR line1\rline2\n"),
			[]byte("ERR del\x7fchar\n"),
			[]byte("ERR    \n"),
		} {
			idCtrl := "t-400000000000001" + string(rune('0'+i))
			dirCtrl, _ := setupReadyTask(t, idCtrl, nil, "")
			ctrlSock := filepath.Join(dirCtrl, ControlSockName)
			startRawControlServer(t, ctrlSock, raw)
			err := sendControlCommandContext(context.Background(), ctrlSock, "ping", 2*time.Second)
			if err == nil {
				t.Fatalf("case %d: expected unclean ERR response %q to fail", i, string(raw))
			}
			if errors.As(err, &ctrlErr) {
				t.Fatalf("case %d: expected unclean ERR %q to be rejected, not returned as controlResponseError", i, string(raw))
			}
			got, err := Status(context.Background(), StatusOptions{TaskID: idCtrl, StateDir: stateDir})
			if err != nil || got.Available || got.Reason != "task session is not active" {
				t.Fatalf("case %d: Status unclean ERR = (%+v, %v), want Available=false Reason='task session is not active'", i, got, err)
			}
			if strings.ContainsFunc(got.Reason, unicode.IsControl) {
				t.Fatalf("case %d: Status.Reason contains control chars: %q", i, got.Reason)
			}
		}

		// 3. Tampered state.json with newlines/ANSI escapes in via/host/status fails closed without leaking values.
		idTampered := "t-4000000000000002"
		dirTampered, _ := setupReadyTask(t, idTampered, func(_ string, st *TaskState) {
			st.Via = "approver\navailable: true"
			st.Host = "target\x1b[31mred"
			st.Status = "pending\r\ninjected: yes"
		}, "OK")
		if _, err = Status(context.Background(), StatusOptions{TaskID: idTampered, StateDir: stateDir}); err == nil || !strings.Contains(err.Error(), "invalid or unsupported") {
			t.Fatalf("Status tampered state err = %v, want invalid or unsupported error", err)
		} else {
			for _, forbidden := range []string{"available: true", "injected: yes", "\x1b", dirTampered, stateDir} {
				if strings.Contains(err.Error(), forbidden) {
					t.Errorf("tampered state error leaked %q: %v", forbidden, err)
				}
			}
		}
	})

	t.Run("invalid_state_records_fail_closed", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		cases := []struct {
			name string
			id   string
			raw  string
		}{
			{
				name: "minimal_only_task_id",
				id:   "t-5000000000000001",
				raw:  `{"task_id":"t-5000000000000001"}`,
			},
			{
				name: "unsupported_version_99",
				id:   "t-5000000000000002",
				raw:  `{"version":99,"task_id":"t-5000000000000002","status":"ready","via":"approver","host":"target","created_at":"` + now.Add(-time.Minute).Format(time.RFC3339) + `","expires_at":"` + now.Add(time.Minute).Format(time.RFC3339) + `"}`,
			},
			{
				name: "invalid_status_value",
				id:   "t-5000000000000003",
				raw:  `{"version":1,"task_id":"t-5000000000000003","status":"closed","via":"approver","host":"target","created_at":"` + now.Add(-time.Minute).Format(time.RFC3339) + `","expires_at":"` + now.Add(time.Minute).Format(time.RFC3339) + `"}`,
			},
			{
				name: "expires_not_after_created",
				id:   "t-5000000000000004",
				raw:  `{"version":1,"task_id":"t-5000000000000004","status":"ready","via":"approver","host":"target","created_at":"` + now.Format(time.RFC3339) + `","expires_at":"` + now.Format(time.RFC3339) + `"}`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir, err := CreateOwnedTaskDir(stateDir, tc.id)
				if err != nil {
					t.Fatalf("CreateOwnedTaskDir: %v", err)
				}
				if err := os.WriteFile(filepath.Join(dir, StateFileName), []byte(tc.raw), 0o600); err != nil {
					t.Fatalf("write state.json: %v", err)
				}
				if _, err := Status(context.Background(), StatusOptions{TaskID: tc.id, StateDir: stateDir}); err == nil || !strings.Contains(err.Error(), "invalid or unsupported") {
					t.Fatalf("Status(%s) = %v, want invalid or unsupported error", tc.name, err)
				} else if strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), stateDir) {
					t.Fatalf("Status(%s) error leaked path: %v", tc.name, err)
				}
			})
		}
	})

	t.Run("probe_completing_after_hard_expiry_reports_expired", func(t *testing.T) {
		// 1. Client-side: delayed OK on c.sock completing after ExpiresAt yields expired status.
		idDelayed := "t-6000000000000001"
		delayedExpiresAt := time.Now().UTC().Add(150 * time.Millisecond)
		dirDelayed, _ := setupReadyTask(t, idDelayed, func(_ string, st *TaskState) {
			st.CreatedAt = time.Now().UTC().Add(-time.Minute)
			st.ExpiresAt = delayedExpiresAt
		}, "")
		delayedCtrlSock := filepath.Join(dirDelayed, ControlSockName)
		ln, err := listenPrivateUnix(delayedCtrlSock)
		if err != nil {
			t.Fatalf("listen delayed ctrl: %v", err)
		}
		t.Cleanup(func() {
			_ = ln.Close()
			_ = os.Remove(delayedCtrlSock)
		})
		var pingSeen atomic.Bool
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
					pingSeen.Store(true)
					if wait := time.Until(delayedExpiresAt) + 30*time.Millisecond; wait > 0 {
						time.Sleep(wait)
					}
					_, _ = conn.Write([]byte("OK\n"))
				}(c)
			}
		}()

		got, err := Status(context.Background(), StatusOptions{TaskID: idDelayed, StateDir: stateDir})
		if err != nil {
			t.Fatalf("Status delayed expiry returned err=%v, want nil with Available=false", err)
		}
		if !pingSeen.Load() {
			t.Fatal("expected Status to reach delayed ping before hard expiry")
		}
		if got.Available || got.Reason != "task has expired" || got.Remaining != "0s" || got.RemainingSeconds != 0 {
			t.Fatalf("Status delayed expiry = %+v, want Available=false Reason='task has expired' Remaining=0s/0", got)
		}

		// 2. Client-side: delayed ERR forwarded agent unresponsive completing after ExpiresAt must report 0s TTL.
		idDelayedErr := "t-6000000000000002"
		delayedErrExpiresAt := time.Now().UTC().Add(1150 * time.Millisecond)
		dirDelayedErr, _ := setupReadyTask(t, idDelayedErr, func(_ string, st *TaskState) {
			st.CreatedAt = time.Now().UTC().Add(-time.Minute)
			st.ExpiresAt = delayedErrExpiresAt
		}, "")
		delayedErrCtrlSock := filepath.Join(dirDelayedErr, ControlSockName)
		lnErr, err := listenPrivateUnix(delayedErrCtrlSock)
		if err != nil {
			t.Fatalf("listen delayed err ctrl: %v", err)
		}
		t.Cleanup(func() {
			_ = lnErr.Close()
			_ = os.Remove(delayedErrCtrlSock)
		})
		var errPingSeen atomic.Bool
		go func() {
			for {
				c, err := lnErr.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
					if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
						return
					}
					errPingSeen.Store(true)
					if wait := time.Until(delayedErrExpiresAt) + 30*time.Millisecond; wait > 0 {
						time.Sleep(wait)
					}
					_, _ = conn.Write([]byte("ERR forwarded agent unresponsive\n"))
				}(c)
			}
		}()

		gotErr, err := Status(context.Background(), StatusOptions{TaskID: idDelayedErr, StateDir: stateDir})
		if err != nil {
			t.Fatalf("Status delayed ERR returned err=%v, want nil with Available=false", err)
		}
		if !errPingSeen.Load() {
			t.Fatal("expected Status to reach delayed ERR ping before hard expiry")
		}
		if gotErr.Available || gotErr.Reason != "forwarded agent unresponsive" || gotErr.Remaining != "0s" || gotErr.RemainingSeconds != 0 {
			t.Fatalf("Status delayed ERR after expiry = %+v, want Available=false Reason='forwarded agent unresponsive' Remaining=0s/0", gotErr)
		}

		// 3. Server-side serveControl: ProbeAgent completing after expiresAt returns ERR task expired and triggers onClose(false).
		slowFwdSock := filepath.Join(root, "s.slow.sshd.6002")
		slowLn, err := listenPrivateUnix(slowFwdSock)
		if err != nil {
			t.Fatalf("listen slow agent: %v", err)
		}
		t.Cleanup(func() {
			_ = slowLn.Close()
			_ = os.Remove(slowFwdSock)
		})
		srvExpiresAt := time.Now().UTC().Add(150 * time.Millisecond)
		var probed atomic.Bool
		go func() {
			for {
				c, err := slowLn.Accept()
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
					probed.Store(true)
					if wait := time.Until(srvExpiresAt) + 30*time.Millisecond; wait > 0 {
						time.Sleep(wait)
					}
					if msg[0] == sshAgentRequestIdentities {
						_, _ = conn.Write([]byte{0, 0, 0, 5, sshAgentIdentitiesAnswer, 0, 0, 0, 0})
					}
				}(c)
			}
		}()
		slowFwdDev, slowFwdIno, err := VerifyOwnedSocket(slowFwdSock)
		if err != nil {
			t.Fatalf("VerifyOwnedSocket slowFwdSock: %v", err)
		}
		srvAgentSock := filepath.Join(root, "s.srvagent.sock")
		startTinyProbeAgent(t, srvAgentSock)
		srvAgentDev, srvAgentIno, err := VerifyOwnedSocket(srvAgentSock)
		if err != nil {
			t.Fatalf("VerifyOwnedSocket srvAgentSock: %v", err)
		}
		srvCtrlSock := filepath.Join(root, "s.srvctrl.sock")
		srvCtrlLn, err := listenPrivateUnix(srvCtrlSock)
		if err != nil {
			t.Fatalf("listen srvCtrlSock: %v", err)
		}
		t.Cleanup(func() {
			_ = srvCtrlLn.Close()
			_ = os.Remove(srvCtrlSock)
		})
		closedCh := make(chan bool, 1)
		go serveControl(
			srvCtrlLn,
			srvExpiresAt,
			srvAgentSock, srvAgentDev, srvAgentIno,
			slowFwdSock, slowFwdDev, slowFwdIno,
			func(fromRPC bool) {
				select {
				case closedCh <- fromRPC:
				default:
				}
			},
		)
		pingErr := sendControlCommandContext(context.Background(), srvCtrlSock, "ping", 2*time.Second)
		if !probed.Load() {
			t.Fatal("expected serveControl ping to invoke ProbeAgent before hard expiry")
		}
		var ctrlRespErr *controlResponseError
		if !errors.As(pingErr, &ctrlRespErr) || ctrlRespErr.msg != "task expired" {
			t.Fatalf("serveControl post-probe expiry = %v, want controlResponseError('task expired')", pingErr)
		}
		select {
		case fromRPC := <-closedCh:
			if fromRPC {
				t.Fatal("expected onClose(false) on expiry, got onClose(true)")
			}
		case <-time.After(time.Second):
			t.Fatal("expected serveControl to call onClose(false) after post-probe expiry")
		}
	})
}

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func TestReadControlResponse(t *testing.T) {
	for _, okLine := range []string{"OK\n", "OK\r\n"} {
		if err := readControlResponse(strings.NewReader(okLine)); err != nil {
			t.Errorf("readControlResponse(%q) = %v, want nil", okLine, err)
		}
	}

	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"ERR task expired\n", "task expired"},
		{"ERR forwarded agent unresponsive\r\n", "forwarded agent unresponsive"},
	} {
		err := readControlResponse(strings.NewReader(tc.raw))
		var ctrlErr *controlResponseError
		if !errors.As(err, &ctrlErr) || ctrlErr.msg != tc.want {
			t.Errorf("readControlResponse(%q) = %v, want controlResponseError(%q)", tc.raw, err, tc.want)
		}
	}

	// Bounded read: >256 bytes without newline stops at 256 bytes with io.EOF.
	for _, raw := range []string{
		strings.Repeat("A", 1024),
		"ERR " + strings.Repeat("B", 300) + "\n",
	} {
		cr := &countingReader{r: strings.NewReader(raw)}
		err := readControlResponse(cr)
		if !errors.Is(err, io.EOF) {
			t.Errorf("readControlResponse(len=%d) = %v, want io.EOF", len(raw), err)
		}
		if cr.n > maxControlResponseBytes {
			t.Errorf("readControlResponse read %d bytes, want <= %d", cr.n, maxControlResponseBytes)
		}
	}

	// Control characters and blank messages in ERR responses are rejected.
	for _, raw := range []string{
		"ERR bad\x1b[31mred\n",
		"ERR line1\rline2\n",
		"ERR del\x7fchar\n",
		"ERR tab\tchar\n",
		"ERR    \n",
		"GARBAGE\n",
	} {
		err := readControlResponse(strings.NewReader(raw))
		if err == nil {
			t.Errorf("readControlResponse(%q) = nil, want error", raw)
			continue
		}
		var ctrlErr *controlResponseError
		if errors.As(err, &ctrlErr) {
			t.Errorf("readControlResponse(%q) returned controlResponseError, want unexpected response error", raw)
		}
		if !strings.Contains(err.Error(), "unexpected control response") {
			t.Errorf("readControlResponse(%q) = %v, want unexpected control response", raw, err)
		}
	}

	// Only known receive ERR strings map to public reasons; arbitrary peer diagnostics map to generic reason.
	for _, known := range []string{
		"task expired",
		"task agent socket unavailable",
		"forwarded agent socket unavailable",
		"forwarded agent unresponsive",
	} {
		if got := publicControlReason(known); got != known {
			t.Errorf("publicControlReason(%q) = %q, want %q", known, got, known)
		}
	}
	for _, arbitrary := range []string{
		"/tmp/secret/agent.sock",
		"unknown command",
		"internal panic at /private/tmp/foo",
		"",
	} {
		if got := publicControlReason(arbitrary); got != "task session is not active" {
			t.Errorf("publicControlReason(%q) = %q, want %q", arbitrary, got, "task session is not active")
		}
	}
}
