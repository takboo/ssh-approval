package approval

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	sshAgentRequestIdentities byte = 11
	sshAgentIdentitiesAnswer  byte = 12
)

var (
	classicAgentSockRe = regexp.MustCompile(`^agent\.[0-9]+$`)
	modernAgentSockRe  = regexp.MustCompile(`^s\.[^/]+\.sshd\.[^/]+$`)
)

// IsForwardedAgentName checks whether sockPath uses OpenSSH's forwarded agent
// socket naming (classic agent.<pid> or OpenSSH 10+ s.<hash>.sshd.<pid>).
func IsForwardedAgentName(sockPath string) bool {
	if sockPath == "" || !filepath.IsAbs(sockPath) {
		return false
	}
	base := filepath.Base(sockPath)
	return classicAgentSockRe.MatchString(base) || modernAgentSockRe.MatchString(base)
}

// VerifyOwnedSocket ensures sockPath exists, is a Unix socket (not a symlink),
// and is owned by the current effective UID.
func VerifyOwnedSocket(sockPath string) (uint64, uint64, error) {
	if sockPath == "" {
		return 0, 0, errors.New("socket path is empty")
	}
	fi, err := os.Lstat(sockPath)
	if err != nil {
		return 0, 0, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return 0, 0, fmt.Errorf("socket %q must not be a symlink", sockPath)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return 0, 0, fmt.Errorf("path %q is not a Unix socket", sockPath)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, fmt.Errorf("cannot verify ownership of socket %q", sockPath)
	}
	if st.Uid != uint32(os.Geteuid()) {
		return 0, 0, fmt.Errorf("socket %q is owned by uid %d, expected %d", sockPath, st.Uid, os.Geteuid())
	}
	return uint64(st.Dev), uint64(st.Ino), nil
}

// VerifySocketIdentity checks that sockPath still refers to the same owned
// socket (device + inode).
func VerifySocketIdentity(sockPath string, wantDev, wantIno uint64) error {
	dev, ino, err := VerifyOwnedSocket(sockPath)
	if err != nil {
		return err
	}
	if dev != wantDev || ino != wantIno {
		return fmt.Errorf("socket %q identity changed", sockPath)
	}
	return nil
}

func SameSocketFile(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	fa, errA := os.Stat(a)
	fb, errB := os.Stat(b)
	if errA != nil || errB != nil {
		return false
	}
	return os.SameFile(fa, fb)
}

// ProbeAgent sends SSH_AGENTC_REQUEST_IDENTITIES (which never triggers signing
// prompts) and verifies a well-formed SSH_AGENT_IDENTITIES_ANSWER response.
func ProbeAgent(sockPath string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	conn, err := net.DialTimeout("unix", sockPath, timeout)
	if err != nil {
		return fmt.Errorf("connect agent socket: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	req := []byte{0, 0, 0, 1, sshAgentRequestIdentities}
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("write agent probe: %w", err)
	}

	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return fmt.Errorf("read agent probe length: %w", err)
	}
	msgLen := binary.BigEndian.Uint32(lenBuf[:])
	if msgLen < 5 || msgLen > 1<<20 {
		return fmt.Errorf("unexpected agent response length %d", msgLen)
	}
	msg := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, msg); err != nil {
		return fmt.Errorf("read agent probe response: %w", err)
	}
	if msg[0] != sshAgentIdentitiesAnswer {
		return fmt.Errorf("unexpected agent response type %d", msg[0])
	}
	nkeys := binary.BigEndian.Uint32(msg[1:5])
	rest := msg[5:]
	for i := uint32(0); i < nkeys; i++ {
		var err error
		if rest, err = skipSSHString(rest); err != nil {
			return fmt.Errorf("malformed agent identity blob: %w", err)
		}
		if rest, err = skipSSHString(rest); err != nil {
			return fmt.Errorf("malformed agent identity comment: %w", err)
		}
	}
	if len(rest) != 0 {
		return errors.New("trailing bytes in agent identities answer")
	}
	return nil
}

func skipSSHString(b []byte) ([]byte, error) {
	if len(b) < 4 {
		return nil, errors.New("truncated length")
	}
	n := binary.BigEndian.Uint32(b[:4])
	if uint64(len(b)-4) < uint64(n) {
		return nil, errors.New("truncated payload")
	}
	return b[4+n:], nil
}

// ResolveForwardedAgent safely selects the forwarded OpenSSH agent socket for
// receive from the nearest euid-owned sshd/sshd-session ancestor, recovering
// when the user's login shell overwrites SSH_AUTH_SOCK. It fails closed if
// nearest-sshd inspection is unavailable.
func ResolveForwardedAgent(envSock, defaultAuthSock string) (string, uint64, uint64, error) {
	candidates, inspected, discErr := discoverAncestorSSHDSockets(defaultAuthSock)
	return selectForwardedAgent(envSock, defaultAuthSock, candidates, inspected, discErr)
}

func selectForwardedAgent(envSock, defaultAuthSock string, candidates []string, inspected bool, discErr error) (string, uint64, uint64, error) {
	if !inspected {
		if discErr != nil {
			return "", 0, 0, fmt.Errorf("cannot verify forwarded agent socket from ancestor sshd: %w", discErr)
		}
		return "", 0, 0, errors.New("cannot verify forwarded agent socket: ancestor sshd inspection unavailable")
	}

	isValidEnv := func(p string) bool {
		if p == "" || !IsForwardedAgentName(p) || SameSocketFile(p, defaultAuthSock) {
			return false
		}
		_, _, err := VerifyOwnedSocket(p)
		return err == nil
	}

	var chosen string
	if isValidEnv(envSock) {
		for _, cand := range candidates {
			if SameSocketFile(envSock, cand) {
				chosen = cand
				break
			}
		}
	}
	if chosen == "" {
		switch len(candidates) {
		case 1:
			chosen = candidates[0]
		case 0:
			return "", 0, 0, errors.New("no forwarded OpenSSH agent socket found on ancestor sshd")
		default:
			return "", 0, 0, fmt.Errorf("ambiguous forwarded agent sockets (%d candidates)", len(candidates))
		}
	}

	dev, ino, err := VerifyOwnedSocket(chosen)
	if err != nil {
		return "", 0, 0, err
	}
	if SameSocketFile(chosen, defaultAuthSock) {
		return "", 0, 0, errors.New("resolved agent socket matches local default SSH_AUTH_SOCK")
	}
	if err := ProbeAgent(chosen, 2*time.Second); err != nil {
		return "", 0, 0, fmt.Errorf("forwarded agent probe failed: %w", err)
	}
	return chosen, dev, ino, nil
}

func isSSHDComm(comm string) bool {
	base := filepath.Base(strings.TrimSpace(comm))
	return base == "sshd" || strings.HasPrefix(base, "sshd-")
}

type sockKey struct {
	dev uint64
	ino uint64
}

func filterCandidateSockets(paths []string, defaultAuthSock string) []string {
	seen := make(map[sockKey]struct{})
	var out []string
	for _, p := range paths {
		if !IsForwardedAgentName(p) || SameSocketFile(p, defaultAuthSock) {
			continue
		}
		dev, ino, err := VerifyOwnedSocket(p)
		if err != nil {
			continue
		}
		k := sockKey{dev: dev, ino: ino}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, p)
	}
	return out
}

type procEntry struct {
	ppid int
	uid  int
	comm string
}

// findNearestOwnedSSHD walks upward from startPID and returns ONLY the first
// (nearest) euid-owned sshd/sshd-session process, never walking past it to an
// outer SSH login session.
func findNearestOwnedSSHD(startPID, euid int, procs map[int]procEntry) (int, bool) {
	pid := startPID
	for hops := 0; hops < 16 && pid > 1; hops++ {
		p, ok := procs[pid]
		if !ok {
			return 0, false
		}
		if p.uid == euid && isSSHDComm(p.comm) {
			return pid, true
		}
		if p.ppid == pid {
			return 0, false
		}
		pid = p.ppid
	}
	return 0, false
}

func discoverAncestorSSHDSockets(defaultAuthSock string) ([]string, bool, error) {
	switch runtime.GOOS {
	case "darwin":
		return discoverDarwinSSHDSockets(defaultAuthSock)
	case "linux":
		return discoverLinuxSSHDSockets(defaultAuthSock)
	default:
		return nil, false, nil
	}
}

func discoverDarwinSSHDSockets(defaultAuthSock string) ([]string, bool, error) {
	out, err := exec.Command("ps", "-eo", "pid=,ppid=,uid=,comm=").Output()
	if err != nil {
		return nil, false, err
	}
	procs := make(map[int]procEntry)
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(strings.TrimSpace(sc.Text()))
		if len(fields) < 4 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		ppid, err2 := strconv.Atoi(fields[1])
		uid, err3 := strconv.Atoi(fields[2])
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		procs[pid] = procEntry{ppid: ppid, uid: uid, comm: strings.Join(fields[3:], " ")}
	}

	nearestPID, ok := findNearestOwnedSSHD(os.Getppid(), os.Geteuid(), procs)
	if !ok {
		return nil, false, nil
	}
	lsofOut, err := exec.Command("lsof", "-nP", "-F", "n", "-U", "-a", "-p", strconv.Itoa(nearestPID)).Output()
	if err != nil && len(lsofOut) == 0 {
		return nil, false, fmt.Errorf("lsof could not inspect pid %d: %w", nearestPID, err)
	}
	var rawPaths []string
	lsc := bufio.NewScanner(bytes.NewReader(lsofOut))
	for lsc.Scan() {
		if line := lsc.Text(); strings.HasPrefix(line, "n/") {
			rawPaths = append(rawPaths, line[1:])
		}
	}
	return filterCandidateSockets(rawPaths, defaultAuthSock), true, nil
}

func discoverLinuxSSHDSockets(defaultAuthSock string) ([]string, bool, error) {
	euid := os.Geteuid()
	nearestPID := 0
	pid := os.Getppid()
	for hops := 0; hops < 16 && pid > 1; hops++ {
		commBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
		if err != nil {
			break
		}
		statusBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			break
		}
		var ppid, uid int
		var gotPPID, gotUID bool
		sc := bufio.NewScanner(bytes.NewReader(statusBytes))
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "PPid:") {
				if fields := strings.Fields(line); len(fields) >= 2 {
					ppid, _ = strconv.Atoi(fields[1])
					gotPPID = true
				}
			} else if strings.HasPrefix(line, "Uid:") {
				if fields := strings.Fields(line); len(fields) >= 3 {
					uid, _ = strconv.Atoi(fields[2])
					gotUID = true
				}
			}
		}
		if gotUID && uid == euid && isSSHDComm(string(commBytes)) {
			nearestPID = pid
			break
		}
		if !gotPPID || ppid == pid {
			break
		}
		pid = ppid
	}
	if nearestPID == 0 {
		return nil, false, nil
	}

	unixPaths, err := readProcNetUnix()
	if err != nil {
		return nil, false, err
	}
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", nearestPID))
	if err != nil {
		return nil, false, fmt.Errorf("inspect /proc/%d/fd: %w", nearestPID, err)
	}
	var rawPaths []string
	for _, e := range entries {
		target, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", nearestPID, e.Name()))
		if err != nil {
			continue
		}
		if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
			ino := target[len("socket:[") : len(target)-1]
			if p, ok := unixPaths[ino]; ok {
				rawPaths = append(rawPaths, p)
			}
		}
	}
	return filterCandidateSockets(rawPaths, defaultAuthSock), true, nil
}

func readProcNetUnix() (map[string]string, error) {
	data, err := os.ReadFile("/proc/net/unix")
	if err != nil {
		return nil, err
	}
	res := make(map[string]string)
	sc := bufio.NewScanner(bytes.NewReader(data))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) >= 8 && strings.HasPrefix(fields[7], "/") {
			res[fields[6]] = fields[7]
		}
	}
	return res, nil
}
