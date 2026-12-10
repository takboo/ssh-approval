package approval

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	maxIdentityPubFileSize = 64 * 1024
	sshFlagsWithArg        = "BbcDEeFIiJLlmOoPpQRSWw"
)

var allowedPubKeyPrefixes = []string{
	"ssh-",
	"ecdsa-sha2-",
	"sk-ssh-",
	"sk-ecdsa-",
}

func antiFallbackSSHOptions(agentSock string) []string {
	return append(sshAuthenticationOptions(agentSock), "-o", "ProxyJump=none", "-o", "ProxyCommand=none")
}

func sshAuthenticationOptions(agentSock string) []string {
	return []string{
		"-o", "IdentityAgent=" + agentSock,
		"-o", "IdentityFile=none",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "ControlPersist=no",
		"-o", "BatchMode=yes",
		"-o", "PreferredAuthentications=publickey",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "GSSAPIAuthentication=no",
		"-o", "PKCS11Provider=none",
		"-o", "ForkAfterAuthentication=no",
		"-o", "PubkeyAuthentication=yes",
	}
}

func stripEnvKeys(base []string, keys ...string) []string {
	env := make([]string, 0, len(base))
	for _, kv := range base {
		skip := false
		for _, k := range keys {
			if strings.HasPrefix(kv, k+"=") {
				skip = true
				break
			}
		}
		if !skip {
			env = append(env, kv)
		}
	}
	return env
}

func validateSSHArgControlChars(sshArgs []string) error {
	return scanSSHArgs(sshArgs, nil)
}

// OpenSSH accepts options both before and immediately after the destination.
// A -- or the first remote-command word ends option processing.
func scanSSHArgs(sshArgs []string, visit func(argIndex, flagIndex, next int, value string)) error {
	for _, arg := range sshArgs {
		if strings.IndexByte(arg, 0) >= 0 {
			return errors.New("ssh arguments must not contain NUL bytes")
		}
	}
	seenDest := false
	for i := 0; i < len(sshArgs); i++ {
		arg := sshArgs[i]
		if arg == "--" {
			if !seenDest && i+1 < len(sshArgs) && strings.ContainsAny(sshArgs[i+1], "\r\n") {
				return errors.New("ssh option or destination must not contain CR or LF")
			}
			return nil
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			if !seenDest {
				if strings.ContainsAny(arg, "\r\n") {
					return errors.New("ssh option or destination must not contain CR or LF")
				}
				seenDest = true
				continue
			}
			return nil
		}
		if strings.ContainsAny(arg, "\r\n") {
			return errors.New("ssh option or destination must not contain CR or LF")
		}
		for j := 1; j < len(arg); j++ {
			if strings.IndexByte(sshFlagsWithArg, arg[j]) >= 0 {
				start := i
				value := arg[j+1:]
				if j+1 == len(arg) && i+1 < len(sshArgs) {
					i++
					value = sshArgs[i]
					if strings.ContainsAny(value, "\r\n") {
						return errors.New("ssh option argument must not contain CR or LF")
					}
				}
				if visit != nil {
					visit(start, j, i+1, value)
				}
				break
			}
		}
	}
	return nil
}

func parseSSHConfigG(ctx context.Context, sshArgs, env []string) (map[string]string, []string, error) {
	return readSSHConfig(ctx, "ssh", sshArgs, env)
}

func readSSHConfig(ctx context.Context, sshPath string, sshArgs, env []string) (map[string]string, []string, error) {
	if err := validateSSHArgControlChars(sshArgs); err != nil {
		return nil, nil, err
	}
	checkArgs := make([]string, 0, len(sshArgs)+1)
	checkArgs = append(checkArgs, "-G")
	checkArgs = append(checkArgs, sshArgs...)

	cmd := exec.CommandContext(ctx, sshPath, checkArgs...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, nil, fmt.Errorf("ssh -G preflight failed: %s", sanitizeCommandError(err, stderr.String()))
	}

	out := bytes.TrimSuffix(stdout.Bytes(), []byte("\n"))
	if len(out) == 0 {
		return nil, nil, errors.New("ssh -G returned empty configuration")
	}
	single := make(map[string]string)
	var identityFiles []string
	// Split strictly on '\n' so trailing '\r' inside IdentityFile is preserved.
	for _, rawLine := range bytes.Split(out, []byte("\n")) {
		line := string(rawLine)
		key, val, ok := strings.Cut(line, " ")
		if !ok || strings.TrimSpace(key) == "" {
			return nil, nil, fmt.Errorf("unexpected ssh -G output line %q", line)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "identityfile" {
			identityFiles = append(identityFiles, val)
			continue
		}
		// ProxyCommand is compared byte for byte with the generated command.
		if key != "proxycommand" {
			val = strings.TrimSpace(val)
		}
		single[key] = val
	}
	return single, identityFiles, nil
}

// validateGuardedSSH invokes `ssh -G` with the exact SSH arguments that will
// be executed and verifies the final resolved OpenSSH configuration cannot
// fall back to another agent, a disk private key, ControlMaster, password,
// keyboard-interactive, GSSAPI, ProxyJump, ProxyCommand, PKCS11, or forking.
func validateGuardedSSH(ctx context.Context, sshArgs []string, expectedAgentSock string) error {
	return validateGuardedSSHWithForward(ctx, sshArgs, expectedAgentSock, "")
}

func validateCallbackSSH(ctx context.Context, sshArgs []string, expectedAgentSock string) error {
	return validateGuardedSSHWithForward(ctx, sshArgs, expectedAgentSock, expectedAgentSock)
}

func validateCommonSSHRestrictions(prefix string, single map[string]string, expectedProxyCommand string) error {
	if !isSSHFalse(single["controlmaster"]) {
		return fmt.Errorf("%sresolved ControlMaster %q is not disabled", prefix, single["controlmaster"])
	}
	if cp, hasCP := single["controlpath"]; hasCP {
		return fmt.Errorf("%sresolved ControlPath %q is not disabled (refusing multiplexing escape)", prefix, cp)
	}
	if !isSSHFalse(single["controlpersist"]) {
		return fmt.Errorf("%sresolved ControlPersist %q is not disabled", prefix, single["controlpersist"])
	}
	if !isSSHTrue(single["batchmode"]) {
		return fmt.Errorf("%sresolved BatchMode %q is not enabled", prefix, single["batchmode"])
	}
	if pj, present := single["proxyjump"]; present && (expectedProxyCommand != "" || !strings.EqualFold(pj, "none")) {
		return fmt.Errorf("%sresolved native ProxyJump %q is not disabled", prefix, pj)
	}
	if pc := single["proxycommand"]; expectedProxyCommand != "" {
		if pc != expectedProxyCommand || !isSSHFalse(single["proxyusefdpass"]) {
			return fmt.Errorf("%sresolved proxy does not match the guarded ProxyCommand with ProxyUseFdpass disabled", prefix)
		}
	} else if pc != "" && !strings.EqualFold(pc, "none") {
		return fmt.Errorf("%sresolved ProxyCommand %q is not disabled", prefix, pc)
	}
	if pk := single["pkcs11provider"]; pk != "" && strings.ToLower(pk) != "none" {
		return fmt.Errorf("%sresolved PKCS11Provider %q is not disabled", prefix, pk)
	}
	if !isSSHFalse(single["forkafterauthentication"]) {
		return fmt.Errorf("%sresolved ForkAfterAuthentication %q is not disabled", prefix, single["forkafterauthentication"])
	}
	return nil
}

func validateGuardedSSHWithForward(ctx context.Context, sshArgs []string, expectedAgentSock, expectedForwardAgent string) error {
	if expectedAgentSock == "" {
		return errors.New("expected agent socket is empty")
	}
	env := append(stripEnvKeys(os.Environ(), "SSH_AUTH_SOCK"), "SSH_AUTH_SOCK="+expectedAgentSock)
	single, identityFiles, err := parseSSHConfigG(ctx, sshArgs, env)
	if err != nil {
		return err
	}
	return validateGuardedSSHConfig(ctx, single, identityFiles, expectedAgentSock, expectedForwardAgent, "")
}

func validateGuardedSSHConfig(ctx context.Context, single map[string]string, identityFiles []string, expectedAgentSock, expectedForwardAgent, expectedProxyCommand string) error {
	if got := single["identityagent"]; got != expectedAgentSock {
		return fmt.Errorf("resolved IdentityAgent %q does not match expected task agent %q", got, expectedAgentSock)
	}
	if expectedForwardAgent != "" {
		if got := single["forwardagent"]; got != expectedForwardAgent {
			return fmt.Errorf("resolved ForwardAgent %q does not match expected approver agent %q", got, expectedForwardAgent)
		}
	}
	if err := validateCommonSSHRestrictions("", single, expectedProxyCommand); err != nil {
		return err
	}
	if strings.ToLower(single["preferredauthentications"]) != "publickey" {
		return fmt.Errorf("resolved PreferredAuthentications %q must be publickey", single["preferredauthentications"])
	}
	if !isSSHFalse(single["passwordauthentication"]) {
		return fmt.Errorf("resolved PasswordAuthentication %q is not disabled", single["passwordauthentication"])
	}
	if !isSSHFalse(single["kbdinteractiveauthentication"]) {
		return fmt.Errorf("resolved KbdInteractiveAuthentication %q is not disabled", single["kbdinteractiveauthentication"])
	}
	if !isSSHFalse(single["gssapiauthentication"]) {
		return fmt.Errorf("resolved GSSAPIAuthentication %q is not disabled", single["gssapiauthentication"])
	}
	if !isSSHTrue(single["pubkeyauthentication"]) {
		return fmt.Errorf("resolved PubkeyAuthentication %q is not enabled", single["pubkeyauthentication"])
	}
	if len(identityFiles) == 0 {
		return errors.New("unsafe resolved IdentityFile list: empty")
	}
	for _, entry := range identityFiles {
		if entry == "none" {
			continue
		}
		if err := verifyPublicKeyOnlyIdentityFile(ctx, entry); err != nil {
			return fmt.Errorf("unsafe resolved IdentityFile %q: %w", entry, err)
		}
	}
	return nil
}

func validateIdentityPathChars(p string) error {
	if p == "" || strings.TrimSpace(p) != p {
		return errors.New("must not be empty or have leading/trailing whitespace")
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return errors.New("must not contain control characters")
		}
	}
	if strings.ContainsAny(p, "%$") {
		return errors.New("must not contain token or variable expansions")
	}
	if hasDotDotComponent(p) {
		return errors.New("must not contain '..' path components")
	}
	return nil
}

func verifyPublicKeyOnlyIdentityFile(ctx context.Context, rawPath string) error {
	return verifyPublicKeyOnlyIdentityFileWithHome(ctx, rawPath, "")
}

func verifyPublicKeyOnlyIdentityFileWithHome(ctx context.Context, rawPath, homeDir string) error {
	if err := validateIdentityPathChars(rawPath); err != nil {
		return err
	}
	if !strings.HasSuffix(rawPath, ".pub") {
		return errors.New("must be a .pub public key file")
	}

	p := rawPath
	if strings.HasPrefix(p, "~/") {
		if homeDir == "" {
			u, err := user.Current()
			if err != nil || u.HomeDir == "" {
				return fmt.Errorf("resolve home directory: %v", err)
			}
			homeDir = u.HomeDir
		}
		p = strings.TrimRight(homeDir, "/") + "/" + p[2:]
		if err := validateIdentityPathChars(p); err != nil {
			return fmt.Errorf("expanded path %w", err)
		}
	}
	if !filepath.IsAbs(p) {
		return errors.New("must resolve to an absolute path")
	}

	fiLink, err := os.Lstat(p)
	if err != nil {
		return fmt.Errorf("stat public key file: %w", err)
	}
	if fiLink.Mode()&os.ModeSymlink != 0 || !fiLink.Mode().IsRegular() {
		return errors.New("must be a regular non-symlink file")
	}

	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open public key file: %w", err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("fstat public key file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return errors.New("must be a regular file")
	}
	if fi.Size() <= 0 || fi.Size() > maxIdentityPubFileSize {
		return fmt.Errorf("size %d out of allowed range (1..%d)", fi.Size(), maxIdentityPubFileSize)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxIdentityPubFileSize+1))
	if err != nil {
		return fmt.Errorf("read public key file: %w", err)
	}
	if len(data) == 0 || len(data) > maxIdentityPubFileSize {
		return fmt.Errorf("size %d out of allowed range (1..%d)", len(data), maxIdentityPubFileSize)
	}
	if bytes.Contains(data, []byte("PRIVATE KEY")) {
		return errors.New("contains PRIVATE KEY material")
	}

	var pubLines []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		for i := 0; i < len(line); i++ {
			if (line[i] < 0x20 && line[i] != '\t') || line[i] == 0x7f {
				return errors.New("contains control characters")
			}
		}
		trimmed := strings.Trim(line, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.FieldsFunc(trimmed, func(r rune) bool { return r == ' ' || r == '\t' })
		if len(fields) < 2 || !hasAllowedPubKeyPrefix(fields[0]) {
			return errors.New("contains non-public-key content")
		}
		pubLines = append(pubLines, fields[0]+" "+fields[1])
	}
	if len(pubLines) == 0 {
		return errors.New("contains no OpenSSH public keys")
	}

	cmd := exec.CommandContext(ctx, "ssh-keygen", "-l", "-f", "-")
	cmd.Stdin = strings.NewReader(strings.Join(pubLines, "\n") + "\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("invalid OpenSSH public key: %s", sanitizeCommandError(err, stderr.String()))
	}
	validCount := 0
	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.TrimSpace(line) != "" {
			validCount++
		}
	}
	if validCount != len(pubLines) {
		return fmt.Errorf("contains %d valid OpenSSH public keys out of %d key lines", validCount, len(pubLines))
	}
	return nil
}

func hasDotDotComponent(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func hasAllowedPubKeyPrefix(keyType string) bool {
	for _, prefix := range allowedPubKeyPrefixes {
		if strings.HasPrefix(keyType, prefix) {
			return true
		}
	}
	return false
}

// validateTriggerSSH preflights the executor->approver trigger ssh invocation
// so it cannot use a local agent, forward an agent, reuse ControlMaster, or
// spawn an unguarded ProxyJump / ProxyCommand / PKCS11 subprocess.
func validateTriggerSSH(ctx context.Context, sshArgs []string) error {
	env := stripEnvKeys(os.Environ(), "SSH_AUTH_SOCK")
	single, _, err := parseSSHConfigG(ctx, sshArgs, env)
	if err != nil {
		return err
	}
	if strings.ToLower(single["identityagent"]) != "none" {
		return fmt.Errorf("trigger resolved IdentityAgent %q must be none", single["identityagent"])
	}
	if fa := strings.ToLower(single["forwardagent"]); fa != "" && fa != "no" && fa != "false" && fa != "none" {
		return fmt.Errorf("trigger resolved ForwardAgent %q must be disabled", single["forwardagent"])
	}
	return validateCommonSSHRestrictions("trigger ", single, "")
}

func isSSHTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "true":
		return true
	default:
		return false
	}
}

func isSSHFalse(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "no", "false":
		return true
	default:
		return false
	}
}
