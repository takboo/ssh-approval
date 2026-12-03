package approval

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func antiFallbackSSHOptions(agentSock string) []string {
	return []string{
		"-o", "IdentityAgent=" + agentSock,
		"-o", "IdentityFile=none",
		"-o", "IdentitiesOnly=no",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "ControlPersist=no",
		"-o", "BatchMode=yes",
		"-o", "PreferredAuthentications=publickey",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "GSSAPIAuthentication=no",
		"-o", "ProxyJump=none",
		"-o", "ProxyCommand=none",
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

func callerHasSSHConfigFlag(args []string) bool {
	for _, arg := range args {
		if arg == "--" || !strings.HasPrefix(arg, "-") || arg == "-" {
			return false
		}
		if arg == "-F" || strings.HasPrefix(arg, "-F") {
			return true
		}
	}
	return false
}

func parseSSHConfigG(ctx context.Context, sshArgs, env []string) (map[string]string, []string, error) {
	checkArgs := make([]string, 0, len(sshArgs)+1)
	checkArgs = append(checkArgs, "-G")
	checkArgs = append(checkArgs, sshArgs...)

	cmd := exec.CommandContext(ctx, "ssh", checkArgs...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, nil, fmt.Errorf("ssh -G preflight failed: %s", sanitizeCommandError(err, stderr.String()))
	}

	single := make(map[string]string)
	var identityFiles []string
	// Split strictly on '\n' so trailing '\r' inside IdentityFile is preserved.
	for _, rawLine := range bytes.Split(stdout.Bytes(), []byte("\n")) {
		line := string(rawLine)
		if strings.TrimSpace(line) == "" {
			continue
		}
		key, val, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "identityfile" {
			identityFiles = append(identityFiles, val)
			continue
		}
		single[key] = strings.TrimSpace(val)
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

func validateCommonSSHRestrictions(prefix string, single map[string]string) error {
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
	if pj := single["proxyjump"]; pj != "" && strings.ToLower(pj) != "none" {
		return fmt.Errorf("%sresolved ProxyJump %q is not disabled", prefix, pj)
	}
	if pc := single["proxycommand"]; pc != "" && strings.ToLower(pc) != "none" {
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

	if got := single["identityagent"]; got != expectedAgentSock {
		return fmt.Errorf("resolved IdentityAgent %q does not match expected task agent %q", got, expectedAgentSock)
	}
	if expectedForwardAgent != "" {
		if got := single["forwardagent"]; got != expectedForwardAgent {
			return fmt.Errorf("resolved ForwardAgent %q does not match expected approver agent %q", got, expectedForwardAgent)
		}
	}
	if err := validateCommonSSHRestrictions("", single); err != nil {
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
	if len(identityFiles) != 1 || identityFiles[0] != "none" {
		return fmt.Errorf("unsafe resolved IdentityFile entries %q: must be strictly 'none' for agent-only auth", identityFiles)
	}
	return nil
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
	return validateCommonSSHRestrictions("trigger ", single)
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
