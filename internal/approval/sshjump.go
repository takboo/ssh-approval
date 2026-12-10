package approval

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var sshJumpName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

func posixSSHEnv(env []string) []string {
	return append(stripEnvKeys(env, "SHELL"), "SHELL=/bin/sh")
}

type sshJumpHop struct {
	host string
	user string
	port string
}

// businessSSHArgs preserves OpenSSH's option precedence for discovery. For
// execution, native -J must be removed before injecting a guarded proxy.
func businessSSHArgs(args []string, fallbackConfig string) (discovery, execution, hopConfig []string, err error) {
	var configSelected bool
	var endOfJump int
	err = scanSSHArgs(args, func(i, j, next int, value string) {
		switch args[i][j] {
		case 'F':
			hopConfig = []string{"-F", value}
			configSelected = true
		case 'J':
			execution = append(execution, args[endOfJump:i]...)
			if j > 1 {
				execution = append(execution, args[i][:j])
			}
			endOfJump = next
		}
	})
	if err != nil {
		return nil, nil, nil, err
	}
	execution = append(execution, args[endOfJump:]...)
	discovery = args
	if !configSelected && fallbackConfig != "" {
		hopConfig = []string{"-F", fallbackConfig}
		discovery = append(append([]string{}, hopConfig...), discovery...)
		execution = append(append([]string{}, hopConfig...), execution...)
	}
	return discovery, execution, hopConfig, nil
}

func prepareBusinessSSH(ctx context.Context, sshPath, agentSock, fallbackConfig string, args, env []string, scripts *sshJumpScripts) ([]string, error) {
	discovery, execution, hopConfig, err := businessSSHArgs(args, fallbackConfig)
	if err != nil {
		return nil, err
	}
	target, _, err := readSSHConfig(ctx, sshPath, append(sshAuthenticationOptions(agentSock), discovery...), env)
	if err != nil {
		return nil, err
	}
	route, err := effectiveSSHJump(target)
	if err != nil {
		return nil, err
	}
	if route == "" {
		actual := append(antiFallbackSSHOptions(agentSock), execution...)
		return actual, preflightBusinessSSH(ctx, sshPath, agentSock, "", "", actual, env, false)
	}
	// Match exec and ProxyCommand both use SHELL. Rediscover a routed
	// invocation in the same environment that will execute it.
	env = posixSSHEnv(env)
	target, _, err = readSSHConfig(ctx, sshPath, append(sshAuthenticationOptions(agentSock), discovery...), env)
	if err != nil {
		return nil, err
	}
	pinnedRoute, err := effectiveSSHJump(target)
	if err != nil {
		return nil, err
	}
	if pinnedRoute != route {
		return nil, fmt.Errorf("effective ProxyJump changed from %q to %q with SHELL=/bin/sh", route, pinnedRoute)
	}

	targetEndpoint, err := sshForwardEndpoint(target)
	if err != nil {
		return nil, fmt.Errorf("ProxyJump target: %w", err)
	}
	commands := strings.Split(route, ",")
	// Resolve each endpoint before constructing a -W argument for its predecessor.
	hops := make([]sshJumpPlan, len(commands))
	next := targetEndpoint
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := parseSSHJumpHop(commands[i])
		if err != nil {
			return nil, err
		}
		hopArgs := append(sshJumpOptions(), hopConfig...)
		hopArgs = append(hopArgs, "-W", next)
		if hop.user != "" {
			hopArgs = append(hopArgs, "-l", hop.user)
		}
		if hop.port != "" {
			hopArgs = append(hopArgs, "-p", hop.port)
		}
		hopArgs = append(hopArgs, "--", hop.host)
		resolved, nested, err := discoverSSHJumpHop(ctx, sshPath, agentSock, hopArgs, env, i > 0)
		if err != nil {
			return nil, fmt.Errorf("ProxyJump hop %q: %w", hop.host, err)
		}
		if i == 0 && nested != "" {
			return nil, fmt.Errorf("ProxyJump hop %q has a nested ProxyJump; list all hops in one comma-separated route", hop.host)
		}
		next, err = sshForwardEndpoint(resolved)
		if err != nil {
			return nil, fmt.Errorf("ProxyJump hop %q: %w", hop.host, err)
		}
		hops[i] = sshJumpPlan{host: hop.host, endpoint: next, args: hopArgs}
	}

	runner, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve executable for guarded ProxyJump: %w", err)
	}
	var proxyCommand string
	for i, hop := range hops {
		actual := append(businessSSHOptions(agentSock, proxyCommand), hop.args...)
		if err := preflightBusinessSSH(ctx, sshPath, agentSock, proxyCommand, hop.endpoint, actual, env, true); err != nil {
			return nil, fmt.Errorf("ProxyJump hop %q: %w", hop.host, err)
		}
		proxyCommand, err = scripts.write(runner, sshPath, actual, i)
		if err != nil {
			return nil, err
		}
	}
	actual := append(businessSSHOptions(agentSock, proxyCommand), execution...)
	return actual, preflightBusinessSSH(ctx, sshPath, agentSock, proxyCommand, targetEndpoint, actual, env, false)
}

func discoverSSHJumpHop(ctx context.Context, sshPath, agentSock string, args, env []string, proxied bool) (map[string]string, string, error) {
	auth := sshAuthenticationOptions(agentSock)
	if !proxied {
		resolved, _, err := readSSHConfig(ctx, sshPath, append(auth, args...), env)
		if err != nil {
			return nil, "", err
		}
		route, err := effectiveSSHJump(resolved)
		return resolved, route, err
	}

	// A predecessor resolves this endpoint. An active placeholder proxy keeps
	// OpenSSH's proxied canonicalization rules during the configuration dump.
	resolved, _, err := readSSHConfig(ctx, sshPath, append(businessSSHOptions(agentSock, "/usr/bin/false"), args...), env)
	if err != nil {
		return nil, "", err
	}
	// Inspect user proxy settings with the placeholder absent. In this
	// policy-only probe, suppress canonicalization that requires a direct
	// connection; an explicit "always" remains effective with a proxy.
	if resolved["canonicalizehostname"] != "always" {
		auth = append(auth, "-o", "CanonicalizeHostname=no")
	}
	policy, _, err := readSSHConfig(ctx, sshPath, append(auth, args...), env)
	if err != nil {
		return nil, "", err
	}
	_, err = effectiveSSHJump(policy)
	return resolved, "", err
}

type sshJumpPlan struct {
	host     string
	endpoint string
	args     []string
}

func businessSSHOptions(agentSock, proxyCommand string) []string {
	if proxyCommand == "" {
		return antiFallbackSSHOptions(agentSock)
	}
	return append(sshAuthenticationOptions(agentSock), "-o", "ProxyCommand="+proxyCommand, "-o", "ProxyUseFdpass=no")
}

func sshJumpOptions() []string {
	return []string{
		"-o", "ForwardAgent=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "PermitLocalCommand=no",
		"-o", "ProxyUseFdpass=no",
		"-o", "SessionType=none",
		"-o", "RequestTTY=no",
	}
}

func preflightBusinessSSH(ctx context.Context, sshPath, agentSock, proxyCommand, endpoint string, args, env []string, hop bool) error {
	resolved, identities, err := readSSHConfig(ctx, sshPath, args, env)
	if err != nil {
		return err
	}
	if err := validateGuardedSSHConfig(ctx, resolved, identities, agentSock, "", proxyCommand); err != nil {
		return err
	}
	if endpoint != "" {
		actual, err := sshForwardEndpoint(resolved)
		if err != nil {
			return err
		}
		if actual != endpoint {
			return fmt.Errorf("SSH endpoint changed from %q to %q during ProxyJump preflight", endpoint, actual)
		}
	}
	if hop && (!isSSHFalse(resolved["forwardagent"]) || !isSSHFalse(resolved["permitlocalcommand"]) ||
		!isSSHFalse(resolved["proxyusefdpass"]) || !isSSHTrue(resolved["clearallforwardings"]) ||
		!isSSHFalse(resolved["requesttty"]) || resolved["sessiontype"] != "none") {
		return fmt.Errorf("resolved jump must disable agent forwarding, local commands, descriptor passing, configured forwards and interactive sessions")
	}
	return nil
}

func effectiveSSHJump(config map[string]string) (string, error) {
	if pc, present := config["proxycommand"]; present && !strings.EqualFold(pc, "none") {
		return "", fmt.Errorf("effective ProxyCommand is unsupported; configure ProxyJump for guarded SSH")
	}
	route := config["proxyjump"]
	if strings.EqualFold(route, "none") {
		return "", nil
	}
	return route, nil
}

func parseSSHJumpHop(value string) (sshJumpHop, error) {
	var hop sshJumpHop
	address := strings.TrimPrefix(value, "ssh://")
	if user, host, ok := strings.Cut(address, "@"); ok {
		hop.user, address = user, host
		if !sshJumpName.MatchString(user) {
			return hop, fmt.Errorf("unsupported ProxyJump user in %q", value)
		}
	}
	if host, port, err := net.SplitHostPort(address); err == nil {
		hop.host, hop.port = host, port
		if !validSSHPort(port) {
			return hop, fmt.Errorf("invalid or unsupported ProxyJump port in %q", value)
		}
	} else if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
		hop.host = address[1 : len(address)-1]
	} else {
		hop.host = address
		if strings.Contains(address, ":") {
			return hop, fmt.Errorf("unsupported ProxyJump host in %q; bracket IPv6 addresses", value)
		}
	}
	if !validSSHJumpHost(hop.host) || strings.EqualFold(hop.host, "none") {
		return hop, fmt.Errorf("invalid or unsupported ProxyJump host in %q", value)
	}
	return hop, nil
}

func sshForwardEndpoint(config map[string]string) (string, error) {
	host, port := config["hostname"], config["port"]
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if !validSSHJumpHost(host) || !validSSHPort(port) {
		return "", fmt.Errorf("unsupported resolved HostName %q or Port %q", host, port)
	}
	return net.JoinHostPort(host, port), nil
}

func validSSHJumpHost(host string) bool {
	addr, err := netip.ParseAddr(host)
	return (err == nil && addr.Zone() == "") || sshJumpName.MatchString(host)
}

func validSSHPort(port string) bool {
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n != 0
}

type sshJumpScripts struct {
	dir   string
	lease sshRunLease
}

func (s *sshJumpScripts) write(runner, sshPath string, args []string, index int) (string, error) {
	if s.dir == "" {
		base, err := filepath.Abs(os.TempDir())
		if err != nil {
			return "", err
		}
		s.dir, err = os.MkdirTemp(base, "ssh-approval-jump-")
		if err != nil {
			return "", fmt.Errorf("create private ProxyJump directory: %w", err)
		}
		s.lease, err = newSSHRunLease()
		if err != nil {
			return "", err
		}
	}
	path := filepath.Join(s.dir, strconv.Itoa(index))
	var script strings.Builder
	script.WriteString("exec " + shellQuote(runner) + " ssh-jump " + shellQuote(s.lease.path) + " " + shellQuote(sshPath))
	for _, arg := range args {
		script.WriteByte(' ')
		script.WriteString(shellQuote(arg))
	}
	script.WriteByte('\n')
	if err := os.WriteFile(path, []byte(script.String()), 0o600); err != nil {
		return "", fmt.Errorf("write guarded ProxyJump command: %w", err)
	}
	// OpenSSH expands percent tokens before passing ProxyCommand to the shell.
	return "/bin/sh " + shellQuote(strings.ReplaceAll(path, "%", "%%")), nil
}

func (s *sshJumpScripts) remove() {
	s.lease.remove()
	if s.dir != "" {
		_ = os.RemoveAll(s.dir)
	}
}
