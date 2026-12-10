package approval

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestBusinessSSHArguments(t *testing.T) {
	for _, tc := range []struct {
		name        string
		args        []string
		wantActual  []string
		wantConfig  string
		useFallback bool
	}{
		{"split options", []string{"-F", "custom", "-J", "jump", "target"}, []string{"-F", "custom", "target"}, "custom", false},
		{"clustered and post-destination", []string{"-vFcustom", "target", "-qJjump", "true"}, []string{"-vFcustom", "target", "-q", "true"}, "custom", false},
		{"last config", []string{"-Ffirst", "target", "-F", "last"}, []string{"-Ffirst", "target", "-F", "last"}, "last", false},
		{"option consumes attached data", []string{"-o", "-Ffake", "target"}, []string{"-o", "-Ffake", "target"}, "fallback", true},
		{"separator before destination", []string{"--", "target", "-J", "-Ffake"}, []string{"--", "target", "-J", "-Ffake"}, "fallback", true},
		{"separator after destination", []string{"target", "--", "-J", "-Ffake"}, []string{"target", "--", "-J", "-Ffake"}, "fallback", true},
		{"remote command arguments", []string{"target", "echo\none", "-J", "-Ffake"}, []string{"target", "echo\none", "-J", "-Ffake"}, "fallback", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			discovery, actual, hopConfig, err := businessSSHArgs(tc.args, "fallback")
			if err != nil {
				t.Fatal(err)
			}
			wantConfig := []string{"-F", tc.wantConfig}
			wantDiscovery, wantActual := tc.args, tc.wantActual
			if tc.useFallback {
				wantDiscovery = append(append([]string{}, wantConfig...), wantDiscovery...)
				wantActual = append(append([]string{}, wantConfig...), wantActual...)
			}
			if !reflect.DeepEqual(discovery, wantDiscovery) || !reflect.DeepEqual(actual, wantActual) || !reflect.DeepEqual(hopConfig, wantConfig) {
				t.Fatalf("got discovery %q, execution %q, hop config %q; want %q, %q, %q", discovery, actual, hopConfig, wantDiscovery, wantActual, wantConfig)
			}
		})
	}
}

func TestPrepareBusinessSSH(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	scriptParent := filepath.Join(root, "proxy's % directory")
	if err := os.Mkdir(scriptParent, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", scriptParent)
	config := filepath.Join(root, "ssh-config")
	if err := os.WriteFile(config, []byte(`Host app
  HostName app.example.invalid
  Port 1111
  ProxyJump hop
  ProxyUseFdpass yes
Host hop
  HostName hop.example.invalid
  User configured-user
  Port 2222
  ForwardAgent yes
  LocalForward 1000 localhost:1001
  ProxyUseFdpass yes
  PermitLocalCommand yes
  RequestTTY force
  LocalCommand false
Host nested
  ProxyJump hop
Host hidden-jump
  HostName hidden-jump.example.invalid
  CanonicalizeHostname yes
  CanonicalizeFallbackLocal no
Host nested-command blocked
  ProxyCommand /usr/bin/false
Host bad-destination
  HostName "host;false"
  ProxyJump hop
Host bad-identity
  IdentityFile /nonexistent/private
  ProxyJump hop
`), 0o600); err != nil {
		t.Fatal(err)
	}
	const agent = "/no-such-task/a.sock"
	for _, tc := range []struct {
		name      string
		args      []string
		hopCount  int
		wantInHop []string
		wantError string
	}{
		{name: "effective config", args: []string{"app"}, hopCount: 1, wantInHop: []string{"'-W' 'app.example.invalid:1111'", "'--' 'hop'"}},
		{name: "explicit override", args: []string{"-vJoverride@other:3333", "app"}, hopCount: 1, wantInHop: []string{"'-l' 'override'", "'-p' '3333'", "'--' 'other'"}},
		{name: "comma chain", args: []string{"app", "-oProxyJump=hop,nested"}, hopCount: 2, wantInHop: []string{"'-W' 'nested:22'", "'--' 'hop'"}},
		{name: "later hop canonicalizes only when direct", args: []string{"-Jhop,hidden-jump", "app"}, hopCount: 2, wantInHop: []string{"'-W' 'hidden-jump.example.invalid:22'", "'--' 'hop'"}},
		{name: "IPv6 jump", args: []string{"-J", "operator@[2001:db8::1]:2200", "app"}, hopCount: 1, wantInHop: []string{"'-p' '2200'", "'--' '2001:db8::1'"}},
		{name: "explicit off", args: []string{"app", "-Jnone"}},
		{name: "o ProxyCommand none", args: []string{"-o", "ProxyCommand=none", "app"}},
		{name: "remote flags stay remote", args: []string{"-F", "/dev/null", "app", "echo\ntrue", "-Jmany", "-Fother"}},
		{name: "separator disables options", args: []string{"-F/dev/null", "--", "app", "-Jmany", "-Fother"}},
		{name: "override fallback config", args: []string{"app", "-vF/dev/null", "true"}},
		{name: "configured arbitrary command", args: []string{"blocked"}, wantError: "effective ProxyCommand"},
		{name: "explicit arbitrary command", args: []string{"-oProxyCommand=/usr/bin/false", "app"}, wantError: "effective ProxyCommand"},
		{name: "nested route", args: []string{"-J", "nested", "app"}, wantError: "nested ProxyJump"},
		{name: "nested command", args: []string{"-Jhop,nested-command", "app"}, wantError: "effective ProxyCommand"},
		{name: "empty hop", args: []string{"-Jhop,,other", "app"}, wantError: "Invalid -J"},
		{name: "hop token", args: []string{"-Jhop%h", "app"}, wantError: "ProxyJump host"},
		{name: "hop none in chain", args: []string{"-Jnone,hop", "app"}, wantError: "ProxyJump host"},
		{name: "bad resolved hostname", args: []string{"bad-destination"}, wantError: "HostName"},
		{name: "bad target identity after script creation", args: []string{"bad-identity"}, hopCount: 1, wantError: "IdentityFile"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var scripts sshJumpScripts
			defer scripts.remove()
			actual, err := prepareBusinessSSH(ctx, sshPath, agent, config, tc.args, os.Environ(), &scripts)
			if tc.wantError == "" {
				if err != nil {
					t.Fatal(err)
				}
				if tc.hopCount > 0 && !strings.Contains(strings.Join(actual, " "), "ProxyCommand=/bin/sh ") {
					t.Fatalf("execution args lack guarded ProxyCommand: %q", actual)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("want error containing %q, got %v", tc.wantError, err)
			}
			if tc.hopCount == 0 {
				if scripts.dir != "" {
					t.Fatalf("unexpected scripts directory %q", scripts.dir)
				}
				return
			}
			files, err := os.ReadDir(scripts.dir)
			if err != nil || len(files) != tc.hopCount {
				t.Fatalf("expected %d scripts, got %v, err=%v", tc.hopCount, files, err)
			}
			script, err := os.ReadFile(filepath.Join(scripts.dir, "0"))
			if err != nil {
				t.Fatal(err)
			}
			for _, option := range append(tc.wantInHop, "'IdentityAgent="+agent+"'", "'ForwardAgent=no'", "'ClearAllForwardings=yes'") {
				if !bytes.Contains(script, []byte(option)) {
					t.Errorf("hop script missing %q: %q", option, script)
				}
			}
		})
	}

	t.Run("Git SSH variant probe and cleanup", func(t *testing.T) {
		var out, stderr bytes.Buffer
		state := &TaskState{AgentSock: agent, SSHConfig: config}
		run := func(args ...string) (int, error) {
			return runGuardedSSH(context.Background(), state, "", args, nil, &out, &stderr)
		}
		if code, err := run("-G", "-o", "SendEnv=GIT_PROTOCOL", "app"); code != 0 || err != nil {
			t.Fatalf("Git variant probe: code=%d err=%v stderr=%s", code, err, &stderr)
		}
		if !strings.Contains(out.String(), "proxycommand /bin/sh ") || strings.Contains(out.String(), "\nproxyjump ") {
			t.Fatalf("unexpected route in Git variant probe: %s", &out)
		}
		if code, err := run("-G", "bad-identity"); code == 0 || err == nil {
			t.Fatalf("invalid identity probe: code=%d err=%v", code, err)
		}
		if dirs, err := os.ReadDir(scriptParent); err != nil || len(dirs) != 0 {
			t.Fatalf("generated scripts were not cleaned up: %v, err=%v", dirs, err)
		}
	})
}

func TestBusinessSSHProxyScriptExecution(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "proxy's % directory")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", root)
	marker := filepath.Join(root, "executed arguments")
	t.Setenv("SSH_APPROVAL_TEST_MARKER", marker)
	fixture := filepath.Join(root, "ssh fixture")
	if err := os.WriteFile(fixture, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$SSH_APPROVAL_TEST_MARKER\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	runner := filepath.Join(root, "runner fixture")
	if err := os.WriteFile(runner, []byte("#!/bin/sh\n[ \"$1\" = ssh-jump ] || exit 1\nshift 2\nexec \"$@\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	var scripts sshJumpScripts
	defer scripts.remove()
	want := []string{"-W", "next.example.invalid:2222", "-F", "config's % path", "--", "jump"}
	proxyCommand, err := scripts.write(runner, fixture, want, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The fixture exits before the handshake. Only local shell execution is
	// needed to verify OpenSSH's own ProxyCommand expansion and argv quoting.
	cmd := exec.Command(sshPath, "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "ProxyCommand="+proxyCommand, "target")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatal("expected the fixture to close the connection before the handshake")
	}
	got, err := os.ReadFile(marker)
	if err != nil || string(got) != strings.Join(want, "\n")+"\n" {
		t.Fatalf("proxy command argv=%q err=%v, want %q; ssh output=%s", got, err, want, out)
	}
}

func TestBusinessSSHMatchExecShell(t *testing.T) {
	root := t.TempDir()
	shell := filepath.Join(root, "exec-rejecting-shell")
	if err := os.WriteFile(shell, []byte("#!/bin/sh\nexit 91\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHELL", shell)
	config := filepath.Join(root, "config")
	if err := os.WriteFile(config, []byte(`Match originalhost target exec "true"
  User posix-user
Host target
  User caller-user
`), 0o600); err != nil {
		t.Fatal(err)
	}
	state := &TaskState{AgentSock: "/no-such-task/a.sock", SSHConfig: config}
	for _, tc := range []struct {
		name string
		args []string
		user string
	}{
		{"direct", []string{"-G", "target"}, "caller-user"},
		{"routed", []string{"-G", "-Jjump", "target"}, "posix-user"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code, err := runGuardedSSH(context.Background(), state, "", tc.args, nil, &stdout, &stderr)
			if code != 0 || err != nil || !strings.Contains(stdout.String(), "\nuser "+tc.user+"\n") {
				t.Fatalf("want resolved user %q, code=%d err=%v\nstdout=%s\nstderr=%s", tc.user, code, err, &stdout, &stderr)
			}
		})
	}
}
