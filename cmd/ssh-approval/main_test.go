package main

import (
	"strings"
	"testing"
)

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
