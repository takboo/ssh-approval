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
