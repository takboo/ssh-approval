package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"ssh-approval/internal/approval"
)

var version = "dev"

const usage = `Usage: ssh-approval <command> [options]

Commands:
  open      Trigger approver callback and open a task-scoped agent session
  status    Inspect an open task's availability, metadata, and remaining TTL
  run       Run a command bound to an open task's forwarded SSH agent
  close     Close a task and clean up its forwarded session and state
  approve   Approver forced-command helper (validates trigger and calls back)
  receive   Executor callback helper (verifies token and holds forwarded agent)
  version   Print the version (also: --version)
  help      Show this help (also: -h, --help)
`

func run(args []string, stdout, stderr io.Writer) int {
	return runWithContext(context.Background(), args, os.Stdin, stdout, stderr)
}

func runWithContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, usage)
		return 0
	}
	if len(args) == 1 {
		switch args[0] {
		case "-h", "--help", "help":
			fmt.Fprint(stdout, usage)
			return 0
		case "--version", "version":
			fmt.Fprintln(stdout, "ssh-approval", version)
			return 0
		}
	}

	switch args[0] {
	case "open":
		return runOpen(ctx, args[1:], stdout, stderr)
	case "status":
		return runStatus(ctx, args[1:], stdout, stderr)
	case "run":
		return runExec(ctx, args[1:], stdin, stdout, stderr)
	case "close":
		return runClose(ctx, args[1:], stdout, stderr)
	case "approve":
		return runApprove(ctx, args[1:], stderr)
	case "receive":
		return runReceive(ctx, args[1:], stderr)
	case "ssh-exec":
		return runSSHExec(ctx, args[1:], stdin, stdout, stderr)
	case "ssh-jump":
		if len(args) < 4 {
			fmt.Fprintln(stderr, "ssh-jump: missing execution lease or SSH command")
			return 2
		}
		if err := approval.RunSSHJump(ctx, args[1], args[2], args[3:], stdin, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "ssh-jump: %v\n", err)
			return 1
		}
		return 0
	default:
		fmt.Fprintln(stderr, "Invalid arguments. Run ssh-approval --help for usage.")
		return 2
	}
}

func runOpen(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("open", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts approval.OpenOptions
	fs.StringVar(&opts.Via, "via", "", "approver SSH host alias")
	fs.StringVar(&opts.Host, "host", "", "target SSH host alias")
	fs.StringVar(&opts.SSHConfig, "ssh-config", "", "path to SSH config file")
	fs.StringVar(&opts.StateDir, "state-dir", "", "task state directory")
	fs.DurationVar(&opts.TTL, "ttl", approval.DefaultTTL, "hard task lifetime (<= 30m)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "open: unexpected positional arguments")
		return 2
	}
	ttlSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "ttl" {
			ttlSet = true
		}
	})
	if ttlSet {
		if err := approval.ValidateTTL(opts.TTL); err != nil {
			fmt.Fprintf(stderr, "open: %v\n", err)
			return 1
		}
	}
	taskID, err := approval.Open(ctx, opts)
	if err != nil {
		fmt.Fprintf(stderr, "open: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, taskID)
	return 0
}

func runStatus(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var opts approval.StatusOptions
	var jsonOut bool
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--state-dir":
			if i+1 >= len(args) || args[i+1] == "" {
				fmt.Fprintln(stderr, "status: --state-dir requires a value")
				return 2
			}
			i++
			opts.StateDir = args[i]
		case strings.HasPrefix(arg, "--state-dir="):
			val := strings.TrimPrefix(arg, "--state-dir=")
			if val == "" {
				fmt.Fprintln(stderr, "status: --state-dir requires a value")
				return 2
			}
			opts.StateDir = val
		case arg == "--json":
			jsonOut = true
		case len(arg) > 0 && arg[0] == '-':
			fmt.Fprintf(stderr, "status: unknown flag %q\n", arg)
			return 2
		default:
			positional = append(positional, arg)
		}
	}
	if len(positional) != 1 {
		fmt.Fprintln(stderr, "status: usage: ssh-approval status <taskID> [--state-dir <path>] [--json]")
		return 2
	}
	opts.TaskID = positional[0]

	st, err := approval.Status(ctx, opts)
	if err != nil {
		fmt.Fprintf(stderr, "status: %v\n", err)
		return 1
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(st); err != nil {
			fmt.Fprintln(stderr, "status: write output failed")
			return 1
		}
	} else {
		var b strings.Builder
		fmt.Fprintf(&b, "task_id: %s\n", sanitizePlainField(st.TaskID))
		fmt.Fprintf(&b, "via: %s\n", sanitizePlainField(st.Via))
		fmt.Fprintf(&b, "host: %s\n", sanitizePlainField(st.Host))
		fmt.Fprintf(&b, "state: %s\n", sanitizePlainField(st.State))
		fmt.Fprintf(&b, "available: %t\n", st.Available)
		fmt.Fprintf(&b, "remaining: %s\n", sanitizePlainField(st.Remaining))
		fmt.Fprintf(&b, "expires_at: %s\n", st.ExpiresAt.UTC().Format(time.RFC3339))
		if !st.Available {
			fmt.Fprintf(&b, "reason: %s\n", sanitizePlainField(st.Reason))
		}
		if _, err := io.WriteString(stdout, b.String()); err != nil {
			fmt.Fprintln(stderr, "status: write output failed")
			return 1
		}
	}
	if !st.Available {
		return 1
	}
	return 0
}

func sanitizePlainField(s string) string {
	if !strings.ContainsFunc(s, unicode.IsControl) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s {
		if unicode.IsControl(r) {
			switch r {
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				b.WriteString(`\r`)
			case '\t':
				b.WriteString(`\t`)
			default:
				fmt.Fprintf(&b, `\x%02x`, r)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func runExec(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	sep := slices.Index(args, "--")
	if sep < 0 || sep+1 >= len(args) {
		fmt.Fprintln(stderr, "run: usage: ssh-approval run <taskID> [--state-dir <path>] [--ssh-config <path>] -- <program> [args...]")
		return 2
	}
	before := args[:sep]
	cmdPart := args[sep+1:]

	var opts approval.RunOptions
	var positional []string
	for i := 0; i < len(before); i++ {
		arg := before[i]
		switch {
		case arg == "--state-dir":
			if i+1 >= len(before) {
				fmt.Fprintln(stderr, "run: --state-dir requires a value")
				return 2
			}
			i++
			opts.StateDir = before[i]
		case strings.HasPrefix(arg, "--state-dir="):
			opts.StateDir = strings.TrimPrefix(arg, "--state-dir=")
		case arg == "--ssh-config":
			if i+1 >= len(before) {
				fmt.Fprintln(stderr, "run: --ssh-config requires a value")
				return 2
			}
			i++
			opts.SSHConfig = before[i]
		case strings.HasPrefix(arg, "--ssh-config="):
			opts.SSHConfig = strings.TrimPrefix(arg, "--ssh-config=")
		case len(arg) > 0 && arg[0] == '-':
			fmt.Fprintf(stderr, "run: unknown flag %q\n", arg)
			return 2
		default:
			positional = append(positional, arg)
		}
	}
	if len(positional) != 1 {
		fmt.Fprintln(stderr, "run: exactly one <taskID> is required before --")
		return 2
	}
	opts.TaskID = positional[0]
	opts.Program = cmdPart[0]
	opts.Args = cmdPart[1:]
	opts.Stdin = stdin
	opts.Stdout = stdout
	opts.Stderr = stderr

	code, err := approval.Run(ctx, opts)
	if err != nil {
		fmt.Fprintf(stderr, "run: %v\n", err)
	}
	return code
}

func runSSHExec(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	sep := slices.Index(args, "--")
	if sep < 0 || sep+1 >= len(args) {
		fmt.Fprintln(stderr, "ssh-exec: missing ssh arguments after --")
		return 2
	}
	before := args[:sep]
	sshPart := args[sep+1:]

	fs := flag.NewFlagSet("ssh-exec", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts approval.SSHExecOptions
	fs.StringVar(&opts.TaskID, "task", "", "active task ID")
	fs.StringVar(&opts.StateDir, "state-dir", "", "task state directory")
	fs.StringVar(&opts.SSHConfig, "ssh-config", "", "path to SSH config file")
	fs.StringVar(&opts.RunLease, "run-lease", "", "owning execution socket")
	if err := fs.Parse(before); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "ssh-exec: unexpected positional arguments")
		return 2
	}
	opts.Args = sshPart
	opts.Stdin = stdin
	opts.Stdout = stdout
	opts.Stderr = stderr

	code, err := approval.SSHExec(ctx, opts)
	if err != nil {
		fmt.Fprintf(stderr, "ssh-exec: %v\n", err)
	}
	return code
}

func runClose(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var opts approval.CloseOptions
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--state-dir":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "close: --state-dir requires a value")
				return 2
			}
			i++
			opts.StateDir = args[i]
		case strings.HasPrefix(arg, "--state-dir="):
			opts.StateDir = strings.TrimPrefix(arg, "--state-dir=")
		case len(arg) > 0 && arg[0] == '-':
			fmt.Fprintf(stderr, "close: unknown flag %q\n", arg)
			return 2
		default:
			positional = append(positional, arg)
		}
	}
	if len(positional) != 1 {
		fmt.Fprintln(stderr, "close: usage: ssh-approval close <taskID> [--state-dir <path>]")
		return 2
	}
	opts.TaskID = positional[0]

	res, err := approval.Close(ctx, opts)
	if err != nil {
		fmt.Fprintf(stderr, "close: %v\n", err)
		return 1
	}
	if res.AlreadyAbsent {
		fmt.Fprintf(stdout, "task %s is already closed or does not exist\n", opts.TaskID)
	}
	return 0
}

func runApprove(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts approval.ApproveOptions
	fs.StringVar(&opts.To, "to", "", "executor SSH host alias")
	fs.StringVar(&opts.Agent, "agent", "", "approver SSH agent Unix socket")
	fs.StringVar(&opts.SSHConfig, "ssh-config", "", "path to SSH config file")
	fs.StringVar(&opts.RemoteBin, "remote-bin", "ssh-approval", "remote ssh-approval binary path")
	fs.StringVar(&opts.StateDir, "state-dir", "", "optional remote state directory")
	fs.DurationVar(&opts.Timeout, "timeout", 20*time.Second, "callback readiness timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "approve: unexpected positional arguments")
		return 2
	}
	if err := approval.Approve(ctx, opts); err != nil {
		fmt.Fprintf(stderr, "approve: %v\n", err)
		return 1
	}
	return 0
}

func runReceive(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("receive", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts approval.ReceiveOptions
	fs.StringVar(&opts.TaskID, "task", "", "pending task ID")
	fs.StringVar(&opts.Token, "token", "", "callback verification token")
	fs.StringVar(&opts.StateDir, "state-dir", "", "task state directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "receive: unexpected positional arguments")
		return 2
	}
	if err := approval.Receive(ctx, opts); err != nil {
		fmt.Fprintf(stderr, "receive: %v\n", err)
		return 1
	}
	return 0
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(runWithContext(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
