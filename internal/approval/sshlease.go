package approval

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
)

type sshRunLease struct {
	dir  string
	path string
}

func newSSHRunLease() (sshRunLease, error) {
	// Unix socket paths have a short limit, including on macOS.
	dir, err := os.MkdirTemp("/tmp", "sa-run-")
	if err != nil {
		return sshRunLease{}, fmt.Errorf("create SSH execution lease directory: %w", err)
	}
	return sshRunLease{dir: dir, path: filepath.Join(dir, "owner")}, nil
}

func (lease sshRunLease) remove() {
	if lease.dir != "" {
		_ = os.RemoveAll(lease.dir)
	}
}

// An execution lease keeps the foreground process group intact. Its owner
// closes the write side to cancel each child and waits for the child to close
// its side after reaping its command. The task agent is independent of it.
func (lease sshRunLease) listen(ctx context.Context) (stop func(), err error) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: lease.path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("listen for SSH execution lease: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	context.AfterFunc(ctx, func() { _ = listener.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		var clients sync.WaitGroup
		defer clients.Wait()
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			clients.Go(func() {
				defer conn.Close()
				cancelClient := context.AfterFunc(ctx, func() { _ = conn.CloseWrite() })
				defer cancelClient()
				// A child can start only after the owner is tracking it.
				_, _ = conn.Write([]byte{0})
				_, _ = io.Copy(io.Discard, conn)
			})
		}
	}()
	return func() {
		cancel()
		<-done
	}, nil
}

// RunSSHJump executes the preflighted ssh -W command in a generated proxy.
// Standard input and output carry SSH protocol bytes.
func RunSSHJump(ctx context.Context, lease, sshPath string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	ctx, stop, err := joinSSHRunLease(ctx, lease)
	if err != nil {
		return err
	}
	defer stop()
	cmd := exec.CommandContext(ctx, sshPath, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	err = cmd.Run()
	if ctx.Err() != nil {
		// The owner also cancels the hop when the outer SSH exits normally.
		return nil
	}
	return err
}

func joinSSHRunLease(ctx context.Context, path string) (context.Context, func(), error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, nil, fmt.Errorf("connect to SSH execution owner: %w", err)
	}
	stopHandshake := context.AfterFunc(ctx, func() { _ = conn.Close() })
	var ready [1]byte
	_, err = io.ReadFull(conn, ready[:])
	stopHandshake()
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("join SSH execution lease: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		_, _ = io.Copy(io.Discard, conn)
		cancel()
	}()
	return ctx, func() {
		cancel()
		_ = conn.Close()
	}, nil
}
