package approval

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
	"unicode"
)

const maxControlResponseBytes = 256

type controlResponseError struct {
	msg string
}

func (e *controlResponseError) Error() string {
	return e.msg
}

func listenPrivateUnix(sockPath string) (net.Listener, error) {
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, err
	}
	return ln, nil
}

func sendControlCommand(sockPath, cmd string, timeout time.Duration) error {
	return sendControlCommandContext(context.Background(), sockPath, cmd, timeout)
}

func sendControlCommandContext(ctx context.Context, sockPath, cmd string, timeout time.Duration) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, _, err := VerifyOwnedSocket(sockPath); err != nil {
		return err
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(callCtx, "unix", sockPath)
	if err != nil {
		return err
	}
	defer conn.Close()

	if deadline, ok := callCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	stopWatch := context.AfterFunc(callCtx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopWatch()

	if _, err := fmt.Fprintf(conn, "%s\n", cmd); err != nil {
		return err
	}
	return readControlResponse(conn)
}

func readControlResponse(r io.Reader) error {
	line, err := bufio.NewReader(io.LimitReader(r, maxControlResponseBytes)).ReadString('\n')
	if err != nil {
		return err
	}
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	if line == "OK" {
		return nil
	}
	if strings.HasPrefix(line, "ERR ") {
		msg := strings.TrimPrefix(line, "ERR ")
		if strings.TrimSpace(msg) == "" || strings.ContainsFunc(msg, unicode.IsControl) {
			return fmt.Errorf("unexpected control response %q", line)
		}
		return &controlResponseError{msg: msg}
	}
	return fmt.Errorf("unexpected control response %q", line)
}

func signalReady(readySockPath string, timeout time.Duration) error {
	if _, _, err := VerifyOwnedSocket(readySockPath); err != nil {
		return err
	}
	conn, err := net.DialTimeout("unix", readySockPath, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	_, err = conn.Write([]byte("READY\n"))
	return err
}
