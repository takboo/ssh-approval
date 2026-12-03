package approval

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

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
	if _, _, err := VerifyOwnedSocket(sockPath); err != nil {
		return err
	}
	conn, err := net.DialTimeout("unix", sockPath, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := fmt.Fprintf(conn, "%s\n", cmd); err != nil {
		return err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return err
	}
	line = strings.TrimSpace(line)
	if line == "OK" {
		return nil
	}
	if strings.HasPrefix(line, "ERR ") {
		return errors.New(strings.TrimPrefix(line, "ERR "))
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
