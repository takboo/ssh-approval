package approval

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type ReceiveOptions struct {
	TaskID   string
	Token    string
	StateDir string
}

// Receive runs on the executor inside the approver's callback SSH session. It
// verifies the pending task and callback token, resolves OpenSSH's forwarded
// agent socket from the nearest sshd ancestor, proxies it through a revocable
// task socket (<taskDir>/a.sock), exposes the task control socket, and holds
// the session open until closed, expired, or disconnected.
func Receive(ctx context.Context, opts ReceiveOptions) error {
	if err := ValidateTaskID(opts.TaskID); err != nil {
		return err
	}
	if err := ValidateToken(opts.Token); err != nil {
		return err
	}
	stateDir := ResolveStateDir(opts.StateDir)
	taskDir, err := VerifyOwnedTaskDir(stateDir, opts.TaskID)
	if err != nil {
		return fmt.Errorf("verify task directory: %w", err)
	}
	state, err := ReadState(taskDir, opts.TaskID)
	if err != nil {
		return fmt.Errorf("read task state: %w", err)
	}
	if state.Status != StatusPending {
		return fmt.Errorf("task %s is not pending", opts.TaskID)
	}
	if !time.Now().UTC().Before(state.ExpiresAt) {
		return errors.New("task already expired")
	}
	expectedHash := HashToken(opts.Token)
	if len(state.TokenSHA256) != len(expectedHash) ||
		subtle.ConstantTimeCompare([]byte(state.TokenSHA256), []byte(expectedHash)) != 1 {
		return errors.New("callback token mismatch")
	}

	forwardedSock, fwdDev, fwdIno, err := ResolveForwardedAgent(os.Getenv("SSH_AUTH_SOCK"), state.DefaultAuthSock)
	if err != nil {
		return fmt.Errorf("resolve forwarded agent: %w", err)
	}

	agentSock := filepath.Join(taskDir, AgentSockName)
	proxy, err := startAgentProxy(agentSock, forwardedSock, fwdDev, fwdIno)
	if err != nil {
		return fmt.Errorf("start revocable agent proxy: %w", err)
	}
	agentDev, agentIno, err := VerifyOwnedSocket(agentSock)
	if err != nil {
		proxy.Close()
		return fmt.Errorf("verify task agent socket: %w", err)
	}

	var closeFromRPC atomic.Bool
	var ctrlLn net.Listener

	// Close the revocable agent proxy first so any pending `run -- ssh` waiting
	// for approval gets EOF immediately and sshd-session has zero open agent
	// channels when receive exits.
	defer func() {
		proxy.Close()
		if ctrlLn != nil {
			_ = ctrlLn.Close()
		}
		if !closeFromRPC.Load() {
			_ = RemoveOwnedTaskDir(stateDir, opts.TaskID)
		}
	}()

	state.Status = StatusReady
	state.AgentSock = agentSock
	state.AgentSockDev = agentDev
	state.AgentSockIno = agentIno
	state.ForwardedSock = forwardedSock
	state.ForwardedSockDev = fwdDev
	state.ForwardedSockIno = fwdIno
	state.TokenSHA256 = ""
	state.ReceivePID = os.Getpid()
	if err := WriteStateAtomic(taskDir, state); err != nil {
		return fmt.Errorf("update ready state: %w", err)
	}

	ctrlSock := filepath.Join(taskDir, ControlSockName)
	ctrlLn, err = listenPrivateUnix(ctrlSock)
	if err != nil {
		return fmt.Errorf("listen control socket: %w", err)
	}

	closeCh := make(chan struct{})
	var closeOnce sync.Once
	triggerClose := func(fromRPC bool) {
		if fromRPC {
			closeFromRPC.Store(true)
		}
		closeOnce.Do(func() {
			close(closeCh)
		})
	}

	go serveControl(ctrlLn, state.ExpiresAt, agentSock, agentDev, agentIno, forwardedSock, fwdDev, fwdIno, triggerClose)

	readyTimeout := min(5*time.Second, time.Until(state.ExpiresAt))
	if readyTimeout <= 0 {
		return errors.New("task expired before readiness")
	}
	readySock := filepath.Join(taskDir, ReadySockName)
	if err := signalReady(readySock, readyTimeout); err != nil {
		return fmt.Errorf("signal open readiness: %w", err)
	}

	// Signal READY to approver's approve command, then detach stdout/stderr to
	// /dev/null so approve sees EOF cleanly without killing this session.
	if _, err := os.Stdout.WriteString("READY\n"); err != nil {
		return fmt.Errorf("write READY: %w", err)
	}
	detachStdStreams()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)

	remaining := time.Until(state.ExpiresAt)
	if remaining <= 0 {
		return nil
	}
	expireTimer := time.NewTimer(remaining)
	defer expireTimer.Stop()

	healthTicker := time.NewTicker(200 * time.Millisecond)
	defer healthTicker.Stop()

	for {
		select {
		case <-closeCh:
			return nil
		case <-expireTimer.C:
			return nil
		case <-sigCh:
			return nil
		case <-ctx.Done():
			return nil
		case <-healthTicker.C:
			if err := VerifySocketIdentity(forwardedSock, fwdDev, fwdIno); err != nil {
				return nil
			}
		}
	}
}

type agentProxy struct {
	sockPath      string
	forwardedSock string
	fwdDev        uint64
	fwdIno        uint64
	ln            net.Listener

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

func startAgentProxy(sockPath, forwardedSock string, fwdDev, fwdIno uint64) (*agentProxy, error) {
	ln, err := listenPrivateUnix(sockPath)
	if err != nil {
		return nil, err
	}
	p := &agentProxy{
		sockPath:      sockPath,
		forwardedSock: forwardedSock,
		fwdDev:        fwdDev,
		fwdIno:        fwdIno,
		ln:            ln,
		conns:         make(map[net.Conn]struct{}),
	}
	p.wg.Add(1)
	go p.acceptLoop()
	return p, nil
}

func (p *agentProxy) acceptLoop() {
	defer p.wg.Done()
	for {
		clientConn, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			p.handleClient(c)
		}(clientConn)
	}
}

func (p *agentProxy) handleClient(clientConn net.Conn) {
	if err := VerifySocketIdentity(p.forwardedSock, p.fwdDev, p.fwdIno); err != nil {
		_ = clientConn.Close()
		return
	}
	upstreamConn, err := net.DialTimeout("unix", p.forwardedSock, 2*time.Second)
	if err != nil {
		_ = clientConn.Close()
		return
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = clientConn.Close()
		_ = upstreamConn.Close()
		return
	}
	p.conns[clientConn] = struct{}{}
	p.conns[upstreamConn] = struct{}{}
	p.mu.Unlock()

	defer func() {
		p.mu.Lock()
		delete(p.conns, clientConn)
		delete(p.conns, upstreamConn)
		p.mu.Unlock()
		_ = clientConn.Close()
		_ = upstreamConn.Close()
	}()

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstreamConn, clientConn)
		_ = upstreamConn.Close()
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upstreamConn)
		_ = clientConn.Close()
		done <- struct{}{}
	}()
	<-done
	_ = clientConn.Close()
	_ = upstreamConn.Close()
	<-done
}

func (p *agentProxy) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	_ = p.ln.Close()
	for c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
	_ = os.Remove(p.sockPath)
}

func serveControl(
	ln net.Listener,
	expiresAt time.Time,
	agentSock string, agentDev, agentIno uint64,
	forwardedSock string, fwdDev, fwdIno uint64,
	onClose func(fromRPC bool),
) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			line, err := bufio.NewReader(io.LimitReader(c, 128)).ReadString('\n')
			if err != nil {
				return
			}
			switch strings.TrimSpace(line) {
			case "ping":
				if !time.Now().UTC().Before(expiresAt) {
					_, _ = c.Write([]byte("ERR task expired\n"))
					onClose(false)
					return
				}
				if err := VerifySocketIdentity(agentSock, agentDev, agentIno); err != nil {
					_, _ = c.Write([]byte("ERR task agent socket unavailable\n"))
					onClose(false)
					return
				}
				if err := VerifySocketIdentity(forwardedSock, fwdDev, fwdIno); err != nil {
					_, _ = c.Write([]byte("ERR forwarded agent socket unavailable\n"))
					onClose(false)
					return
				}
				if err := ProbeAgent(forwardedSock, 2*time.Second); err != nil {
					_, _ = c.Write([]byte("ERR forwarded agent unresponsive\n"))
					onClose(false)
					return
				}
				if !time.Now().UTC().Before(expiresAt) {
					_, _ = c.Write([]byte("ERR task expired\n"))
					onClose(false)
					return
				}
				_, _ = c.Write([]byte("OK\n"))
			case "close":
				_, _ = c.Write([]byte("OK\n"))
				onClose(true)
			default:
				_, _ = c.Write([]byte("ERR unknown command\n"))
			}
		}(conn)
	}
}

func detachStdStreams() {
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer devNull.Close()
	_ = syscall.Dup2(int(devNull.Fd()), int(os.Stdout.Fd()))
	_ = syscall.Dup2(int(devNull.Fd()), int(os.Stderr.Fd()))
}
