//go:build linux

package main

import (
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
)

// tunFDReceiver 通过 Unix Domain Socket (SCM_RIGHTS) 接收 Android VpnService 传入的 TUN 文件描述符。
type tunFDReceiver struct {
	sockPath string
	ln       *net.UnixListener

	mu      sync.Mutex
	pending *os.File
}

func startTunFDReceiver(sockPath string) (*tunFDReceiver, error) {
	if sockPath == "" {
		return nil, errors.New("tun socket path empty")
	}
	_ = os.Remove(sockPath)
	addr, err := net.ResolveUnixAddr("unix", sockPath)
	if err != nil {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(sockPath, 0o600)

	r := &tunFDReceiver{
		sockPath: sockPath,
		ln:       ln,
	}
	go r.acceptLoop()
	return r, nil
}

func (r *tunFDReceiver) acceptLoop() {
	for {
		conn, err := r.ln.AcceptUnix()
		if err != nil {
			return
		}
		go r.handleConn(conn)
	}
}

func (r *tunFDReceiver) handleConn(conn *net.UnixConn) {
	defer conn.Close()
	buf := make([]byte, 32)
	oob := make([]byte, syscall.CmsgSpace(4*4))
	_, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		_, _ = conn.Write([]byte("ERR\n"))
		return
	}
	scms, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		_, _ = conn.Write([]byte("ERR\n"))
		return
	}
	gotFD := -1
	for _, scm := range scms {
		fds, err := syscall.ParseUnixRights(&scm)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			if gotFD < 0 {
				gotFD = fd
			} else {
				_ = syscall.Close(fd)
			}
		}
	}
	if gotFD < 0 {
		_, _ = conn.Write([]byte("ERR\n"))
		return
	}
	f := os.NewFile(uintptr(gotFD), "android-tun")
	r.mu.Lock()
	if r.pending != nil {
		_ = r.pending.Close()
	}
	r.pending = f
	r.mu.Unlock()
	_, _ = conn.Write([]byte("OK\n"))
}

func (r *tunFDReceiver) takePendingFile() *os.File {
	r.mu.Lock()
	f := r.pending
	r.pending = nil
	r.mu.Unlock()
	return f
}

func (r *tunFDReceiver) Close() {
	if r == nil {
		return
	}
	if r.ln != nil {
		_ = r.ln.Close()
	}
	r.mu.Lock()
	if r.pending != nil {
		_ = r.pending.Close()
		r.pending = nil
	}
	r.mu.Unlock()
	_ = os.Remove(r.sockPath)
}
