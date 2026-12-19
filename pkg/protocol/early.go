package protocol

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"
)

// EncodeOpenTarget 将惰性复用隧道开启新目标的载荷编码为：[Address | 2B earlyLen | earlyData]
func EncodeOpenTarget(target Address, earlyData []byte) ([]byte, error) {
	if len(earlyData) > MaxEarlyDataLen {
		return nil, errors.New("mirai/protocol: open target early data too large")
	}
	buf := make([]byte, 0, 64+len(earlyData))
	var err error
	buf, err = target.AppendTo(buf)
	if err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(earlyData)))
	buf = append(buf, earlyData...)
	return buf, nil
}

// DecodeOpenTarget 解码 FrameOpenTarget 载荷。
func DecodeOpenTarget(b []byte) (Address, []byte, error) {
	addr, consumed, err := UnmarshalAddress(b)
	if err != nil {
		return Address{}, nil, err
	}
	if len(b) < consumed+2 {
		return Address{}, nil, ErrInvalidFrame
	}
	earlyLen := int(binary.BigEndian.Uint16(b[consumed : consumed+2]))
	off := consumed + 2
	if earlyLen > MaxEarlyDataLen || len(b) != off+earlyLen {
		return Address{}, nil, ErrInvalidFrame
	}
	var early []byte
	if earlyLen > 0 {
		early = append([]byte(nil), b[off:off+earlyLen]...)
	}
	return addr, early, nil
}

// EarlyConn 包装一条已建立底层 TCP 但尚未发首包的连接，实现客户端真 0-RTT 首包捎带：
// 首次 Write(p) 会直接将前 4KB 业务数据塞进握手首包一次性发出并立刻返回（无需等待服务端回包！），
// 首次 Read() 或后续 Write() 时通过 singleflight 严格仅执行一次服务端回包校验并升级为前向安全 StreamConn。
type EarlyConn struct {
	raw     net.Conn
	opts    ClientHandshakeOptions
	onReady func(res ClientHandshakeResult)

	mu           sync.Mutex
	sent         bool
	sentCh       chan struct{}
	closedCh     chan struct{}
	pending      *pendingClientHandshake
	completeOnce sync.Once
	stream       *StreamConn
	handErr      error
	closed       bool
}

func NewEarlyConn(raw net.Conn, opts ClientHandshakeOptions, onReady func(res ClientHandshakeResult)) *EarlyConn {
	return &EarlyConn{
		raw:      raw,
		opts:     opts,
		onReady:  onReady,
		sentCh:   make(chan struct{}),
		closedCh: make(chan struct{}),
	}
}

// sendFirst 只在锁内认领首包，网络写可能阻塞，必须允许 Close 并发关闭 raw。
func (e *EarlyConn) sendFirst(early []byte) (bool, error) {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return false, net.ErrClosed
	}
	if e.sent {
		e.mu.Unlock()
		return false, nil
	}
	e.sent = true
	e.mu.Unlock()

	opts := e.opts
	opts.EarlyData = early
	pending, err := ClientSendHandshake(e.raw, opts)
	e.mu.Lock()
	e.pending, e.handErr = pending, err
	close(e.sentCh)
	e.mu.Unlock()
	return true, err
}

// EnsureStream 完成客户端握手回包校验并返回升级后的 StreamConn。
// waitForWrite=true（供并发 Read 协程使用）时，若尚未发首包，最多等待 2ms 让同连接并发的 Write 捎带 0-RTT 首包数据；
// 超过 2ms 仍无 Write（如 SSH/SMTP 等服务端先发 Banner 的协议），则自动发空握手包，绝不阻塞。
func (e *EarlyConn) EnsureStream(waitForWrite bool) (*StreamConn, error) {
	if waitForWrite {
		e.mu.Lock()
		alreadySent := e.sent || e.closed
		e.mu.Unlock()
		if !alreadySent {
			timer := time.NewTimer(2 * time.Millisecond)
			select {
			case <-e.sentCh:
				timer.Stop()
			case <-e.closedCh:
				timer.Stop()
				return nil, net.ErrClosed
			case <-timer.C:
			}
		}
	}

	e.mu.Lock()
	if e.stream != nil {
		s := e.stream
		e.mu.Unlock()
		return s, nil
	}
	if e.handErr != nil {
		err := e.handErr
		e.mu.Unlock()
		return nil, err
	}
	if e.closed {
		e.mu.Unlock()
		return nil, net.ErrClosed
	}
	sent := e.sent
	e.mu.Unlock()
	if !sent {
		if _, err := e.sendFirst(nil); err != nil {
			return nil, err
		}
	}
	select {
	case <-e.sentCh:
	case <-e.closedCh:
		return nil, net.ErrClosed
	}

	// 全局严格只执行一次 pending.Complete()，杜绝并发 Read/Write 重复读取握手回包死锁
	e.completeOnce.Do(func() {
		e.mu.Lock()
		pending := e.pending
		failed := e.closed || e.handErr != nil
		e.mu.Unlock()
		if failed {
			return
		}
		res, err := pending.Complete()
		e.mu.Lock()
		if e.closed {
			e.mu.Unlock()
			if err == nil {
				_ = res.Stream.Close()
			}
			return
		}
		if err != nil {
			e.handErr = err
		} else {
			e.stream = res.Stream
			e.pending = nil
		}
		e.mu.Unlock()
		if err == nil && e.onReady != nil {
			e.onReady(res)
		}
	})

	e.mu.Lock()
	s, err := e.stream, e.handErr
	e.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, net.ErrClosed
	}
	return s, nil
}

// WriteForEpoch 首次写入走 0-RTT 首包捎带，后续写入按指定 epoch 发出。
func (e *EarlyConn) WriteForEpoch(p []byte, epoch uint8) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	earlyLen := min(len(p), MaxEarlyDataLen)
	first, err := e.sendFirst(p[:earlyLen])
	if err != nil {
		return 0, err
	}
	if !first {
		earlyLen = 0
	}
	if earlyLen == len(p) {
		return earlyLen, nil
	}
	s, err := e.EnsureStream(false)
	if err != nil {
		return earlyLen, err
	}
	n, err := s.WriteForEpoch(p[earlyLen:], epoch)
	return earlyLen + n, err
}

func (e *EarlyConn) Write(p []byte) (int, error) {
	return e.WriteForEpoch(p, 0)
}

func (e *EarlyConn) ReadForEpoch(p []byte, epoch uint8) (int, error) {
	s, err := e.EnsureStream(true)
	if err != nil {
		return 0, err
	}
	return s.ReadForEpoch(p, epoch)
}

func (e *EarlyConn) Read(p []byte) (int, error) {
	return e.ReadForEpoch(p, 0)
}

func (e *EarlyConn) CloseWrite() error {
	e.mu.Lock()
	if e.stream == nil && !e.sent {
		e.mu.Unlock()
		return nil
	}
	e.mu.Unlock()
	s, err := e.EnsureStream(false)
	if err != nil {
		return err
	}
	return s.CloseWrite()
}

func (e *EarlyConn) Close() error {
	e.mu.Lock()
	if !e.closed {
		e.closed = true
		close(e.closedCh)
	}
	s := e.stream
	e.mu.Unlock()
	if s != nil {
		return s.Close()
	}
	return e.raw.Close()
}

func (e *EarlyConn) LocalAddr() net.Addr                { return e.raw.LocalAddr() }
func (e *EarlyConn) RemoteAddr() net.Addr               { return e.raw.RemoteAddr() }
func (e *EarlyConn) SetDeadline(t time.Time) error      { return e.raw.SetDeadline(t) }
func (e *EarlyConn) SetReadDeadline(t time.Time) error  { return e.raw.SetReadDeadline(t) }
func (e *EarlyConn) SetWriteDeadline(t time.Time) error { return e.raw.SetWriteDeadline(t) }
