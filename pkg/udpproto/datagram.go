package udpproto

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zsancc/mirai/pkg/protocol"
)

const datagramRecvQueueCap = 256

type recvDatagram struct {
	addr protocol.Address
	data []byte
}

// DatagramConn 在 UDP 会话上提供原生不可靠加密 UDP 透传通道（零 ARQ 重传、零排序、零 HOL），
// 实现 net.PacketConn 并兼容 mirai/pkg/protocol.UDPTunnelConn 的 WritePacket/ReadPacket 语义。
type DatagramConn struct {
	sess          *Session
	flowID        uint64
	recvCh        chan recvDatagram
	closed        atomic.Bool
	closeOnce     sync.Once
	done          chan struct{}
	deadlineMu    sync.Mutex
	deadlineTimer *time.Timer
	deadlineCh    chan struct{}
}

func newDatagramConn(sess *Session, flowID uint64) *DatagramConn {
	return &DatagramConn{
		sess:       sess,
		flowID:     flowID,
		recvCh:     make(chan recvDatagram, datagramRecvQueueCap),
		done:       make(chan struct{}),
		deadlineCh: make(chan struct{}),
	}
}

func (d *DatagramConn) FlowID() uint64 { return d.flowID }

func (d *DatagramConn) pushRecv(addr protocol.Address, payload []byte) {
	if d.closed.Load() {
		return
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	select {
	case d.recvCh <- recvDatagram{addr: addr, data: cp}:
	default:
		// 队列满时按不可靠语义丢弃最旧或当前包，绝不阻塞会话收包协程
	}
}

// WritePacket 直接将代理 UDP 数据报封装为原生 FrameDatagram 发出（不进重传队列）。
func (d *DatagramConn) WritePacket(payload []byte, dst protocol.Address) error {
	if d.closed.Load() {
		return net.ErrClosed
	}
	return d.sess.SendDatagram(d.flowID, dst, payload)
}

// ReadPacket 读取一个来自服务端的加密不可靠 UDP 数据报，支持阻塞期间动态设置/延长/取消读超时。
func (d *DatagramConn) ReadPacket(p []byte) (int, protocol.Address, error) {
	for {
		d.deadlineMu.Lock()
		expired := d.deadlineCh
		d.deadlineMu.Unlock()
		select {
		case <-expired:
			return 0, protocol.Address{}, osTimeoutError{}
		default:
		}
		select {
		case pkt := <-d.recvCh:
			n := copy(p, pkt.data)
			if n < len(pkt.data) {
				return n, pkt.addr, io.ErrShortBuffer
			}
			return n, pkt.addr, nil
		case <-expired:
			// 截止时间可能已被延长或清除，重新取当前代次。
			continue
		case <-d.done:
			return 0, protocol.Address{}, net.ErrClosed
		case <-d.sess.done:
			return 0, protocol.Address{}, io.EOF
		}
	}
}

func (d *DatagramConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := d.ReadPacket(p)
	if err != nil {
		return n, nil, err
	}
	if len(addr.IP) > 0 {
		return n, &net.UDPAddr{IP: addr.IP, Port: int(addr.Port)}, nil
	}
	return n, addr, nil
}

func (d *DatagramConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	var target protocol.Address
	var err error
	switch v := addr.(type) {
	case protocol.Address:
		target = v
	case *protocol.Address:
		target = *v
	case *net.UDPAddr:
		if ip4 := v.IP.To4(); ip4 != nil {
			target = protocol.Address{Type: protocol.AddrIPv4, Host: ip4.String(), IP: ip4, Port: uint16(v.Port)}
		} else {
			ip16 := v.IP.To16()
			target = protocol.Address{Type: protocol.AddrIPv6, Host: ip16.String(), IP: ip16, Port: uint16(v.Port)}
		}
	default:
		target, err = protocol.ParseAddress(addr.String())
		if err != nil {
			return 0, err
		}
	}
	if err := d.WritePacket(p, target); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (d *DatagramConn) Close() error {
	d.closeOnce.Do(func() {
		d.closed.Store(true)
		d.deadlineMu.Lock()
		if d.deadlineTimer != nil {
			d.deadlineTimer.Stop()
		}
		d.deadlineMu.Unlock()
		close(d.done)
		d.sess.removeDatagramFlow(d.flowID)
	})
	return nil
}

func (d *DatagramConn) LocalAddr() net.Addr { return d.sess.LocalAddr() }
func (d *DatagramConn) SetDeadline(t time.Time) error {
	return d.SetReadDeadline(t)
}
func (d *DatagramConn) SetReadDeadline(t time.Time) error {
	d.deadlineMu.Lock()
	defer d.deadlineMu.Unlock()
	if d.closed.Load() {
		return net.ErrClosed
	}
	// 所有读者共享一个定时器。到期前调整时间不换通道，到期时关闭通道广播。
	if d.deadlineTimer != nil {
		if !d.deadlineTimer.Stop() {
			<-d.deadlineCh
		} else if delay := time.Until(t); delay > 0 {
			// 旧回调尚未启动，沿用本轮读者订阅的通道和计时器。
			d.deadlineTimer.Reset(delay)
			return nil
		}
		d.deadlineTimer = nil
	}
	select {
	case <-d.deadlineCh:
		d.deadlineCh = make(chan struct{})
	default:
	}
	if !t.IsZero() {
		ch := d.deadlineCh
		if delay := time.Until(t); delay > 0 {
			d.deadlineTimer = time.AfterFunc(delay, func() { close(ch) })
		} else {
			close(ch)
		}
	}
	return nil
}
func (d *DatagramConn) SetWriteDeadline(time.Time) error { return nil }

var ErrDatagramTooLarge = errors.New("mirai/udpproto: datagram exceeds session MTU")
