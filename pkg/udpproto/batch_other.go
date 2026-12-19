//go:build !(linux && (amd64 || arm64 || riscv64 || loong64 || ppc64le))

package udpproto

import (
	"net"
	"net/netip"
	"time"
)

const MaxBatchSize = 32

// BatchPacket 表示批量收发中的单条 UDP 报文。
type BatchPacket struct {
	Buf  []byte
	N    int
	Addr netip.AddrPort
}

// PacketSocket 在非 64 位 Linux 平台（Windows/macOS/FreeBSD/Linux-32bit）使用标准兼容实现。
type PacketSocket struct {
	conn  *net.UDPConn
	pconn net.PacketConn
}

// NewPacketSocket 包装底层 *net.UDPConn 并设置大内核收发缓冲。
func NewPacketSocket(conn *net.UDPConn, sockBufBytes int) (*PacketSocket, error) {
	if sockBufBytes <= 0 {
		sockBufBytes = 8 * 1024 * 1024
	}
	_ = conn.SetReadBuffer(sockBufBytes)
	_ = conn.SetWriteBuffer(sockBufBytes)
	return &PacketSocket{conn: conn}, nil
}

// NewPacketSocketFromPacketConn 兼容外部 Dialer（如 mihomo TUN / dialer-proxy）返回的 net.PacketConn。
func NewPacketSocketFromPacketConn(pc net.PacketConn, sockBufBytes int) (*PacketSocket, error) {
	if uc, ok := pc.(*net.UDPConn); ok {
		return NewPacketSocket(uc, sockBufBytes)
	}
	return &PacketSocket{pconn: pc}, nil
}

func (s *PacketSocket) UDPConn() *net.UDPConn { return s.conn }

func (s *PacketSocket) LocalAddr() net.Addr {
	if s.conn != nil {
		return s.conn.LocalAddr()
	}
	return s.pconn.LocalAddr()
}

func (s *PacketSocket) Close() error {
	if s.conn != nil {
		return s.conn.Close()
	}
	return s.pconn.Close()
}

func (s *PacketSocket) SetReadDeadline(t time.Time) error {
	if s.conn != nil {
		return s.conn.SetReadDeadline(t)
	}
	return s.pconn.SetReadDeadline(t)
}

func (s *PacketSocket) ReadOne(buf []byte) (int, netip.AddrPort, error) {
	if s.conn != nil {
		n, ap, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return 0, netip.AddrPort{}, err
		}
		if ap.Addr().Is4In6() {
			ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		}
		return n, ap, nil
	}
	n, addr, err := s.pconn.ReadFrom(buf)
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	var ap netip.AddrPort
	if ua, ok := addr.(*net.UDPAddr); ok && ua != nil {
		ap = ua.AddrPort()
	} else if addr != nil {
		ap, _ = netip.ParseAddrPort(addr.String())
	}
	if ap.IsValid() && ap.Addr().Is4In6() {
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return n, ap, nil
}

func (s *PacketSocket) ReadBatch(pkts []BatchPacket) (int, error) {
	if len(pkts) == 0 {
		return 0, nil
	}
	n, ap, err := s.ReadOne(pkts[0].Buf)
	if err != nil {
		return 0, err
	}
	pkts[0].N = n
	pkts[0].Addr = ap
	return 1, nil
}

func (s *PacketSocket) WriteBatch(pkts []BatchPacket) (int, error) {
	sent := 0
	for i := range pkts {
		if err := s.WriteOne(pkts[i].Buf[:pkts[i].N], pkts[i].Addr); err != nil {
			return sent, err
		}
		sent++
	}
	return sent, nil
}

func (s *PacketSocket) WriteOne(b []byte, addr netip.AddrPort) error {
	if s.conn != nil {
		_, err := s.conn.WriteToUDPAddrPort(b, addr)
		return err
	}
	_, err := s.pconn.WriteTo(b, net.UDPAddrFromAddrPort(addr))
	return err
}
