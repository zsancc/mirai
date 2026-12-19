package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const MaxUDPPayloadSize = 64 * 1024

// UDPTunnelConn 在 StreamConn TCP 加密隧道之上提供轻量 UDP-over-TCP 分包读写，
// 用于在 mihomo TUN 模式下无损转发 DNS 及普通 UDP 应用流量。
// 线缆格式：[2B packetLen | Address | rawUDPPayload]
type UDPTunnelConn struct {
	stream net.Conn
	rMu    sync.Mutex
	wMu    sync.Mutex
}

func NewUDPTunnelConn(stream net.Conn) *UDPTunnelConn {
	return &UDPTunnelConn{stream: stream}
}

// WritePacket 写入一个携带目标地址（支持域名/IPv4/IPv6）的 UDP 数据报。
func (u *UDPTunnelConn) WritePacket(payload []byte, dst Address) error {
	if len(payload) > MaxUDPPayloadSize {
		return fmt.Errorf("mirai/protocol: udp payload too large: %d", len(payload))
	}
	buf := make([]byte, 2, 2+32+len(payload))
	var err error
	buf, err = dst.AppendTo(buf)
	if err != nil {
		return err
	}
	buf = append(buf, payload...)
	totalLen := len(buf) - 2
	if totalLen > 0xFFFF {
		return errors.New("mirai/protocol: udp packet exceeds 65535 bytes")
	}
	binary.BigEndian.PutUint16(buf[:2], uint16(totalLen))

	u.wMu.Lock()
	defer u.wMu.Unlock()
	_, err = u.stream.Write(buf)
	return err
}

// ReadPacket 读取一个 UDP 数据报及其源/目标地址。
func (u *UDPTunnelConn) ReadPacket(p []byte) (int, Address, error) {
	u.rMu.Lock()
	defer u.rMu.Unlock()

	var lenBuf [2]byte
	if _, err := io.ReadFull(u.stream, lenBuf[:]); err != nil {
		return 0, Address{}, err
	}
	pktLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if pktLen == 0 {
		return 0, Address{}, ErrInvalidAddress
	}
	raw := make([]byte, pktLen)
	if _, err := io.ReadFull(u.stream, raw); err != nil {
		return 0, Address{}, err
	}
	addr, consumed, err := UnmarshalAddress(raw)
	if err != nil {
		return 0, Address{}, err
	}
	payload := raw[consumed:]
	n := copy(p, payload)
	if n < len(payload) {
		return n, addr, io.ErrShortBuffer
	}
	return n, addr, nil
}

// ReadFrom 实现 net.PacketConn 接口。
func (u *UDPTunnelConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := u.ReadPacket(p)
	if err != nil {
		return n, nil, err
	}
	if len(addr.IP) > 0 {
		return n, &net.UDPAddr{IP: addr.IP, Port: int(addr.Port)}, nil
	}
	return n, addr, nil
}

// WriteTo 实现 net.PacketConn 接口。
func (u *UDPTunnelConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	var target Address
	var err error
	switch v := addr.(type) {
	case Address:
		target = v
	case *Address:
		target = *v
	case *net.UDPAddr:
		if ip4 := v.IP.To4(); ip4 != nil {
			target = Address{Type: AddrIPv4, Host: ip4.String(), IP: ip4, Port: uint16(v.Port)}
		} else {
			ip16 := v.IP.To16()
			target = Address{Type: AddrIPv6, Host: ip16.String(), IP: ip16, Port: uint16(v.Port)}
		}
	default:
		target, err = ParseAddress(addr.String())
		if err != nil {
			return 0, err
		}
	}
	if err := u.WritePacket(p, target); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (u *UDPTunnelConn) Close() error                       { return u.stream.Close() }
func (u *UDPTunnelConn) LocalAddr() net.Addr                { return u.stream.LocalAddr() }
func (u *UDPTunnelConn) SetDeadline(t time.Time) error      { return u.stream.SetDeadline(t) }
func (u *UDPTunnelConn) SetReadDeadline(t time.Time) error  { return u.stream.SetReadDeadline(t) }
func (u *UDPTunnelConn) SetWriteDeadline(t time.Time) error { return u.stream.SetWriteDeadline(t) }
