package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
)

const (
	AddrIPv4   uint8 = 1
	AddrDomain uint8 = 3
	AddrIPv6   uint8 = 4
)

var (
	ErrInvalidAddress = errors.New("mirai/protocol: invalid address")
)

// Address 表示紧凑编码的代理目标地址（兼容 SOCKS5 语义）。
type Address struct {
	Type uint8
	Host string // IP 字符串或域名
	IP   net.IP
	Port uint16
}

func (a Address) String() string {
	host := a.Host
	if host == "" && len(a.IP) > 0 {
		host = a.IP.String()
	}
	return net.JoinHostPort(host, strconv.Itoa(int(a.Port)))
}

func (a Address) Network() string { return "tcp" }

// ParseAddress 将 "host:port" 解析为紧凑 Address 结构。
func ParseAddress(addr string) (Address, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return Address{}, fmt.Errorf("%w: %v", ErrInvalidAddress, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 0 || portNum > 65535 {
		return Address{}, fmt.Errorf("%w: invalid port %q", ErrInvalidAddress, portStr)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return Address{Type: AddrIPv4, Host: ip4.String(), IP: ip4, Port: uint16(portNum)}, nil
		}
		ip16 := ip.To16()
		return Address{Type: AddrIPv6, Host: ip16.String(), IP: ip16, Port: uint16(portNum)}, nil
	}
	if len(host) == 0 || len(host) > 255 {
		return Address{}, fmt.Errorf("%w: invalid domain length %d", ErrInvalidAddress, len(host))
	}
	return Address{Type: AddrDomain, Host: host, Port: uint16(portNum)}, nil
}

// EncodedLen 返回 Address 编码后的精确字节长度（零分配）。
func (a Address) EncodedLen() (int, error) {
	switch a.Type {
	case AddrIPv4:
		if a.IP.To4() == nil {
			return 0, ErrInvalidAddress
		}
		return 1 + 4 + 2, nil
	case AddrIPv6:
		if a.IP.To16() == nil {
			return 0, ErrInvalidAddress
		}
		return 1 + 16 + 2, nil
	case AddrDomain:
		if len(a.Host) == 0 || len(a.Host) > 255 {
			return 0, ErrInvalidAddress
		}
		return 1 + 1 + len(a.Host) + 2, nil
	default:
		return 0, ErrInvalidAddress
	}
}

// AppendTo 将 Address 编码追加到 dst。
func (a Address) AppendTo(dst []byte) ([]byte, error) {
	switch a.Type {
	case AddrIPv4:
		ip4 := a.IP.To4()
		if ip4 == nil {
			return nil, ErrInvalidAddress
		}
		dst = append(dst, AddrIPv4)
		dst = append(dst, ip4...)
	case AddrIPv6:
		ip16 := a.IP.To16()
		if ip16 == nil {
			return nil, ErrInvalidAddress
		}
		dst = append(dst, AddrIPv6)
		dst = append(dst, ip16...)
	case AddrDomain:
		if len(a.Host) == 0 || len(a.Host) > 255 {
			return nil, ErrInvalidAddress
		}
		dst = append(dst, AddrDomain, byte(len(a.Host)))
		dst = append(dst, a.Host...)
	default:
		return nil, ErrInvalidAddress
	}
	dst = binary.BigEndian.AppendUint16(dst, a.Port)
	return dst, nil
}

// UnmarshalAddress 从字节切片开头解析一个 Address，返回地址及消耗的字节数。
func UnmarshalAddress(b []byte) (Address, int, error) {
	if len(b) < 1 {
		return Address{}, 0, ErrInvalidAddress
	}
	atyp := b[0]
	switch atyp {
	case AddrIPv4:
		if len(b) < 1+4+2 {
			return Address{}, 0, ErrInvalidAddress
		}
		ip := make(net.IP, 4)
		copy(ip, b[1:5])
		port := binary.BigEndian.Uint16(b[5:7])
		return Address{Type: AddrIPv4, Host: ip.String(), IP: ip, Port: port}, 7, nil
	case AddrIPv6:
		if len(b) < 1+16+2 {
			return Address{}, 0, ErrInvalidAddress
		}
		ip := make(net.IP, 16)
		copy(ip, b[1:17])
		port := binary.BigEndian.Uint16(b[17:19])
		return Address{Type: AddrIPv6, Host: ip.String(), IP: ip, Port: port}, 19, nil
	case AddrDomain:
		if len(b) < 2 {
			return Address{}, 0, ErrInvalidAddress
		}
		dlen := int(b[1])
		if dlen == 0 || len(b) < 2+dlen+2 {
			return Address{}, 0, ErrInvalidAddress
		}
		host := string(b[2 : 2+dlen])
		port := binary.BigEndian.Uint16(b[2+dlen : 4+dlen])
		return Address{Type: AddrDomain, Host: host, Port: port}, 4 + dlen, nil
	default:
		return Address{}, 0, ErrInvalidAddress
	}
}

// ReadAddress 从 io.Reader 流式读取一个紧凑 Address。
func ReadAddress(r io.Reader) (Address, error) {
	var hdr [1]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Address{}, err
	}
	switch hdr[0] {
	case AddrIPv4:
		var buf [6]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return Address{}, err
		}
		ip := make(net.IP, 4)
		copy(ip, buf[:4])
		return Address{Type: AddrIPv4, Host: ip.String(), IP: ip, Port: binary.BigEndian.Uint16(buf[4:6])}, nil
	case AddrIPv6:
		var buf [18]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return Address{}, err
		}
		ip := make(net.IP, 16)
		copy(ip, buf[:16])
		return Address{Type: AddrIPv6, Host: ip.String(), IP: ip, Port: binary.BigEndian.Uint16(buf[16:18])}, nil
	case AddrDomain:
		var lb [1]byte
		if _, err := io.ReadFull(r, lb[:]); err != nil {
			return Address{}, err
		}
		dlen := int(lb[0])
		if dlen == 0 {
			return Address{}, ErrInvalidAddress
		}
		buf := make([]byte, dlen+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return Address{}, err
		}
		return Address{Type: AddrDomain, Host: string(buf[:dlen]), Port: binary.BigEndian.Uint16(buf[dlen:])}, nil
	default:
		return Address{}, ErrInvalidAddress
	}
}
