//go:build linux && (amd64 || arm64 || riscv64 || loong64 || ppc64le)

package udpproto

import (
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	MaxBatchSize = 32
	maxGSOSegs   = 16 // 单次 UDP_SEGMENT 最多聚合 16 包 (~21.6KB)，既吃满内核 GSO 减负红利又绝不撑爆 208KB LXC wmem_max
)

// BatchPacket 表示批量收发中的单条 UDP 报文。
type BatchPacket struct {
	Buf  []byte
	N    int
	Addr netip.AddrPort
}

// mmsghdr 对应 Linux 内核 struct mmsghdr (amd64/arm64 ABI)。
type mmsghdr struct {
	Hdr unix.Msghdr
	Len uint32
	_   uint32
}

// rxBatchScratch / txBatchScratch 为每次批量收发按需从 sync.Pool 借用的临时 syscall 描述符，
// 彻底避免多会话共享服务端 PacketSocket 并发 WriteBatch 时的结构体覆写竞态，同时热路径维持 0 堆分配。
type rxBatchScratch struct {
	msgs     [MaxBatchSize]mmsghdr
	iovs     [MaxBatchSize]unix.Iovec
	addrs    [MaxBatchSize]unix.RawSockaddrAny
	batchCap int
	r1       uintptr
	errno    syscall.Errno
	ctrlFn   func(uintptr)
}

func (sc *rxBatchScratch) doRecv(fd uintptr) {
	sc.r1, _, sc.errno = unix.Syscall6(
		unix.SYS_RECVMMSG,
		fd,
		uintptr(unsafe.Pointer(&sc.msgs[0])),
		uintptr(sc.batchCap),
		uintptr(unix.MSG_DONTWAIT),
		0,
		0,
	)
}

type txBatchScratch struct {
	msgs          [MaxBatchSize]mmsghdr
	iovs          [MaxBatchSize]unix.Iovec
	addrs         [MaxBatchSize]unix.RawSockaddrAny
	gsoMsg        unix.Msghdr
	gsoCmsg       [32]byte // >= unix.CmsgSpace(2) (24B on 64-bit)
	sock          *PacketSocket
	pkts          []BatchPacket
	off           int
	totalSent     int
	fallbackCount int
	stopBatch     bool
	ctrlFn        func(uintptr)
}

func (sc *txBatchScratch) doSend(fd uintptr) {
	s := sc.sock
	pkts := sc.pkts
	for sc.off < len(pkts) {
		// 快路径：尝试用零拷贝 UDP_SEGMENT (GSO) 合并发送同目标连续等长段（末包可更短）
		if !s.gsoDisabled.Load() {
			gsoCnt := s.countGSOGroup(pkts[sc.off:])
			if gsoCnt >= 2 {
				if err := s.writeGSOGroup(fd, sc, pkts[sc.off:sc.off+gsoCnt]); err == nil {
					sc.totalSent += gsoCnt
					sc.off += gsoCnt
					continue
				} else if isGSOUnsupportedErr(err) {
					s.gsoDisabled.Store(true)
				}
				// GSO 偶发失败或宿主机不支持：立即无缝退回下面 sendmmsg 重发本段，0 丢包！
			}
		}

		chunk := len(pkts) - sc.off
		if chunk > MaxBatchSize {
			chunk = MaxBatchSize
		}
		// 若后面紧跟着一段可走 GSO 的等长块，仅先用 sendmmsg 发掉前面的异长前缀，保持 GSO 命中率！
		if !s.gsoDisabled.Load() && chunk > 2 {
			for k := 1; k < chunk-1; k++ {
				if s.countGSOGroup(pkts[sc.off+k:]) >= 2 {
					chunk = k
					break
				}
			}
		}
		if chunk == 1 {
			sc.fallbackCount = 1
			return
		}

		for i := 0; i < chunk; i++ {
			p := &pkts[sc.off+i]
			b := p.Buf[:p.N]
			sc.iovs[i].Base = &b[0]
			sc.iovs[i].SetLen(len(b))
			nlen := fillRawSockaddr(&sc.addrs[i], p.Addr, s.isV6)
			sc.msgs[i].Hdr.Name = (*byte)(unsafe.Pointer(&sc.addrs[i]))
			sc.msgs[i].Hdr.Namelen = nlen
			sc.msgs[i].Hdr.Iov = &sc.iovs[i]
			sc.msgs[i].Hdr.Iovlen = 1
			sc.msgs[i].Hdr.Control = nil
			sc.msgs[i].Hdr.Controllen = 0
			sc.msgs[i].Hdr.Flags = 0
			sc.msgs[i].Len = 0
		}
		r1, _, errno := unix.Syscall6(
			unix.SYS_SENDMMSG,
			fd,
			uintptr(unsafe.Pointer(&sc.msgs[0])),
			uintptr(chunk),
			0,
			0,
			0,
		)
		if errno != 0 {
			if errno == syscall.EINTR {
				continue
			}
			sc.fallbackCount = chunk
			return
		}
		sent := int(r1)
		sc.totalSent += sent
		if sent == 0 {
			sc.stopBatch = true
			return
		}
		sc.off += sent
	}
}

var (
	rxBatchScratchPool = sync.Pool{New: func() any {
		sc := new(rxBatchScratch)
		sc.ctrlFn = sc.doRecv
		return sc
	}}
	txBatchScratchPool = sync.Pool{New: func() any {
		sc := new(txBatchScratch)
		sc.ctrlFn = sc.doSend
		return sc
	}}
)

// PacketSocket 在 Linux 上通过原生 UDP GSO (UDP_SEGMENT) + recvmmsg/sendmmsg 批量收发 UDP 报文，
// 将 500Mbps~1Gbps (50k~90k pps) 下的内核路由/conntrack/syscall 消耗降低一个数量级，零 CGO 依赖。
type PacketSocket struct {
	conn        *net.UDPConn
	pconn       net.PacketConn // 仅在非 *net.UDPConn（如链式 dialer-proxy）时使用兼容路径
	rawConn     syscall.RawConn
	isV6        bool
	gsoDisabled atomic.Bool
}

// NewPacketSocket 包装底层 *net.UDPConn，设置大内核收发缓冲并持有 syscall.RawConn（严禁缓存裸 fd 到回调外）。
func NewPacketSocket(conn *net.UDPConn, sockBufBytes int) (*PacketSocket, error) {
	if sockBufBytes <= 0 {
		sockBufBytes = 8 * 1024 * 1024
	}
	_ = conn.SetReadBuffer(sockBufBytes)
	_ = conn.SetWriteBuffer(sockBufBytes)

	rawConn, err := conn.SyscallConn()
	if err != nil {
		return &PacketSocket{conn: conn}, nil
	}
	isV6 := false
	_ = rawConn.Control(func(f uintptr) {
		if sa, e := unix.Getsockname(int(f)); e == nil {
			if _, ok := sa.(*unix.SockaddrInet6); ok {
				isV6 = true
			}
		}
	})
	return &PacketSocket{conn: conn, rawConn: rawConn, isV6: isV6}, nil
}

// NewPacketSocketFromPacketConn 兼容由外部 Dialer（如 mihomo TUN / dialer-proxy）返回的 net.PacketConn：
// 若底层为 *net.UDPConn 则自动启用全速 Linux UDP GSO + sendmmsg/recvmmsg，否则无缝兼容标准 PacketConn。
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
		return n, normalizeAddrPort(ap), nil
	}
	n, addr, err := s.pconn.ReadFrom(buf)
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	return n, netAddrToAddrPort(addr), nil
}

func netAddrToAddrPort(addr net.Addr) netip.AddrPort {
	if ua, ok := addr.(*net.UDPAddr); ok && ua != nil {
		return normalizeAddrPort(ua.AddrPort())
	}
	if addr != nil {
		if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
			return normalizeAddrPort(ap)
		}
	}
	return netip.AddrPort{}
}

// ReadBatch 批量读取最多 len(pkts) 个 UDP 报文。
// 先阻塞读第 1 个包（走标准 Go runtime netpoller，支持 SetReadDeadline 与 Close 唤醒），
// 再立刻用非阻塞 recvmmsg(MSG_DONTWAIT) 一口抽干内核队列中的后续待收报文！
func (s *PacketSocket) ReadBatch(pkts []BatchPacket) (int, error) {
	if len(pkts) == 0 {
		return 0, nil
	}
	if s.conn == nil {
		n, ap, err := s.ReadOne(pkts[0].Buf)
		if err != nil {
			return 0, err
		}
		pkts[0].N = n
		pkts[0].Addr = ap
		return 1, nil
	}
	n, ap, err := s.conn.ReadFromUDPAddrPort(pkts[0].Buf)
	if err != nil {
		return 0, err
	}
	pkts[0].N = n
	pkts[0].Addr = normalizeAddrPort(ap)
	if len(pkts) == 1 || s.rawConn == nil {
		return 1, nil
	}

	// 尝试单次非阻塞 recvmmsg 批量抽干剩余已在内核缓冲中的报文（严格在 RawConn.Control 有效期内使用 fd）
	batchCap := len(pkts) - 1
	if batchCap > MaxBatchSize {
		batchCap = MaxBatchSize
	}
	sc := rxBatchScratchPool.Get().(*rxBatchScratch)
	for i := 0; i < batchCap; i++ {
		b := pkts[i+1].Buf
		sc.iovs[i].Base = &b[0]
		sc.iovs[i].SetLen(len(b))
		sc.msgs[i].Hdr.Name = (*byte)(unsafe.Pointer(&sc.addrs[i]))
		sc.msgs[i].Hdr.Namelen = unix.SizeofSockaddrAny
		sc.msgs[i].Hdr.Iov = &sc.iovs[i]
		sc.msgs[i].Hdr.Iovlen = 1
		sc.msgs[i].Hdr.Control = nil
		sc.msgs[i].Hdr.Controllen = 0
		sc.msgs[i].Hdr.Flags = 0
		sc.msgs[i].Len = 0
	}

	sc.batchCap = batchCap
	sc.r1 = 0
	sc.errno = 0
	ctrlErr := s.rawConn.Control(sc.ctrlFn)
	runtime.KeepAlive(pkts)
	got := 0
	if ctrlErr == nil && sc.errno == 0 && int(sc.r1) > 0 {
		got = int(sc.r1)
		for i := 0; i < got; i++ {
			pkts[i+1].N = int(sc.msgs[i].Len)
			pkts[i+1].Addr = rawSockaddrToAddrPort(&sc.addrs[i])
		}
	}
	for i := 0; i < batchCap; i++ {
		sc.iovs[i].Base = nil
		sc.msgs[i].Hdr.Name = nil
		sc.msgs[i].Hdr.Iov = nil
	}
	rxBatchScratchPool.Put(sc)
	return 1 + got, nil
}

// WriteBatch 优先通过 Linux 原生零拷贝 UDP GSO (UDP_SEGMENT) 将连续等长同目标报文单次交由内核切片发出，
// 降低单核路由/conntrack/qdisc 开销 50%+；对异长/多目标或不支持 GSO 的宿主机自动无缝回落 sendmmsg！
func (s *PacketSocket) WriteBatch(pkts []BatchPacket) (int, error) {
	if len(pkts) == 0 {
		return 0, nil
	}
	if len(pkts) == 1 || s.rawConn == nil || s.conn == nil {
		sent := 0
		for i := range pkts {
			if err := s.WriteOne(pkts[i].Buf[:pkts[i].N], pkts[i].Addr); err != nil {
				return sent, err
			}
			sent++
		}
		return sent, nil
	}

	sc := txBatchScratchPool.Get().(*txBatchScratch)
	defer func() {
		for i := range sc.iovs {
			sc.iovs[i].Base = nil
			sc.msgs[i].Hdr.Name = nil
			sc.msgs[i].Hdr.Iov = nil
		}
		sc.gsoMsg.Name = nil
		sc.gsoMsg.Iov = nil
		sc.gsoMsg.Control = nil
		sc.sock = nil
		sc.pkts = nil
		txBatchScratchPool.Put(sc)
	}()

	sc.sock = s
	sc.pkts = pkts
	sc.off = 0
	sc.totalSent = 0
	for sc.off < len(pkts) {
		sc.fallbackCount = 0
		sc.stopBatch = false
		ctrlErr := s.rawConn.Control(sc.ctrlFn)
		runtime.KeepAlive(pkts)
		if ctrlErr != nil {
			return sc.totalSent, ctrlErr
		}
		if sc.fallbackCount > 0 {
			for i := 0; i < sc.fallbackCount; i++ {
				p := &pkts[sc.off+i]
				if _, err := s.conn.WriteToUDPAddrPort(p.Buf[:p.N], p.Addr); err != nil {
					return sc.totalSent, err
				}
				sc.totalSent++
			}
			sc.off += sc.fallbackCount
			continue
		}
		if sc.stopBatch {
			break
		}
	}
	return sc.totalSent, nil
}

// countGSOGroup 计算 pkts 开头可合并为单次 UDP_SEGMENT 发送的连续同目标报文数：
// Linux UDP GSO 要求前 n-1 个分段严格等长 (segSize)，最后 1 个分段 <= segSize，且总长 <= 60000。
func (s *PacketSocket) countGSOGroup(pkts []BatchPacket) int {
	if len(pkts) < 2 {
		return 0
	}
	segSize := pkts[0].N
	if segSize < 256 || segSize > MaxPacketBufSize {
		return 0
	}
	addr := pkts[0].Addr
	limit := len(pkts)
	if limit > maxGSOSegs {
		limit = maxGSOSegs
	}
	totalBytes := segSize
	cnt := 1
	for i := 1; i < limit; i++ {
		if pkts[i].Addr != addr || pkts[i].N <= 0 || pkts[i].N > segSize {
			break
		}
		if totalBytes+pkts[i].N > 60000 {
			break
		}
		totalBytes += pkts[i].N
		cnt++
		// 若当前包比 segSize 短，它只能作为本 GSO 组的最后一个分段
		if pkts[i].N < segSize {
			break
		}
	}
	if cnt < 2 {
		return 0
	}
	return cnt
}

func (s *PacketSocket) writeGSOGroup(fd uintptr, sc *txBatchScratch, group []BatchPacket) error {
	segSize := uint16(group[0].N)
	n := len(group)
	for i := 0; i < n; i++ {
		b := group[i].Buf[:group[i].N]
		sc.iovs[i].Base = &b[0]
		sc.iovs[i].SetLen(len(b))
	}
	nlen := fillRawSockaddr(&sc.addrs[0], group[0].Addr, s.isV6)

	cmsgSpace := unix.CmsgSpace(2)
	for i := 0; i < cmsgSpace; i++ {
		sc.gsoCmsg[i] = 0
	}
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&sc.gsoCmsg[0]))
	hdr.Level = unix.SOL_UDP
	hdr.Type = unix.UDP_SEGMENT
	hdr.SetLen(unix.CmsgLen(2))
	*(*uint16)(unsafe.Pointer(&sc.gsoCmsg[unix.SizeofCmsghdr])) = segSize

	sc.gsoMsg.Name = (*byte)(unsafe.Pointer(&sc.addrs[0]))
	sc.gsoMsg.Namelen = nlen
	sc.gsoMsg.Iov = &sc.iovs[0]
	sc.gsoMsg.SetIovlen(n)
	sc.gsoMsg.Control = &sc.gsoCmsg[0]
	sc.gsoMsg.SetControllen(cmsgSpace)
	sc.gsoMsg.Flags = 0

	for {
		_, _, errno := unix.Syscall(
			unix.SYS_SENDMSG,
			fd,
			uintptr(unsafe.Pointer(&sc.gsoMsg)),
			0,
		)
		runtime.KeepAlive(group)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		return nil
	}
}

func isGSOUnsupportedErr(err error) bool {
	return err == syscall.EIO ||
		err == syscall.EINVAL ||
		err == syscall.ENOPROTOOPT ||
		err == syscall.EOPNOTSUPP ||
		err == syscall.EMSGSIZE
}

// WriteOne 发送单个 UDP 报文。
func (s *PacketSocket) WriteOne(b []byte, addr netip.AddrPort) error {
	if s.conn != nil {
		_, err := s.conn.WriteToUDPAddrPort(b, addr)
		return err
	}
	_, err := s.pconn.WriteTo(b, net.UDPAddrFromAddrPort(addr))
	return err
}

func normalizeAddrPort(ap netip.AddrPort) netip.AddrPort {
	if ap.Addr().Is4In6() {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return ap
}

func htons(v uint16) uint16 {
	return (v << 8) | (v >> 8)
}

func fillRawSockaddr(dst *unix.RawSockaddrAny, ap netip.AddrPort, sockIsV6 bool) uint32 {
	addr := ap.Addr()
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if addr.Is4() && !sockIsV6 {
		sa := (*unix.RawSockaddrInet4)(unsafe.Pointer(dst))
		*sa = unix.RawSockaddrInet4{
			Family: unix.AF_INET,
			Port:   htons(ap.Port()),
			Addr:   addr.As4(),
		}
		return unix.SizeofSockaddrInet4
	}
	// IPv6 目标，或在 Linux 双栈 AF_INET6 Socket 上发往 IPv4 目标（As16 自动产生 ::ffff:a.b.c.d）
	sa := (*unix.RawSockaddrInet6)(unsafe.Pointer(dst))
	*sa = unix.RawSockaddrInet6{
		Family: unix.AF_INET6,
		Port:   htons(ap.Port()),
		Addr:   addr.As16(),
	}
	return unix.SizeofSockaddrInet6
}

func rawSockaddrToAddrPort(raw *unix.RawSockaddrAny) netip.AddrPort {
	switch raw.Addr.Family {
	case unix.AF_INET:
		sa := (*unix.RawSockaddrInet4)(unsafe.Pointer(raw))
		return netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), htons(sa.Port))
	case unix.AF_INET6:
		sa := (*unix.RawSockaddrInet6)(unsafe.Pointer(raw))
		a := netip.AddrFrom16(sa.Addr)
		if a.Is4In6() {
			a = a.Unmap()
		}
		return netip.AddrPortFrom(a, htons(sa.Port))
	default:
		return netip.AddrPort{}
	}
}
