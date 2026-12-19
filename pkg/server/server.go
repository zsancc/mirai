package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	"github.com/zsancc/mirai/pkg/obfs"
	"github.com/zsancc/mirai/pkg/protocol"
	"github.com/zsancc/mirai/pkg/sysmem"
	"github.com/zsancc/mirai/pkg/udpproto"
)

// UDPConfig 定义可选的 mirai-udp 服务端传输配置（留 0 的参数均由 sysmem 按宿主机/cgroup 真实内存自动推导）。
type UDPConfig struct {
	CCMode            string
	ForceCC           bool
	MaxSendMbps       uint32
	MaxRecvMbps       uint32
	MTU               int
	MaxConnWindowMB   int
	MaxStreamWindowMB int
	SockBufKB         int
	IdleTimeout       time.Duration
}

// Config 定义轻量多用户服务端运行配置（支持纯 TCP、纯 UDP 或 TCP+UDP 双栈共存）。
type Config struct {
	ListenAddr           string            `json:"listen,omitempty"`
	UDPListenAddr        string            `json:"udp_listen,omitempty"`               // 可选 UDP 监听地址（支持逗号分隔多口，如 ":55891" 或 ":55524,:55525"）
	UDPCCMode            string            `json:"udp_cc,omitempty"`                   // "mirai"(默认自研统一融合流控) 或 "brutal"
	UDPForceCC           bool              `json:"udp_force_cc,omitempty"`             // 是否强制使用服务端拥塞模式
	UDPMaxSendMbps       uint32            `json:"udp_max_send_mbps,omitempty"`        // 服务端下行软目标/上限 Mbps（0 全自动探测）
	UDPMaxRecvMbps       uint32            `json:"udp_max_recv_mbps,omitempty"`        // 服务端上行上限 Mbps（0 不限）
	UDPMTU               int               `json:"udp_mtu,omitempty"`                  // UDP 安全 MTU（默认 1350）
	UDPMaxConnWindowMB   int               `json:"udp_max_conn_window_mb,omitempty"`   // 单会话最大接收窗口 MB（0=按真实内存自适应）
	UDPMaxStreamWindowMB int               `json:"udp_max_stream_window_mb,omitempty"` // 单流最大接收窗口 MB（0=按总窗 3/4 自动推导）
	UDPSockBufKB         int               `json:"udp_sock_buf_kb,omitempty"`          // 内核 UDP 收发缓冲 KB（0=按内存档位自动推导）
	UDPIdleTimeoutSec    int               `json:"udp_idle_timeout_sec,omitempty"`     // UDP 会话空闲超时秒数（0=默认 120s）
	TCPIdleTimeoutSec    int               `json:"tcp_idle_timeout_sec,omitempty"`     // TCP 热池空闲超时秒数（0=默认 90s）
	MemoryLimitMB        int               `json:"memory_limit_mb,omitempty"`          // 显式指定内存档位 MB（0=自动读取 Linux cgroup v1/v2 + /proc/meminfo）
	PrivateKeyHex        string            `json:"private_key"`
	PublicKeyHex         string            `json:"public_key"`
	Users                []UserConfig      `json:"users"`
	AdminListenAddr      string            `json:"admin_listen,omitempty"` // 建议仅绑 127.0.0.1:xxxx
	AdminToken           string            `json:"admin_token,omitempty"`
	ObfsSeed             string            `json:"obfs_seed,omitempty"`
	CongestionControl    string            `json:"congestion_control,omitempty"` // ""/"auto"(自动: mirai > bbr > 默认)、"mirai"、"bbr"、"off"
	HandshakeTimeout     time.Duration     `json:"-"`
	DialTimeout          time.Duration     `json:"-"`
	ReusableIdleTTL      time.Duration     `json:"-"`
	DrainConfig          *obfs.DrainConfig `json:"-"`
}

// Server 为独立部署的极简多用户数据面服务端（TCP+UDP 双栈统一用户管理与流量统计）。
type Server struct {
	privKey     []byte
	pubKey      []byte
	obfsSeed    string
	profile     obfs.Profile
	memProfile  sysmem.Profile
	users       *UserManager
	replayCache *mcrypto.ReplayCache
	targetCC    string
	udpCfg      UDPConfig
	dialer      *net.Dialer
	hsTimeout   time.Duration
	idleTTL     time.Duration
	drainCfg    obfs.DrainConfig

	mu       sync.Mutex
	listener net.Listener
	pending  map[net.Conn]struct{} // 握手期间尚未登记到用户表的连接
	udpSrv   *udpproto.UDPServer
	wg       sync.WaitGroup
	closed   bool
}

func New(cfg Config) (*Server, error) {
	priv, err := mcrypto.ParseKeyHex(cfg.PrivateKeyHex)
	if err != nil {
		return nil, fmt.Errorf("mirai/server: invalid private_key: %w", err)
	}
	derivedPub, err := mcrypto.PublicKeyFromPrivate(priv)
	if err != nil {
		return nil, fmt.Errorf("mirai/server: derive public_key: %w", err)
	}
	var pub []byte
	if cfg.PublicKeyHex == "" {
		pub = derivedPub
	} else {
		pub, err = mcrypto.ParseKeyHex(cfg.PublicKeyHex)
		if err != nil {
			return nil, fmt.Errorf("mirai/server: invalid public_key: %w", err)
		}
		if subtle.ConstantTimeCompare(pub, derivedPub) != 1 {
			return nil, fmt.Errorf("mirai/server: public_key does not match private_key")
		}
	}
	um, err := NewUserManager(cfg.Users)
	if err != nil {
		return nil, err
	}
	hsTimeout := cfg.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 15 * time.Second
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	idleTTL := cfg.ReusableIdleTTL
	if idleTTL <= 0 && cfg.TCPIdleTimeoutSec > 0 {
		idleTTL = time.Duration(cfg.TCPIdleTimeoutSec) * time.Second
	}
	if idleTTL <= 0 {
		idleTTL = 90 * time.Second
	}
	udpIdleTTL := 120 * time.Second
	if cfg.UDPIdleTimeoutSec > 0 {
		udpIdleTTL = time.Duration(cfg.UDPIdleTimeoutSec) * time.Second
	} else if cfg.ReusableIdleTTL > 0 {
		udpIdleTTL = cfg.ReusableIdleTTL
	}
	drainCfg := obfs.DefaultDrainConfig()
	if cfg.DrainConfig != nil {
		drainCfg = *cfg.DrainConfig
	}

	memProf := sysmem.Resolve(cfg.MemoryLimitMB)

	return &Server{
		pending:     make(map[net.Conn]struct{}),
		privKey:     priv,
		pubKey:      pub,
		obfsSeed:    cfg.ObfsSeed,
		profile:     obfs.DeriveProfile(pub, cfg.ObfsSeed),
		memProfile:  memProf,
		users:       um,
		replayCache: mcrypto.NewReplayCache(memProf.ReplayCacheCap, 15*time.Minute),
		targetCC:    ResolveCongestionControl(cfg.CongestionControl),
		udpCfg: UDPConfig{
			CCMode:            cfg.UDPCCMode,
			ForceCC:           cfg.UDPForceCC,
			MaxSendMbps:       cfg.UDPMaxSendMbps,
			MaxRecvMbps:       cfg.UDPMaxRecvMbps,
			MTU:               cfg.UDPMTU,
			MaxConnWindowMB:   cfg.UDPMaxConnWindowMB,
			MaxStreamWindowMB: cfg.UDPMaxStreamWindowMB,
			SockBufKB:         cfg.UDPSockBufKB,
			IdleTimeout:       udpIdleTTL,
		},
		dialer:    &net.Dialer{Timeout: dialTimeout},
		hsTimeout: hsTimeout,
		idleTTL:   idleTTL,
		drainCfg:  drainCfg,
	}, nil
}

// MemoryProfile 返回当前服务端自动探测/解析得到的内存自适应档位。
func (s *Server) MemoryProfile() sysmem.Profile {
	return s.memProfile
}

// UserManager 返回内部用户管理器，便于热重载、踢人及挂载本机管理 HTTP 接口。
func (s *Server) UserManager() *UserManager {
	return s.users
}

// SelectedCongestionControl 返回当前服务端为单 Socket 解析出的目标内核拥塞控制名（空字符串表示跟随宿主机默认）。
func (s *Server) SelectedCongestionControl() string {
	return s.targetCC
}

// Serve 在指定 net.Listener 上启动接收循环。
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	s.listener = ln
	s.mu.Unlock()

	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if tc, ok := unwrapTCPConn(conn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(30 * time.Second)
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return nil
		}
		s.pending[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(c)
		}(conn)
	}
}

// Close 停止监听并踢出所有存量连接，等待工作协程干净退出。
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.listener
	us := s.udpSrv
	pending := s.pending
	s.pending = nil
	s.mu.Unlock()
	for c := range pending {
		_ = c.Close()
	}

	var err error
	if ln != nil {
		err = ln.Close()
	}
	if us != nil {
		if uerr := us.Close(); err == nil {
			err = uerr
		}
	}
	s.users.CloseAll()
	s.wg.Wait()
	return err
}

func (s *Server) handleConn(raw net.Conn) {
	defer raw.Close()

	_ = raw.SetDeadline(time.Now().Add(s.hsTimeout))
	stream, res, err := protocol.ServerHandshake(raw, protocol.ServerHandshakeOptions{
		ServerPrivateKey: s.privKey,
		ServerPublicKey:  s.pubKey,
		Authenticator:    s.users,
		ReplayCache:      s.replayCache,
		Profile:          &s.profile,
	})
	if err != nil {
		var hErr *protocol.HandshakeError
		if errors.As(err, &hErr) && hErr.ShouldDrain {
			obfs.DrainAfterError(raw, s.drainCfg)
		}
		s.mu.Lock()
		delete(s.pending, raw)
		s.mu.Unlock()
		return
	}
	_ = raw.SetDeadline(time.Time{})

	// 从握手集合原子移交到用户表，关服时不能漏掉刚刚完成握手的连接。
	s.mu.Lock()
	delete(s.pending, raw)
	if s.closed {
		s.mu.Unlock()
		return
	}
	handle, ok := s.users.AcquireConn(res.UserID, stream)
	s.mu.Unlock()
	if !ok {
		_ = stream.Close()
		return
	}
	defer handle.Release()
	defer stream.Close()

	// 零协程、零定时器：建连瞬间仅执行一次轻量 setsockopt(TCP_CONGESTION)，兼容 KVM 与无特权 LXC/Docker
	attachCongestionControl(raw, s.targetCC)

	switch res.Mode {
	case protocol.ModeTCP:
		s.handleTCP(stream, res.TargetAddr, res.EarlyData, handle)
	case protocol.ModeUDP:
		s.handleUDP(stream, handle)
	case protocol.ModeReusable:
		s.handleReusable(stream, res, handle)
	}
}

// closeWithSession 在踢人或关服时中断上游双向 I/O。普通 EOF 只半关闭，
// 复用隧道在每个代次退出时注销回调，不持有上一代的连接。
func closeWithSession(ctx context.Context, c io.Closer) func() {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	return func() {
		if stop() {
			_ = c.Close()
		}
	}
}

// 半关闭后上行协程继续观察客户端是否完全断开。下行若先结束，必须在
// 回送 END 前停止这次读，否则会吃掉下一代的 OPEN。不能打断仍正常上传的读。
type halfCloseWatch struct {
	mu       sync.Mutex
	finished bool
	waiting  chan struct{}
}

func (h *halfCloseWatch) wait(client *protocol.StreamConn, dst net.Conn) bool {
	h.mu.Lock()
	if h.finished {
		h.mu.Unlock()
		return true
	}
	h.waiting = make(chan struct{})
	h.mu.Unlock()
	defer close(h.waiting)

	for {
		ft, _, _, err := client.ReadFrameWithEpoch()
		if err == nil && ft == protocol.FrameKeepAlive {
			continue
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() && !client.Corrupted() {
			return true
		}
		// 已收到上传方向的结束帧，此后物理 EOF、CLOSE 或异常都应释放源站。
		_ = dst.Close()
		return false
	}
}

func (h *halfCloseWatch) finish(client *protocol.StreamConn) {
	h.mu.Lock()
	h.finished = true
	waiting := h.waiting
	h.mu.Unlock()
	if waiting != nil {
		if err := client.SetReadDeadline(time.Now()); err != nil {
			_ = client.Close()
		}
		<-waiting
		_ = client.SetReadDeadline(time.Time{})
	}
}

func (s *Server) handleTCP(clientConn *protocol.StreamConn, target protocol.Address, earlyData []byte, handle *UserSessionHandle) {
	dst, err := s.dialer.DialContext(handle.ctx, "tcp", target.String())
	if err != nil {
		return
	}
	defer closeWithSession(handle.ctx, dst)()
	if tc, ok := dst.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	// 0-RTT 首包捎带数据立刻直达目标
	if len(earlyData) > 0 {
		handle.Limit(len(earlyData))
		nw, err := dst.Write(earlyData)
		if nw > 0 {
			handle.AddUpload(int64(nw))
		}
		if err != nil {
			return
		}
	}

	var watch halfCloseWatch
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := copyTrackedErr(dst, clientConn, handle.AddUpload, handle.Limit); err != nil {
			// 客户端连接异常中断或被服务端主动踢人关闭，立即关闭上游唤醒阻塞中的静默源站 dst.Read
			_ = dst.Close()
			return
		}
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		watch.wait(clientConn, dst)
	}()
	go func() {
		defer wg.Done()
		copyTracked(clientConn, dst, handle.AddDownload, handle.Limit)
		watch.finish(clientConn)
		_ = clientConn.CloseWrite()
	}()
	wg.Wait()
}

// drainReusableEpoch 在上游建连/写入异常时安全消费当前逻辑流代次的剩余帧，保证底层热隧道不失步、不断连。
func drainReusableEpoch(clientConn *protocol.StreamConn, epoch uint8) bool {
	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	buf := *bufPtr

	_ = clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer clientConn.SetReadDeadline(time.Time{})
	for {
		ft, ep, _, err := clientConn.ReadFrameInto(buf)
		if err != nil {
			return false
		}
		if ft == protocol.FrameClose {
			return false
		}
		if ft == protocol.FrameKeepAlive {
			continue
		}
		if ep != 0 && ep != epoch {
			continue
		}
		if ft == protocol.FrameStreamEnd || ft == protocol.FrameStreamReset {
			return true
		}
	}
}

// handleReusable 服务惰性短保活串行复用隧道：
// 每次仅服务 1 个目标（0 跨流队头阻塞），通过 1B 帧头 epoch + FrameStreamReset 支持客户端主动关连接后仍 100% 安全复用！
func (s *Server) handleReusable(clientConn *protocol.StreamConn, first protocol.HandshakeResult, handle *UserSessionHandle) {
	runOne := func(curEpoch uint8, target protocol.Address, earlyData []byte) bool {
		dst, err := s.dialer.DialContext(handle.ctx, "tcp", target.String())
		if err != nil {
			if e := clientConn.EndLogicalStream(curEpoch); e != nil {
				return false
			}
			return drainReusableEpoch(clientConn, curEpoch)
		}
		defer closeWithSession(handle.ctx, dst)()
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}

		if len(earlyData) > 0 {
			handle.Limit(len(earlyData))
			nw, err := dst.Write(earlyData)
			if nw > 0 {
				handle.AddUpload(int64(nw))
			}
			if err != nil {
				_ = dst.Close()
				if e := clientConn.EndLogicalStream(curEpoch); e != nil {
					return false
				}
				return drainReusableEpoch(clientConn, curEpoch)
			}
		}

		var watch halfCloseWatch
		var upOK bool
		var downOK bool
		var wg sync.WaitGroup
		wg.Add(2)

		// 上行（空闲/小流仅占 4KB，遇到大帧自动无锁读满）：正常收 FrameStreamEnd 半关目标；收 FrameStreamReset 秒关目标立刻释放下行
		go func() {
			defer wg.Done()
			dstBroken := false
			for {
				ft, ep, payload, err := clientConn.ReadFrameWithEpoch()
				if err != nil {
					_ = dst.Close()
					return
				}
				if ft == protocol.FrameKeepAlive {
					continue
				}
				if ft == protocol.FrameClose {
					_ = dst.Close()
					return
				}
				if ep != 0 && ep != curEpoch {
					continue
				}
				switch ft {
				case protocol.FrameData:
					if len(payload) > 0 && !dstBroken {
						handle.Limit(len(payload))
						nw, werr := dst.Write(payload)
						if nw > 0 {
							handle.AddUpload(int64(nw))
						}
						if werr != nil {
							dstBroken = true
							_ = dst.Close()
						}
					}
				case protocol.FrameStreamEnd:
					if tc, ok := dst.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
					upOK = watch.wait(clientConn, dst)
					return
				case protocol.FrameStreamReset:
					_ = dst.Close()
					upOK = true
					return
				default:
					_ = dst.Close()
					return
				}
			}
		}()

		// 下行（按需分级缓冲：小流 4KB，连续满读自动升 32KB）：目标正常 EOF 或客户端 Reset 均干净回发 FrameStreamEnd(curEpoch)
		go func() {
			defer wg.Done()
			bufPtr := smallCopyBufPool.Get().(*[]byte)
			isBulk := false
			defer func() {
				if isBulk {
					copyBufPool.Put(bufPtr)
				} else {
					smallCopyBufPool.Put(bufPtr)
				}
			}()
			buf := *bufPtr
			fullStreak := 0

			for {
				nr, er := dst.Read(buf)
				if nr > 0 {
					handle.Limit(nr)
					nw, ew := clientConn.WriteForEpoch(buf[:nr], curEpoch)
					if nw > 0 {
						handle.AddDownload(int64(nw))
					}
					if ew != nil {
						_ = clientConn.Close()
						return
					}
					if !isBulk {
						if nr == len(buf) {
							fullStreak++
							if fullStreak >= 2 {
								smallCopyBufPool.Put(bufPtr)
								bufPtr = copyBufPool.Get().(*[]byte)
								buf = *bufPtr
								isBulk = true
							}
						} else {
							fullStreak = 0
						}
					}
				}
				if er != nil {
					watch.finish(clientConn)
					downOK = clientConn.EndLogicalStream(curEpoch) == nil
					return
				}
			}
		}()

		wg.Wait()
		return upOK && downOK
	}

	if first.HasTarget {
		if !runOne(1, first.TargetAddr, first.EarlyData) {
			return
		}
	}

	for {
		// 空闲等待期间立刻释放读缓冲归还 sync.Pool（空闲连接 0 读缓冲占用）
		clientConn.ReleaseIdleReadBuf()
		_ = clientConn.SetReadDeadline(time.Now().Add(s.idleTTL))
		ft, ep, payload, err := clientConn.ReadFrameWithEpoch()
		if err != nil {
			return
		}
		_ = clientConn.SetReadDeadline(time.Time{})

		switch ft {
		case protocol.FrameOpenTarget:
			target, early, err := protocol.DecodeOpenTarget(payload)
			if err != nil {
				return
			}
			if ep == 0 {
				ep = 1
			}
			if !runOne(ep, target, early) {
				return
			}
		case protocol.FrameKeepAlive, protocol.FrameStreamEnd, protocol.FrameStreamReset:
			continue
		case protocol.FrameClose:
			return
		default:
			return
		}
	}
}

func (s *Server) handleUDP(clientConn *protocol.StreamConn, handle *UserSessionHandle) {
	tunnel := protocol.NewUDPTunnelConn(clientConn)
	udpSock, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return
	}
	defer closeWithSession(handle.ctx, udpSock)()

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		buf := make([]byte, 64*1024)
		for {
			n, from, err := udpSock.ReadFrom(buf)
			if err != nil {
				return
			}
			handle.Limit(n)
			handle.AddDownload(int64(n))
			if _, err := tunnel.WriteTo(buf[:n], from); err != nil {
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		buf := make([]byte, 64*1024)
		for {
			n, dstAddr, err := tunnel.ReadPacket(buf)
			if err != nil {
				_ = udpSock.Close()
				return
			}
			handle.Limit(n)
			handle.AddUpload(int64(n))

			raddr, err := net.ResolveUDPAddr("udp", dstAddr.String())
			if err != nil {
				continue
			}
			if _, err := udpSock.WriteTo(buf[:n], raddr); err != nil {
				return
			}
		}
	}()

	wg.Wait()
}

var (
	smallCopyBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 4*1024)
			return &b
		},
	}
	copyBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 64*1024)
			return &b
		},
	}
)

func copyTracked(dst io.Writer, src io.Reader, addBytes func(int64), limit func(int)) {
	_ = copyTrackedErr(dst, src, addBytes, limit)
}

// copyTrackedErr 采用按需分级池化缓冲：低流量/长挂机连接仅占 4KB，连续 2 次满读自动秒升 64KB（触发双帧合并单次 syscall 写出）！
func copyTrackedErr(dst io.Writer, src io.Reader, addBytes func(int64), limit func(int)) error {
	bufPtr := smallCopyBufPool.Get().(*[]byte)
	isBulk := false
	defer func() {
		if isBulk {
			copyBufPool.Put(bufPtr)
		} else {
			smallCopyBufPool.Put(bufPtr)
		}
	}()
	buf := *bufPtr
	fullStreak := 0

	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			if limit != nil {
				limit(nr)
			}
			nw, ew := dst.Write(buf[:nr])
			if nw > 0 && addBytes != nil {
				addBytes(int64(nw))
			}
			if ew != nil {
				return ew
			}
			if nr != nw {
				return io.ErrShortWrite
			}
			if !isBulk {
				if nr == len(buf) {
					fullStreak++
					if fullStreak >= 2 {
						smallCopyBufPool.Put(bufPtr)
						bufPtr = copyBufPool.Get().(*[]byte)
						buf = *bufPtr
						isBulk = true
					}
				} else {
					fullStreak = 0
				}
			}
		}
		if er != nil {
			if errors.Is(er, io.EOF) {
				return nil
			}
			return er
		}
	}
}

func unwrapTCPConn(c net.Conn) (*net.TCPConn, bool) {
	for c != nil {
		if tc, ok := c.(*net.TCPConn); ok {
			return tc, true
		}
		if u, ok := c.(interface{ Unwrap() net.Conn }); ok {
			c = u.Unwrap()
			continue
		}
		break
	}
	return nil, false
}
