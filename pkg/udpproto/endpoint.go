package udpproto

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	"github.com/zsancc/mirai/pkg/obfs"
	"github.com/zsancc/mirai/pkg/protocol"
)

// ==================== 服务端：O(1) 加密 ConnID 路由 + 100% 静默反探测 ====================

const (
	udpHandshakeQueueCap = 256 // 有界异步握手队列上限，防公网垃圾扫描洪水挤占数据面
	udpHandshakeWorkers  = 4   // 异步 X25519 握手 worker 数量
)

type cachedHandshake struct {
	reqPacket  []byte
	respPacket []byte
	createdAt  int64
}

type pendingUDPHandshake struct {
	sock  *PacketSocket
	from  netip.AddrPort
	raw   []byte
	nowNs int64
}

// UDPServerConfig 定义服务端 UDP 监听与多用户会话配置。
type UDPServerConfig struct {
	ServerPrivateKey    []byte
	ServerPublicKey     []byte
	ObfsSeed            string
	Authenticator       protocol.UserAuthenticator
	ReplayCache         *mcrypto.ReplayCache
	DefaultCCMode       uint8
	ForceCCMode         bool
	MaxSendMbps         uint32 // 服务端下行目标/上限 Mbps（0 不限）
	MaxRecvMbps         uint32
	MTU                 int
	MaxConnRecvWindow   uint64
	MaxStreamRecvWindow uint64
	MaxStreamSendQueue  int    // 单流写队列上限（0 由会话按窗口推导）
	MaxSentRingCap      int    // 发送在途环槽上限（0 默认 32768，小机如 8192）
	TotalWindowBudget   uint64 // 多会话共享全局接收/在途窗口预算（0 不做多会话缩窗）
	MaxCwndBytes        int
	SockBufBytes        int
	IdleTimeout         time.Duration

	// 接入回调：返回可选的会话流量统计与限速钩子；返回 false 则拒绝并静默丢弃
	OnSessionAccept func(userID string, sess *Session) (hooks SessionHooks, ok bool)
}

type SessionHooks struct {
	OnNewStream      func(*Stream)
	OnDatagram       func(flowID uint64, addr protocol.Address, payload []byte)
	OnUpload         func(int64)
	OnDownload       func(int64)
	OnRateLimit      func(int)
	OnRateLimitDelay func(int) time.Duration
	OnClose          func(connID uint64)
}

// UDPServer 管理单（或多）UDP 端口上的全部加密会话，
// 热路径 O(1) 定位会话，所有未认证/探测/重放包 100% 静默丢弃（0 回包）。
type UDPServer struct {
	cfg       UDPServerConfig
	profile   obfs.Profile
	cidMasker *CIDMasker

	sessMu         sync.RWMutex
	sessions       map[uint64]*Session
	activeSessions atomic.Int64

	hsMu     sync.Mutex
	recentHS map[[12]byte]*cachedHandshake
	hsQueue  chan pendingUDPHandshake

	socksMu sync.Mutex
	socks   []*PacketSocket
	wg      sync.WaitGroup
	done    chan struct{}
	closed  bool
}

func NewUDPServer(cfg UDPServerConfig) (*UDPServer, error) {
	if len(cfg.ServerPrivateKey) != mcrypto.KeySize || len(cfg.ServerPublicKey) != mcrypto.KeySize {
		return nil, mcrypto.ErrInvalidKeyLength
	}
	if cfg.Authenticator == nil {
		return nil, errors.New("mirai/udpproto: authenticator is required")
	}
	profile := obfs.DeriveProfile(cfg.ServerPublicKey, cfg.ObfsSeed)
	masker, err := NewCIDMasker(cfg.ServerPublicKey, cfg.ObfsSeed)
	if err != nil {
		return nil, err
	}
	if cfg.ReplayCache == nil {
		cfg.ReplayCache = mcrypto.NewReplayCache(256*1024, 15*time.Minute)
	}
	if cfg.MTU < MinMTU || cfg.MTU > MaxMTU {
		cfg.MTU = DefaultMTU
	}
	if cfg.SockBufBytes <= 0 {
		cfg.SockBufBytes = 8 * 1024 * 1024
	}
	srv := &UDPServer{
		cfg:       cfg,
		profile:   profile,
		cidMasker: masker,
		sessions:  make(map[uint64]*Session),
		recentHS:  make(map[[12]byte]*cachedHandshake),
		hsQueue:   make(chan pendingUDPHandshake, udpHandshakeQueueCap),
		done:      make(chan struct{}),
	}
	srv.wg.Add(udpHandshakeWorkers)
	for i := 0; i < udpHandshakeWorkers; i++ {
		go srv.handshakeWorker()
	}
	return srv, nil
}

func (s *UDPServer) handshakeWorker() {
	defer s.wg.Done()
	for {
		select {
		case <-s.done:
			return
		case job := <-s.hsQueue:
			s.handleHandshakeJob(job)
		}
	}
}

// ServeConn 在指定 *net.UDPConn 上启动批量收包与会话分发循环（可并发绑定多个端口支持 Port Hopping）。
func (s *UDPServer) ServeConn(conn *net.UDPConn) error {
	psock, err := NewPacketSocket(conn, s.cfg.SockBufBytes)
	if err != nil {
		return err
	}
	s.socksMu.Lock()
	if s.closed {
		s.socksMu.Unlock()
		_ = psock.Close()
		return net.ErrClosed
	}
	s.socks = append(s.socks, psock)
	s.socksMu.Unlock()

	pkts := make([]BatchPacket, MaxBatchSize)
	bufs := make([]*[]byte, MaxBatchSize)
	for i := range pkts {
		bufs[i] = AcquirePacketBuf()
		pkts[i].Buf = *bufs[i]
	}
	defer func() {
		for i := range bufs {
			ReleasePacketBuf(bufs[i])
		}
	}()

	var cidIn, cidOut [16]byte
	var rxPlain [MaxPacketBufSize]byte
	var rxAckScratch [MaxAckRanges]AckRange
	for {
		n, err := psock.ReadBatch(pkts)
		if err != nil {
			s.socksMu.Lock()
			closed := s.closed
			s.socksMu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		nowNs := time.Now().UnixNano()
		var pendingWake *Session
		for i := 0; i < n; i++ {
			if pkts[i].N < DataPacketOverhead {
				continue
			}
			sess, needWake := s.dispatchPacket(psock, pkts[i].Buf[:pkts[i].N], pkts[i].Addr, &cidIn, &cidOut, rxPlain[:0], rxAckScratch[:0], nowNs)
			if needWake && sess != nil {
				if pendingWake != nil && pendingWake != sess {
					pendingWake.wakeTx()
				}
				pendingWake = sess
			}
		}
		if pendingWake != nil {
			pendingWake.wakeTx()
		}
	}
}

func (s *UDPServer) dispatchPacket(sock *PacketSocket, raw []byte, from netip.AddrPort, cidIn, cidOut *[16]byte, scratch []byte, ackScratch []AckRange, nowNs int64) (*Session, bool) {
	// 1. 99.99% 数据面热路径：~5ns 零分配解掩码 ConnID 并 O(1) 查表直达会话
	cid := s.cidMasker.UnmaskCIDWithScratch(raw[:12], cidIn, cidOut)
	s.sessMu.RLock()
	sess := s.sessions[cid]
	s.sessMu.RUnlock()
	if sess != nil {
		needWake, _ := sess.HandleRawPacketBatchItem(raw, from, sock, scratch, ackScratch, nowNs)
		return sess, needWake
	}

	// 2. 未命中存量会话：仅当开头满足可打印 ASCII 前缀时才交给异步握手 worker（否则立刻静默丢弃！）
	pLen := s.profile.PrefixLen
	if len(raw) < pLen+32+2+mcrypto.TagSize+57+initialWindowsLen || !obfs.IsAllPrintableASCII(raw[:pLen]) {
		return nil, false
	}

	// 快路径检查是否为 10s 内丢包导致的合法 ClientHello 幂等重发
	var hsKey [12]byte
	copy(hsKey[:], raw[:min(12, len(raw))])
	s.hsMu.Lock()
	if cached, ok := s.recentHS[hsKey]; ok {
		if nowNs-cached.createdAt < int64(10*time.Second) && bytes.Equal(cached.reqPacket, raw) {
			resp := cached.respPacket
			s.hsMu.Unlock()
			_ = sock.WriteOne(resp, from)
			return nil, false
		}
		delete(s.recentHS, hsKey)
	}
	s.hsMu.Unlock()

	// 非阻塞投递到有界异步握手队列，把 X25519/HKDF/AEAD 彻底隔离出唯一收包热路径（满队列静默丢弃防 DoS）
	pktCopy := append([]byte(nil), raw...)
	select {
	case s.hsQueue <- pendingUDPHandshake{sock: sock, from: from, raw: pktCopy, nowNs: nowNs}:
	default:
	}
	return nil, false
}

func (s *UDPServer) handleHandshakeJob(job pendingUDPHandshake) {
	sock := job.sock
	raw := job.raw
	from := job.from
	nowNs := job.nowNs

	// 再次检查 10s 幂等重发缓存（防止同一客户端短时间重传的 2 个 ClientHello 都被排进队列）
	var hsKey [12]byte
	copy(hsKey[:], raw[:min(12, len(raw))])
	s.hsMu.Lock()
	if cached, ok := s.recentHS[hsKey]; ok {
		if nowNs-cached.createdAt < int64(10*time.Second) && bytes.Equal(cached.reqPacket, raw) {
			resp := cached.respPacket
			s.hsMu.Unlock()
			_ = sock.WriteOne(resp, from)
			return
		}
		delete(s.recentHS, hsKey)
	}
	s.hsMu.Unlock()

	// 计算本会话初始向对端通告的连接与单流接收窗口（考虑 TotalWindowBudget 动态并发缩窗），
	// 确保 ServerHello 协商承诺的额度与新会话实际接收窗口严格一致。
	srvMaxConnWin := s.cfg.MaxConnRecvWindow
	if srvMaxConnWin == 0 {
		srvMaxConnWin = defaultMaxConnRecvWindow
	}
	srvInitConnWin := srvMaxConnWin
	var effWinFn func() uint64
	if s.cfg.TotalWindowBudget > 0 {
		budget := s.cfg.TotalWindowBudget
		maxSingle := srvMaxConnWin
		calcShare := func(n int64) uint64 {
			if n <= 1 {
				return maxSingle
			}
			share := budget / uint64(n)
			if share < 1024*1024 {
				share = 1024 * 1024
			}
			if maxSingle > 0 && share > maxSingle {
				share = maxSingle
			}
			return share
		}
		if share := calcShare(s.activeSessions.Load() + 1); share < srvInitConnWin {
			srvInitConnWin = share
		}
		effWinFn = func() uint64 {
			return calcShare(s.activeSessions.Load())
		}
	}
	srvInitConnWin, srvInitStreamWin := initialWindows(srvInitConnWin, s.cfg.MaxStreamRecvWindow)

	// 解析、X25519+PSK 鉴权与防重放校验
	ctx, err := ServerParseClientHello(raw, ServerHandshakeOptions{
		ServerPrivateKey: s.cfg.ServerPrivateKey,
		ServerPublicKey:  s.cfg.ServerPublicKey,
		Authenticator:    s.cfg.Authenticator,
		ReplayCache:      s.cfg.ReplayCache,
		Profile:          &s.profile,
		ObfsSeed:         s.cfg.ObfsSeed,
		CIDMasker:        s.cidMasker,
		MaxSendMbps:      s.cfg.MaxSendMbps,
		MaxRecvMbps:      s.cfg.MaxRecvMbps,
		DefaultCCMode:    s.cfg.DefaultCCMode,
		ForceCCMode:      s.cfg.ForceCCMode,
		DefaultMTU:       uint16(s.cfg.MTU),
		InitConnWindow:   srvInitConnWin,
		InitStreamWindow: srvInitStreamWin,
	})
	if err != nil {
		// 非法/扫描/伪造/重放包：100% 静默丢弃，0 回包防主动探测与放大攻击！
		return
	}

	// 计算服务端下行目标速率（取客户端申报下行与服务端上限的非零较小值）
	sendMbps := ctx.ClientDownMbps
	if s.cfg.MaxSendMbps > 0 && (sendMbps == 0 || s.cfg.MaxSendMbps < sendMbps) {
		sendMbps = s.cfg.MaxSendMbps
	}

	sessCfg := SessionConfig{
		MTU:                   int(ctx.NegotiatedMTU),
		CCMode:                ctx.ChosenCCMode,
		TargetSendMbps:        sendMbps,
		MaxConnRecvWindow:     s.cfg.MaxConnRecvWindow,
		MaxStreamRecvWindow:   s.cfg.MaxStreamRecvWindow,
		LocalInitConnWindow:   srvInitConnWin,
		LocalInitStreamWindow: srvInitStreamWin,
		PeerInitConnWindow:    ctx.ClientInitConnWindow,
		PeerInitStreamWindow:  ctx.ClientInitStreamWindow,
		MaxStreamSendQueue:    s.cfg.MaxStreamSendQueue,
		MaxSentRingCap:        s.cfg.MaxSentRingCap,
		MaxCwndBytes:          s.cfg.MaxCwndBytes,
		SockBufBytes:          s.cfg.SockBufBytes,
		IdleTimeout:           s.cfg.IdleTimeout,
		EffectiveConnWinFn:    effWinFn,
		Profile:               s.profile,
	}

	sess := newSession(ctx.ConnID, ctx.UserID, false, sock, from, ctx.SendCipher, ctx.RecvCipher, sessCfg)

	// 鉴权回调会把会话暴露给踢人逻辑。必须先安装关闭回调，
	// 再在同一把锁下移交用户清理函数与会话表所有权。
	var userOnClose func(uint64)
	sess.cfg.OnClose = func(id uint64) {
		s.sessMu.Lock()
		if s.sessions[id] == sess {
			delete(s.sessions, id)
			s.activeSessions.Add(-1)
		}
		onClose := userOnClose
		s.sessMu.Unlock()
		if onClose != nil {
			onClose(id)
		}
	}

	var hooks SessionHooks
	if s.cfg.OnSessionAccept != nil {
		var ok bool
		hooks, ok = s.cfg.OnSessionAccept(ctx.UserID, sess)
		if !ok {
			_ = sess.Close()
			return
		}
		sess.cfg.OnNewStream = hooks.OnNewStream
		sess.cfg.OnDatagram = hooks.OnDatagram
		sess.cfg.OnUpload = hooks.OnUpload
		sess.cfg.OnDownload = hooks.OnDownload
		sess.cfg.OnRateLimit = hooks.OnRateLimit
		sess.cfg.OnRateLimitDelay = hooks.OnRateLimitDelay
	}

	s.socksMu.Lock()
	srvClosed := s.closed
	s.socksMu.Unlock()
	s.sessMu.Lock()
	if sess.IsClosed() {
		s.sessMu.Unlock()
		if hooks.OnClose != nil {
			hooks.OnClose(ctx.ConnID)
		}
		return
	}
	userOnClose = hooks.OnClose
	if _, dup := s.sessions[ctx.ConnID]; dup || srvClosed {
		s.sessMu.Unlock()
		_ = sess.Close()
		return
	}
	s.sessions[ctx.ConnID] = sess
	s.activeSessions.Add(1)
	s.sessMu.Unlock()

	// 所有 hooks 挂载并登记到会话表后再启动 sendLoop，杜绝 cfg 读写竞态
	sess.start()

	// 缓存 10 秒幂等重发响应并清理过期条目
	s.hsMu.Lock()
	if len(s.recentHS) > 4096 {
		for k, v := range s.recentHS {
			if nowNs-v.createdAt >= int64(10*time.Second) {
				delete(s.recentHS, k)
			}
		}
	}
	s.recentHS[hsKey] = &cachedHandshake{
		reqPacket:  raw,
		respPacket: ctx.ServerHelloPacket,
		createdAt:  nowNs,
	}
	s.hsMu.Unlock()

	// 立即发出 ServerHello 并执行 0-RTT EarlyFrames！
	_ = sock.WriteOne(ctx.ServerHelloPacket, from)
	if len(ctx.EarlyFrames) > 0 {
		_, _ = sess.dispatchFrames(ctx.EarlyFrames, nowNs)
	}
}

func (s *UDPServer) Close() error {
	s.socksMu.Lock()
	if s.closed {
		s.socksMu.Unlock()
		return nil
	}
	s.closed = true
	socks := append([]*PacketSocket(nil), s.socks...)
	s.socksMu.Unlock()

	close(s.done)
	s.wg.Wait()
	for _, sk := range socks {
		_ = sk.Close()
	}

	s.sessMu.Lock()
	all := make([]*Session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		all = append(all, sess)
	}
	s.sessions = make(map[uint64]*Session)
	s.sessMu.Unlock()
	for _, sess := range all {
		_ = sess.Close()
	}
	return nil
}

// ==================== 客户端：0-RTT 建连、自动会话复用与多口跳频 ====================

// DialOptions 定义客户端建立 mirai-udp 会话的全部参数。
type DialOptions struct {
	ServerAddr          string
	ServerHopAddrs      []string // 可选多端口跳跃地址列表（如 ["host:55524", "host:55525"]）
	ServerPublicKey     []byte
	UserID              string
	UserPSK             []byte
	CipherSuite         uint8
	ObfsSeed            string
	CCMode              uint8
	UpMbps              uint32
	DownMbps            uint32
	MTU                 int
	MaxConnRecvWindow   uint64
	MaxStreamRecvWindow uint64
	MaxStreamSendQueue  int
	MaxSentRingCap      int
	MaxCwndBytes        int
	SockBufBytes        int
	IdleTimeout         time.Duration
	DisableKeepAlive    bool
	KeepAliveMin        time.Duration
	KeepAliveMax        time.Duration
	DisablePortRotate   bool
	RotateBytesMin      uint64
	RotateBytesMax      uint64
	BlackholeTimeout    time.Duration
	HandshakeTimeout    time.Duration
	ListenUDP           func(ctx context.Context, network string, remote netip.AddrPort) (net.PacketConn, error) // 可选自定义 UDP 监听（供 mihomo TUN 防回环 / routing-mark / dialer-proxy 使用）
	ResolveAddr         func(ctx context.Context, addr string) (netip.AddrPort, error)                           // 可选自定义 DNS 解析（供 mihomo ProxyServerHostResolver 防 DNS 回环使用）
	EarlyTarget         *protocol.Address                                                                        // 若非 nil，首条流随 ClientHello 真 0-RTT 捎带发出！
	EarlyData           []byte
	OnUnresponsive      func(*Session) // 可选：会话确认有发无收时通知持有者（见 SessionConfig.OnUnresponsive）
}

func resolveUDPTarget(ctx context.Context, addr string, resolver func(context.Context, string) (netip.AddrPort, error)) (netip.AddrPort, error) {
	if resolver != nil {
		ap, err := resolver(ctx, addr)
		if err != nil {
			return netip.AddrPort{}, err
		}
		if ap.Addr().Is4In6() {
			ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		}
		return ap, nil
	}
	uaddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("mirai/udpproto: resolve %s: %w", addr, err)
	}
	ap := uaddr.AddrPort()
	if ap.Addr().Is4In6() {
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return ap, nil
}

// DialSession 与远端建立一条 mirai-udp 加密会话（支持丢包幂等重传握手与 0-RTT 首流捎带）。
// 若设置了 EarlyTarget，同时返回已随 ClientHello 发出的首条 Stream。
func DialSession(ctx context.Context, opts DialOptions) (*Session, *Stream, error) {
	if opts.ServerAddr == "" {
		return nil, nil, errors.New("mirai/udpproto: server address is required")
	}
	remoteAP, err := resolveUDPTarget(ctx, opts.ServerAddr, opts.ResolveAddr)
	if err != nil {
		return nil, nil, err
	}

	var hopAPs []netip.AddrPort
	if len(opts.ServerHopAddrs) > 0 {
		seenHop := map[netip.AddrPort]struct{}{remoteAP: {}}
		hopAPs = append(hopAPs, remoteAP)
		for _, ha := range opts.ServerHopAddrs {
			if ap, e := resolveUDPTarget(ctx, ha, opts.ResolveAddr); e == nil {
				if _, dup := seenHop[ap]; !dup {
					seenHop[ap] = struct{}{}
					hopAPs = append(hopAPs, ap)
				}
			}
		}
	}

	mtu := opts.MTU
	if mtu < MinMTU || mtu > MaxMTU {
		mtu = DefaultMTU
	}
	initConnWin, maxStreamWin := initialWindows(opts.MaxConnRecvWindow, opts.MaxStreamRecvWindow)

	// 可选 0-RTT 首条流帧编码（总长严格 <= MaxUDPEarlyFramesLen）
	var earlyFrames []byte
	var earlyStreamID uint64
	var earlySentBytes uint64
	if opts.EarlyTarget != nil {
		earlyStreamID = 1
		ef, err := AppendStreamOpenFrame(nil, StreamOpenFrame{
			StreamID:   earlyStreamID,
			Target:     *opts.EarlyTarget,
			InitWindow: maxStreamWin,
		})
		if err != nil {
			return nil, nil, err
		}
		if len(opts.EarlyData) > 0 && len(ef)+16+len(opts.EarlyData) <= MaxUDPEarlyFramesLen {
			ef = AppendStreamDataFrame(ef, StreamDataFrame{
				StreamID: earlyStreamID,
				Offset:   0,
				Data:     opts.EarlyData,
			})
			earlySentBytes = uint64(len(opts.EarlyData))
		}
		if len(ef) <= MaxUDPEarlyFramesLen {
			earlyFrames = ef
		} else {
			earlyStreamID = 0
			earlySentBytes = 0
		}
	}

	profile := obfs.DeriveProfile(opts.ServerPublicKey, opts.ObfsSeed)
	masker, err := NewCIDMasker(opts.ServerPublicKey, opts.ObfsSeed)
	if err != nil {
		return nil, nil, err
	}

	hsState, err := BuildClientHello(ClientHelloOptions{
		ServerPublicKey:  opts.ServerPublicKey,
		UserID:           opts.UserID,
		UserPSK:          opts.UserPSK,
		CipherSuite:      opts.CipherSuite,
		CCMode:           opts.CCMode,
		UpMbps:           opts.UpMbps,
		DownMbps:         opts.DownMbps,
		MTU:              uint16(mtu),
		InitConnWindow:   initConnWin,
		InitStreamWindow: maxStreamWin,
		EarlyFrames:      earlyFrames,
		Profile:          &profile,
		ObfsSeed:         opts.ObfsSeed,
	})
	if err != nil {
		return nil, nil, err
	}

	network := "udp4"
	if remoteAP.Addr().Is6() {
		network = "udp6"
	}
	sockBuf := opts.SockBufBytes
	if sockBuf <= 0 {
		sockBuf = 8 * 1024 * 1024
	}
	var psock *PacketSocket
	if opts.ListenUDP != nil {
		pc, lerr := opts.ListenUDP(ctx, network, remoteAP)
		if lerr != nil {
			return nil, nil, fmt.Errorf("mirai/udpproto: listen client udp: %w", lerr)
		}
		psock, err = NewPacketSocketFromPacketConn(pc, sockBuf)
		if err != nil {
			_ = pc.Close()
			return nil, nil, err
		}
	} else {
		rawConn, lerr := net.ListenUDP(network, &net.UDPAddr{Port: 0})
		if lerr != nil {
			return nil, nil, fmt.Errorf("mirai/udpproto: listen client udp: %w", lerr)
		}
		psock, err = NewPacketSocket(rawConn, sockBuf)
		if err != nil {
			_ = rawConn.Close()
			return nil, nil, err
		}
	}

	hsTimeout := opts.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 5 * time.Second
	}
	deadline := time.Now().Add(hsTimeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(deadline) {
		deadline = ctxDL
	}

	// 发送 ClientHello 并在高丢包下以递增间隔幂等重试（150ms -> 250ms -> 400ms...）直到收到有效 ServerHello
	retryInterval := 150 * time.Millisecond
	recvBuf := make([]byte, MaxPacketBufSize)
	var shRes *ServerHelloResult

	for {
		if err := ctx.Err(); err != nil {
			_ = psock.Close()
			return nil, nil, err
		}
		if err := psock.WriteOne(hsState.Packet, remoteAP); err != nil {
			_ = psock.Close()
			return nil, nil, err
		}

		waitUntil := time.Now().Add(retryInterval)
		if waitUntil.After(deadline) {
			waitUntil = deadline
		}
		_ = psock.SetReadDeadline(waitUntil)

		for {
			n, _, rerr := psock.ReadOne(recvBuf)
			if rerr != nil {
				break
			}
			parsed, perr := ClientParseServerHello(recvBuf[:n], hsState, masker)
			if perr == nil {
				shRes = parsed
				break
			}
		}
		if shRes != nil {
			break
		}
		if !time.Now().Before(deadline) {
			_ = psock.Close()
			return nil, nil, fmt.Errorf("mirai/udpproto: udp handshake timeout (%s)", opts.ServerAddr)
		}
		retryInterval = retryInterval * 3 / 2
		if retryInterval > 800*time.Millisecond {
			retryInterval = 800 * time.Millisecond
		}
	}
	_ = psock.SetReadDeadline(time.Time{})

	// 计算客户端上行发包速率
	sendMbps := opts.UpMbps
	if shRes.ServerRecvMbps > 0 && (sendMbps == 0 || shRes.ServerRecvMbps < sendMbps) {
		sendMbps = shRes.ServerRecvMbps
	}

	sessCfg := SessionConfig{
		MTU:                   int(shRes.NegotiatedMTU),
		CCMode:                shRes.ChosenCCMode,
		TargetSendMbps:        sendMbps,
		MaxConnRecvWindow:     opts.MaxConnRecvWindow,
		MaxStreamRecvWindow:   opts.MaxStreamRecvWindow,
		LocalInitConnWindow:   initConnWin,
		LocalInitStreamWindow: maxStreamWin,
		PeerInitConnWindow:    shRes.ServerInitConnWindow,
		PeerInitStreamWindow:  shRes.ServerInitStreamWindow,
		MaxStreamSendQueue:    opts.MaxStreamSendQueue,
		MaxSentRingCap:        opts.MaxSentRingCap,
		MaxCwndBytes:          opts.MaxCwndBytes,
		SockBufBytes:          sockBuf,
		IdleTimeout:           opts.IdleTimeout,
		DisableKeepAlive:      opts.DisableKeepAlive,
		KeepAliveMin:          opts.KeepAliveMin,
		KeepAliveMax:          opts.KeepAliveMax,
		EnablePortRotate:      !opts.DisablePortRotate,
		RotateBytesMin:        opts.RotateBytesMin,
		RotateBytesMax:        opts.RotateBytesMax,
		BlackholeTimeout:      opts.BlackholeTimeout,
		ServerHopAddrs:        hopAPs,
		ListenUDP:             opts.ListenUDP,
		Profile:               profile,
		OnUnresponsive:        opts.OnUnresponsive,
	}

	sess := newSession(shRes.ConnID, opts.UserID, true, psock, remoteAP, shRes.SendCipher, shRes.RecvCipher, sessCfg)

	var earlyStream *Stream
	if earlyStreamID != 0 && opts.EarlyTarget != nil {
		earlyStream = sess.registerEarlyStream(earlyStreamID, *opts.EarlyTarget, earlySentBytes)
	}
	if len(shRes.EarlyAckFrames) > 0 {
		_, _ = sess.dispatchFrames(shRes.EarlyAckFrames, time.Now().UnixNano())
	}

	sess.start()
	sess.startClientReadLoop(sess.target.Load())
	return sess, earlyStream, nil
}
