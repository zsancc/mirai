package udpproto

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zsancc/mirai/pkg/obfs"
	"github.com/zsancc/mirai/pkg/protocol"
)

const (
	defaultMaxConnRecvWindow = 16 * 1024 * 1024 // 16MB 默认（服务端/客户端实际由 sysmem 按机器内存自动分级覆盖）
	defaultIdleTimeoutClient = 90 * time.Second
	defaultIdleTimeoutServer = 120 * time.Second
	defaultKeepAliveMin      = 18 * time.Second // 普适 NAT 保活默认 18~24s：覆盖常见 30s 蜂窝/家宽与 60s 严格 NAT，且运行期可随黑洞事件自动收缩学习
	defaultKeepAliveMax      = 24 * time.Second
	minAdaptiveKeepAlive     = 8 * time.Second
	defaultRotateBytesMin    = 1536 * 1024 * 1024 // 1.5 GB 随机起跳，主动规避运营商/中间箱单五元组长流截断
	defaultRotateBytesMax    = 2560 * 1024 * 1024 // 2.5 GB
	defaultBlackholeTimeout  = 1500 * time.Millisecond
	orphanStreamTimeout      = 10 * time.Second // 乱序早到但长期未收到 StreamOpen 的预建孤儿流超时清理
	txBatchCap               = 32
)

var (
	ErrSessionClosed = errors.New("mirai/udpproto: session closed")
)

// SessionConfig 控制单条 UDP 会话的吞吐、内存、混淆、NAT 保活与源端口轮转策略。
type SessionConfig struct {
	MTU                   int
	CCMode                uint8  // CCModeMirai (默认自研统一融合) 或 CCModeBrutal
	TargetSendMbps        uint32 // MiraiCC 软目标与上限（0=纯自动），或 Brutal 定速目标
	MaxConnRecvWindow     uint64 // 整会话接收窗口上限（可由 sysmem 按真实内存自动分级）
	MaxStreamRecvWindow   uint64 // 单流接收窗口上限
	LocalInitConnWindow   uint64 // 握手中本端已向对端通告的初始会话接收窗口（0 表示按有效窗口自动推导）
	LocalInitStreamWindow uint64 // 握手中本端已向对端通告的初始单流接收窗口（0 表示按有效窗口自动推导）
	PeerInitConnWindow    uint64 // 握手中对端通告的初始会话接收窗口
	PeerInitStreamWindow  uint64 // 握手中对端通告的初始单流接收窗口
	MaxStreamSendQueue    int    // 单流发送待发队列上限（0 按内存档位推导）
	MaxSentRingCap        int    // 发送端在途包环形槽上限（0 默认 32768，128MB 小机如 8192）
	MaxCwndBytes          int    // 拥塞窗口内存上限保护
	SockBufBytes          int    // 内核 UDP 收发缓冲大小
	IdleTimeout           time.Duration
	DisableKeepAlive      bool                                                                                     // 显式关闭空闲保活
	KeepAliveMin          time.Duration                                                                            // 可配置保活随机区间下限（默认 18s，运行期支持 NAT 老化自适应收缩）
	KeepAliveMax          time.Duration                                                                            // 可配置保活随机区间上限（默认 24s）
	EnablePortRotate      bool                                                                                     // 客户端开启主动源端口轮转 + 黑洞逃逸（默认 true）
	RotateBytesMin        uint64                                                                                   // 源端口轮转随机下限（默认 1.5GB）
	RotateBytesMax        uint64                                                                                   // 源端口轮转随机上限（默认 2.5GB）
	BlackholeTimeout      time.Duration                                                                            // 有发无收黑洞逃逸阈值（默认 1.5s）
	ServerHopAddrs        []netip.AddrPort                                                                         // 可选服务端多端口跳跃目标列表
	ListenUDP             func(ctx context.Context, network string, remote netip.AddrPort) (net.PacketConn, error) // 可选自定义客户端 UDP 监听（用于 TUN 防回环与迁移换口）
	Profile               obfs.Profile

	// 动态多会话内存预算回调（服务端注入：按 totalBudget / activeSessions 实时返回当前允许的会话窗口）
	EffectiveConnWinFn func() uint64

	// 服务端回调与流量统计钩子（零锁热路径）
	OnNewStream      func(*Stream)
	OnDatagram       func(flowID uint64, addr protocol.Address, payload []byte)
	OnUpload         func(int64)
	OnDownload       func(int64)
	OnRateLimit      func(int)
	OnRateLimitDelay func(int) time.Duration
	OnClose          func(connID uint64)

	// OnUnresponsive 仅客户端使用：会话确认有发无收后异步通知持有者，
	// 同一轮失联按 0/5/10/20/30s 退避重复通知，收到任何合法回包即复位。
	OnUnresponsive func(*Session)
}

// initialWindows 统一握手通告与本端接收限制。会话缩窗只影响后续额度，不能撤销已通告的偏移。
func initialWindows(conn, stream uint64) (uint64, uint64) {
	if conn == 0 {
		conn = defaultMaxConnRecvWindow
	}
	if stream == 0 {
		stream = defaultMaxStreamRecvWindow
	}
	conn = max(conn, 512<<10)
	limit := max(conn/4*3, 512<<10)
	return conn, min(max(stream, defaultInitStreamRecvBuf), limit)
}

func (c *SessionConfig) normalize(isClient bool) {
	if c.MTU < MinMTU || c.MTU > MaxMTU {
		c.MTU = DefaultMTU
	}
	if c.MaxConnRecvWindow == 0 {
		c.MaxConnRecvWindow = defaultMaxConnRecvWindow
	}
	if c.MaxStreamRecvWindow == 0 {
		c.MaxStreamRecvWindow = defaultMaxStreamRecvWindow
	}
	if c.MaxStreamRecvWindow > c.MaxConnRecvWindow {
		c.MaxStreamRecvWindow = c.MaxConnRecvWindow
	}
	if c.MaxCwndBytes <= 0 {
		c.MaxCwndBytes = int(c.MaxConnRecvWindow)
		if c.MaxCwndBytes < 2*1024*1024 {
			c.MaxCwndBytes = 2 * 1024 * 1024
		}
	}
	if c.SockBufBytes <= 0 {
		c.SockBufBytes = 8 * 1024 * 1024
	}
	if c.IdleTimeout <= 0 {
		if isClient {
			c.IdleTimeout = defaultIdleTimeoutClient
		} else {
			c.IdleTimeout = defaultIdleTimeoutServer
		}
	}
	if c.KeepAliveMin <= 0 {
		c.KeepAliveMin = defaultKeepAliveMin
	}
	if c.KeepAliveMax < c.KeepAliveMin {
		c.KeepAliveMax = defaultKeepAliveMax
		if c.KeepAliveMax < c.KeepAliveMin {
			c.KeepAliveMax = c.KeepAliveMin
		}
	}
	if c.RotateBytesMin == 0 {
		c.RotateBytesMin = defaultRotateBytesMin
	}
	if c.RotateBytesMax < c.RotateBytesMin {
		c.RotateBytesMax = defaultRotateBytesMax
		if c.RotateBytesMax < c.RotateBytesMin {
			c.RotateBytesMax = c.RotateBytesMin
		}
	}
	if c.BlackholeTimeout <= 0 {
		c.BlackholeTimeout = defaultBlackholeTimeout
	}
}

type sendTarget struct {
	sock *PacketSocket
	addr netip.AddrPort
}

type queuedDatagram struct {
	flowID uint64
	addr   protocol.Address
	data   []byte
}

// Session 管理单条 mirai-udp 加密会话（支持多流无 HOL 复用、原生不可靠 Datagram、
// Mirai-BBR+/Brutal 双拥塞、客户端源端口无感轮转与 60s NAT 适配）。
type Session struct {
	connID   uint64
	userID   string
	isClient bool
	cfg      SessionConfig

	sendCipher *PacketCipher
	recvCipher *PacketCipher

	target atomic.Pointer[sendTarget]

	rttStats    *RTTStats
	cc          CongestionController
	pacer       *Pacer
	recvAck     *RecvAckTracker
	sentTracker *SentPacketTracker

	// ---- 流表与调度 ----
	streamsMu      sync.RWMutex
	streams        map[uint64]*Stream
	closedStreams  map[uint64]uint64 // 已销毁流 ID -> 已归还给会话级流控窗口的最高偏移（既防迟到包复活，又确保晚到数据不泄漏会话窗口）
	pendingOrphans atomic.Int32      // 当前 opened=false 的预建流数量（绝大多数时候为 0，1ns 快路径跳过巡检）
	nextStreamID   atomic.Uint64
	writableMu     sync.Mutex
	writableList   []*Stream
	writableSet    map[uint64]struct{}
	writableLen    atomic.Int32
	rrCursor       int

	// ---- 原生不可靠 Datagram ----
	dgramFlowMu  sync.RWMutex
	dgramFlows   map[uint64]*DatagramConn
	nextFlowID   atomic.Uint64
	dgramTxMu    sync.Mutex
	dgramTxQueue []queuedDatagram
	dgramTxLen   atomic.Int32

	// ---- 可靠控制帧与重传队列 ----
	ctrlMu        sync.Mutex
	retransmitQ   []ReliableFrame
	controlQ      []ReliableFrame
	retxLen       atomic.Int32
	ctrlLen       atomic.Int32
	pendingMigAck atomic.Uint64
	pureAckStreak int

	// ---- 会话级流控 ----
	connWinMu          sync.Mutex
	connDataSent       uint64
	connPeerMaxData    uint64
	connDataConsumed   uint64
	connAdvertisedMax  uint64
	localInitStreamWin uint64 // 本端握手中承诺给对端的初始单流接收窗口（绝不违约撤回）
	peerInitStreamWin  uint64 // 对端握手中通告的初始单流接收窗口（发端新建/预建流默认额度）

	// ---- 发送环状态与抗 DPI 抽样计数 ----
	txWake            chan struct{}
	pktSeqForObfs     uint64
	bytesSinceSample  uint64
	lastRecvAt        atomic.Int64
	lastDataRecvAt    atomic.Int64 // 最近一次收到业务数据帧/Datagram 的时间戳（用于区分下行黑洞与正常空闲保活）
	unackedOutSince   atomic.Int64 // 连续无回包期间首个待确认(ackEliciting)包的发出时刻（仅在收到合法包或黑洞切口后归零，不被 PTO 重传刷新）
	lastSendAt        atomic.Int64
	nextKeepAliveNs   int64
	effKeepAliveMin   atomic.Int64 // 运行期生效保活下限（ns），支持遇短 NAT 老化自动收缩学习
	effKeepAliveMax   atomic.Int64 // 运行期生效保活上限（ns）
	lastWinCheckNs    int64
	lastOrphanCheckNs int64
	rateLimitUntilNs  int64 // 单用户限速透支后的非阻塞放行时刻（绝不阻塞纯 ACK/控制帧）

	// ---- 客户端源端口轮转 & 黑洞逃逸 ----
	sockBytes          atomic.Uint64
	rotateThreshold    atomic.Uint64
	blackholeProbeSent atomic.Bool
	recoveryStartedAt  atomic.Int64 // 本轮连续无回包时第一次尝试切口的时间，后续重试不顺延
	unrespNotifiedAt   atomic.Int64 // 本轮失联最近一次通知持有者的时间（收到回包清零）
	unrespNotifies     atomic.Int32 // 本轮失联已通知次数，用于退避
	migMu              sync.Mutex
	migSeq             uint64
	migInProgress      bool
	migCandidate       *sendTarget
	migLastAt          int64
	hopIdx             int
	clientReadWG       sync.WaitGroup

	// ---- 生命周期 ----
	done      chan struct{}
	startOnce sync.Once
	closeOnce sync.Once
	closed    atomic.Bool
	loopWG    sync.WaitGroup

	// 统计指标（便于单元测试与压测诊断）
	statMigrations atomic.Uint64
	statPktsSent   atomic.Uint64
	statPktsRecv   atomic.Uint64
	statBytesSent  atomic.Uint64
	statBytesRecv  atomic.Uint64
}

func newSession(connID uint64, userID string, isClient bool, sock *PacketSocket, remoteAddr netip.AddrPort, sendC, recvC *PacketCipher, cfg SessionConfig) *Session {
	cfg.normalize(isClient)

	var cc CongestionController
	if cfg.CCMode == CCModeBrutal && cfg.TargetSendMbps > 0 {
		cc = NewBrutalCC(cfg.TargetSendMbps, cfg.MaxCwndBytes)
	} else {
		cc = NewMiraiCC(cfg.MTU, cfg.TargetSendMbps, cfg.MaxCwndBytes)
	}

	now := time.Now().UnixNano()
	initConnWin := cfg.LocalInitConnWindow
	if initConnWin == 0 {
		initConnWin = cfg.MaxConnRecvWindow
		if cfg.EffectiveConnWinFn != nil {
			if eff := cfg.EffectiveConnWinFn(); eff > 0 && eff < initConnWin {
				initConnWin = eff
			}
		}
	}
	initStreamWin := cfg.LocalInitStreamWindow
	if initStreamWin == 0 {
		initStreamWin = cfg.MaxStreamRecvWindow
	}
	initConnWin, initStreamWin = initialWindows(initConnWin, initStreamWin)
	rttStats := NewRTTStats()
	if _, ok := cc.(rttManagedCC); ok {
		rttStats.SetManagedMinRTT(true)
	}
	s := &Session{
		connID:             connID,
		userID:             userID,
		isClient:           isClient,
		cfg:                cfg,
		sendCipher:         sendC,
		recvCipher:         recvC,
		rttStats:           rttStats,
		cc:                 cc,
		pacer:              NewPacer(cfg.MTU),
		recvAck:            NewRecvAckTracker(),
		sentTracker:        NewSentPacketTrackerWithMaxCap(cfg.MaxSentRingCap),
		streams:            make(map[uint64]*Stream),
		closedStreams:      make(map[uint64]uint64),
		writableSet:        make(map[uint64]struct{}),
		dgramFlows:         make(map[uint64]*DatagramConn),
		connPeerMaxData:    cfg.PeerInitConnWindow,
		connAdvertisedMax:  initConnWin,
		localInitStreamWin: initStreamWin,
		peerInitStreamWin:  cfg.PeerInitStreamWindow,
		txWake:             make(chan struct{}, 1),
		done:               make(chan struct{}),
	}
	s.target.Store(&sendTarget{sock: sock, addr: remoteAddr})
	s.lastRecvAt.Store(now)
	s.lastDataRecvAt.Store(now)
	s.lastSendAt.Store(now)
	s.effKeepAliveMin.Store(int64(cfg.KeepAliveMin))
	s.effKeepAliveMax.Store(int64(cfg.KeepAliveMax))
	s.nextKeepAliveNs = now + int64(s.randomKeepAlive())
	s.rotateThreshold.Store(s.randomRotateBytes())

	// 客户端分配奇数 StreamID (1,3,5...)，服务端分配偶数 (2,4,6...)
	if isClient {
		s.nextStreamID.Store(1)
		s.nextFlowID.Store(1)
	} else {
		s.nextStreamID.Store(2)
		s.nextFlowID.Store(2)
	}
	return s
}

// start 在回调 hooks 与会话表全部就绪后再启动后台 sendLoop，
// 确保 s.cfg 在发包协程启动前严格只读不可变，彻底杜绝初始化期竞态。
func (s *Session) start() {
	s.startOnce.Do(func() {
		if s.closed.Load() {
			return
		}
		s.loopWG.Add(1)
		go s.sendLoop()
	})
}

func (s *Session) ConnID() uint64 { return s.connID }
func (s *Session) UserID() string { return s.userID }
func (s *Session) CCName() string { return s.cc.Name() }

func (s *Session) LocalAddr() net.Addr {
	if t := s.target.Load(); t != nil && t.sock != nil {
		return t.sock.LocalAddr()
	}
	return &net.UDPAddr{}
}

func (s *Session) RemoteAddr() net.Addr {
	if t := s.target.Load(); t != nil && t.addr.IsValid() {
		return net.UDPAddrFromAddrPort(t.addr)
	}
	return &net.UDPAddr{}
}

func (s *Session) Stats() (pktsSent, pktsRecv, bytesSent, bytesRecv, migrations uint64, srtt, minRTT time.Duration, lossRate float64) {
	srtt, minRTT, _, _ = s.rttStats.Snapshot()
	return s.statPktsSent.Load(), s.statPktsRecv.Load(), s.statBytesSent.Load(), s.statBytesRecv.Load(), s.statMigrations.Load(), srtt, minRTT, s.cc.LossRate()
}

func (s *Session) randomKeepAlive() time.Duration {
	kMin := time.Duration(s.effKeepAliveMin.Load())
	kMax := time.Duration(s.effKeepAliveMax.Load())
	if kMin <= 0 {
		kMin = s.cfg.KeepAliveMin
	}
	if kMax < kMin {
		kMax = kMin
	}
	span := kMax - kMin
	if span <= 0 {
		return kMin
	}
	return kMin + time.Duration(mrand.Int64N(int64(span)+1))
}

// EffectiveKeepAlive 返回当前运行期生效的保活区间（可能已因短 NAT 老化自动学习收缩）。
func (s *Session) EffectiveKeepAlive() (time.Duration, time.Duration) {
	return time.Duration(s.effKeepAliveMin.Load()), time.Duration(s.effKeepAliveMax.Load())
}

// adaptKeepAliveOnBlackhole 在静默一段时长 idleGap 后发生 NAT 黑洞逃逸时，
// 自动将该会话的保活周期收缩到 idleGap 的 55%~65%，无需手工调参即可适配任意 15s/20s/30s/60s NAT 网络！
func (s *Session) adaptKeepAliveOnBlackhole(idleGap time.Duration) {
	if s.cfg.DisableKeepAlive || idleGap < minAdaptiveKeepAlive {
		return
	}
	curMax := time.Duration(s.effKeepAliveMax.Load())
	// 仅当黑洞发生在短于当前保活上限（加黑洞判定裕度）时，认定可能是更激进的 NAT 提前老化
	if idleGap >= curMax+s.cfg.BlackholeTimeout {
		return
	}
	newMax := idleGap * 65 / 100
	if newMax < minAdaptiveKeepAlive+2*time.Second {
		newMax = minAdaptiveKeepAlive + 2*time.Second
	}
	if newMax >= curMax {
		return
	}
	newMin := newMax * 80 / 100
	if newMin < minAdaptiveKeepAlive {
		newMin = minAdaptiveKeepAlive
	}
	s.effKeepAliveMin.Store(int64(newMin))
	s.effKeepAliveMax.Store(int64(newMax))
}

func (s *Session) effectiveConnRecvWindow() uint64 {
	win := s.cfg.MaxConnRecvWindow
	if s.cfg.EffectiveConnWinFn != nil {
		if eff := s.cfg.EffectiveConnWinFn(); eff > 0 && eff < win {
			win = eff
		}
	}
	if win < 512*1024 {
		win = 512 * 1024
	}
	return win
}

func (s *Session) effectiveStreamRecvWindow() uint64 {
	_, sw := initialWindows(s.effectiveConnRecvWindow(), s.cfg.MaxStreamRecvWindow)
	return sw
}

func (s *Session) randomRotateBytes() uint64 {
	span := s.cfg.RotateBytesMax - s.cfg.RotateBytesMin
	if span == 0 {
		return s.cfg.RotateBytesMin
	}
	return s.cfg.RotateBytesMin + mrand.Uint64N(span+1)
}

func (s *Session) wakeTx() {
	select {
	case s.txWake <- struct{}{}:
	default:
	}
}

func (s *Session) IsClosed() bool { return s.closed.Load() }

// Done 在会话开始关闭时通知持有者停止跟踪该会话。
func (s *Session) Done() <-chan struct{} { return s.done }

// silentSinceNs 返回本轮有发无收的起点（UnixNano），未处于失联状态时返回 0。
func (s *Session) silentSinceNs() int64 {
	if !s.isClient {
		return 0
	}
	start := s.recoveryStartedAt.Load()
	if !s.cfg.EnablePortRotate {
		// 禁用切口时，首个待确认包的计时不会被切口重置。
		start = s.unackedOutSince.Load()
	}
	if start == 0 || s.lastRecvAt.Load() >= start {
		return 0
	}
	return start
}

// SilentSince 返回本轮有发无收的起点；会话未处于失联状态时返回零值。
// 持有者据此判断“旧会话失联之后，同一服务端是否已被其他路径证明可达”。
func (s *Session) SilentSince() time.Time {
	if ns := s.silentSinceNs(); ns != 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

// LastRecv 返回最近一次收到合法回包的时间。
func (s *Session) LastRecv() time.Time { return time.Unix(0, s.lastRecvAt.Load()) }

// Unresponsive 报告会话是否已确认有发无收：首个待确认包发出后经过黑洞判定与切口重试的完整等待窗口仍无任何回包。
func (s *Session) Unresponsive() bool {
	start := s.silentSinceNs()
	if start == 0 {
		return false
	}
	grace := max(s.cfg.BlackholeTimeout, 2*s.rttStats.PTO())
	if !s.cfg.EnablePortRotate {
		grace += s.cfg.BlackholeTimeout
	}
	return time.Now().UnixNano()-start >= int64(grace) && s.lastRecvAt.Load() < start
}

// notifyIfUnresponsive 在确认失联时异步通知持有者，同一轮失联按退避间隔重复。
func (s *Session) notifyIfUnresponsive(nowNs int64) {
	if !s.Unresponsive() {
		return
	}
	last := s.unrespNotifiedAt.Load()
	if last != 0 {
		n := max(min(s.unrespNotifies.Load(), 4), 1) // 与收包复位并发时次数可能已清零
		backoff := min(5*time.Second<<(n-1), 30*time.Second)
		if nowNs-last < int64(backoff) {
			return
		}
	}
	if !s.unrespNotifiedAt.CompareAndSwap(last, nowNs) {
		return
	}
	s.unrespNotifies.Add(1)
	go s.cfg.OnUnresponsive(s)
}

// Close 优雅关闭会话，发送尽力而为的 CloseFrame 并释放全部流与资源。
func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		// 尽力发一个优雅关闭帧通知对端快速回收
		s.sendOneImmediateClose()
		close(s.done)

		s.streamsMu.Lock()
		all := make([]*Stream, 0, len(s.streams))
		for _, st := range s.streams {
			all = append(all, st)
		}
		s.streams = make(map[uint64]*Stream)
		s.streamsMu.Unlock()
		for _, st := range all {
			st.onPeerReset(ErrSessionClosed)
		}

		s.dgramFlowMu.Lock()
		dgs := make([]*DatagramConn, 0, len(s.dgramFlows))
		for _, dg := range s.dgramFlows {
			dgs = append(dgs, dg)
		}
		s.dgramFlows = make(map[uint64]*DatagramConn)
		s.dgramFlowMu.Unlock()
		for _, dg := range dgs {
			_ = dg.Close()
		}

		// 释放残余未发帧与在途槽位持有的池化 Chunk 引用，确保 0 泄漏
		s.ctrlMu.Lock()
		for i := range s.retransmitQ {
			s.retransmitQ[i].Release()
		}
		s.retransmitQ = nil
		s.retxLen.Store(0)
		for i := range s.controlQ {
			s.controlQ[i].Release()
		}
		s.controlQ = nil
		s.ctrlLen.Store(0)
		s.ctrlMu.Unlock()
		s.sentTracker.ReleaseAll()

		if s.isClient {
			if t := s.target.Load(); t != nil && t.sock != nil {
				_ = t.sock.Close()
			}
			s.migMu.Lock()
			if s.migCandidate != nil && s.migCandidate.sock != nil {
				_ = s.migCandidate.sock.Close()
				s.migCandidate = nil
			}
			s.migMu.Unlock()
		}

		if s.cfg.OnClose != nil {
			s.cfg.OnClose(s.connID)
		}
	})
	return nil
}

func (s *Session) sendOneImmediateClose() {
	t := s.target.Load()
	if t == nil || t.sock == nil || !t.addr.IsValid() {
		return
	}
	var plain [16]byte
	p := AppendCloseFrame(plain[:0], 0)
	var salt [4]byte
	binary.BigEndian.PutUint32(salt[:], mrand.Uint32())
	pktNum := s.sentTracker.AllocPktNum()
	bp := AcquirePacketBuf()
	defer ReleasePacketBuf(bp)
	wire, err := s.sendCipher.SealPacket((*bp)[:0], salt, pktNum, 0, p, nil)
	if err == nil {
		_ = t.sock.WriteOne(wire, t.addr)
	}
}

// ==================== 流与 Datagram 管理 ====================

// OpenStream 在已建立的 UDP 会话上打开一条新的无 HOL 代理 TCP 流（0 握手，立即可写）。
func (s *Session) OpenStream(target protocol.Address) (*Stream, error) {
	if s.closed.Load() {
		return nil, ErrSessionClosed
	}
	id := s.nextStreamID.Add(2) - 2
	sw := s.effectiveStreamRecvWindow()
	st := newStream(s, id, target, s.isClient, sw, sw, s.peerInitStreamWin, s.cfg.MaxStreamSendQueue)

	s.streamsMu.Lock()
	if s.closed.Load() {
		s.streamsMu.Unlock()
		return nil, ErrSessionClosed
	}
	s.streams[id] = st
	s.streamsMu.Unlock()

	openPayload, err := AppendStreamOpenFrame(nil, StreamOpenFrame{
		StreamID:   id,
		Target:     target,
		InitWindow: sw,
	})
	if err != nil {
		s.streamsMu.Lock()
		delete(s.streams, id)
		s.streamsMu.Unlock()
		return nil, err
	}
	// openPayload 含首字节 FrameStreamOpen，存 Data 直接用于发射与重传
	s.enqueueControlFrame(ReliableFrame{
		Kind:     RFStreamOpen,
		StreamID: id,
		Data:     openPayload,
	})
	return st, nil
}

// registerEarlyStream 供客户端 0-RTT 建连使用：提前登记首条流（StreamID=1），其 OPEN 与 earlyData 已随 ClientHello 发出。
func (s *Session) registerEarlyStream(id uint64, target protocol.Address, earlySentBytes uint64) *Stream {
	localSw := s.localInitStreamWin
	st := newStream(s, id, target, true, s.effectiveStreamRecvWindow(), localSw, s.peerInitStreamWin, s.cfg.MaxStreamSendQueue)
	st.wNextOffset = earlySentBytes
	s.connWinMu.Lock()
	s.connDataSent += earlySentBytes
	s.connWinMu.Unlock()
	s.streamsMu.Lock()
	s.streams[id] = st
	s.streamsMu.Unlock()
	// 确保后续新流从 id+2 起步
	for {
		cur := s.nextStreamID.Load()
		if cur > id {
			break
		}
		if s.nextStreamID.CompareAndSwap(cur, id+2) {
			break
		}
	}
	return st
}

// OpenDatagram 打开一个原生不可靠加密 UDP 代理通道（对应 mihomo TUN/SOCKS5 UDP）。
func (s *Session) OpenDatagram() (*DatagramConn, error) {
	if s.closed.Load() {
		return nil, ErrSessionClosed
	}
	fid := s.nextFlowID.Add(2) - 2
	dg := newDatagramConn(s, fid)
	s.dgramFlowMu.Lock()
	s.dgramFlows[fid] = dg
	s.dgramFlowMu.Unlock()
	return dg, nil
}

func (s *Session) removeDatagramFlow(fid uint64) {
	s.dgramFlowMu.Lock()
	delete(s.dgramFlows, fid)
	s.dgramFlowMu.Unlock()
}

// SendDatagram 发送单条不可靠代理 UDP 数据报（0 重传、0 排序、精确受 MTU 约束）。
func (s *Session) SendDatagram(flowID uint64, addr protocol.Address, payload []byte) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	frameLen, err := DatagramFrameLen(flowID, addr, len(payload))
	if err != nil {
		return err
	}
	if frameLen > s.cfg.MTU-DataPacketOverhead {
		return ErrDatagramTooLarge
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	s.dgramTxMu.Lock()
	if len(s.dgramTxQueue) < 512 {
		s.dgramTxQueue = append(s.dgramTxQueue, queuedDatagram{
			flowID: flowID,
			addr:   addr,
			data:   cp,
		})
		s.dgramTxLen.Store(int32(len(s.dgramTxQueue)))
	}
	s.dgramTxMu.Unlock()
	s.wakeTx()
	return nil
}

func (s *Session) ActiveStreamCount() int {
	s.streamsMu.RLock()
	n := len(s.streams)
	s.streamsMu.RUnlock()
	s.dgramFlowMu.RLock()
	n += len(s.dgramFlows)
	s.dgramFlowMu.RUnlock()
	return n
}

func (s *Session) markStreamWritable(st *Stream) {
	s.writableMu.Lock()
	if _, exists := s.writableSet[st.id]; !exists {
		s.writableSet[st.id] = struct{}{}
		s.writableList = append(s.writableList, st)
		s.writableLen.Store(int32(len(s.writableList)))
	}
	s.writableMu.Unlock()
	s.wakeTx()
}

func (s *Session) hasAnyWritableStream() bool {
	return s.writableLen.Load() > 0
}

func (s *Session) isPeerInitiatedStreamID(id uint64) bool {
	if id == 0 {
		return false
	}
	if s.isClient {
		return id%2 == 0
	}
	return id%2 == 1
}

// getOrCreatePendingStream 查表获取流；若对端发来的 Data/Fin/Window 因网络乱序或丢包早于 StreamOpen 到达，
// 则以 opened=false 预建流并完整缓冲其早到数据，等 StreamOpen 到达后无缝接续，彻底杜绝并发乱序死锁！
func (s *Session) getOrCreatePendingStream(id uint64) *Stream {
	s.streamsMu.RLock()
	st := s.streams[id]
	s.streamsMu.RUnlock()
	if st != nil {
		return st
	}
	if !s.isPeerInitiatedStreamID(id) || s.closed.Load() {
		return nil
	}
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	if st = s.streams[id]; st != nil {
		return st
	}
	if _, closed := s.closedStreams[id]; closed || s.closed.Load() {
		return nil
	}
	sw := s.effectiveStreamRecvWindow()
	st = newStream(s, id, protocol.Address{}, s.isClient, sw, s.localInitStreamWin, s.peerInitStreamWin, s.cfg.MaxStreamSendQueue)
	st.opened = false
	s.streams[id] = st
	s.pendingOrphans.Add(1)
	return st
}

func (s *Session) markStreamClosedLocked(id uint64, accountedOffset uint64) {
	if len(s.closedStreams) > 4096 {
		// 按奇偶方向分别保留最新高水位附近区间防 map 无限膨胀
		var maxOdd, maxEven uint64
		for k := range s.closedStreams {
			if k%2 == 1 {
				if k > maxOdd {
					maxOdd = k
				}
			} else {
				if k > maxEven {
					maxEven = k
				}
			}
		}
		var cutOdd, cutEven uint64
		if maxOdd > 4096 {
			cutOdd = maxOdd - 4096
		}
		if maxEven > 4096 {
			cutEven = maxEven - 4096
		}
		for k := range s.closedStreams {
			if (k%2 == 1 && k < cutOdd) || (k%2 == 0 && k < cutEven) {
				delete(s.closedStreams, k)
			}
		}
	}
	if prev, ok := s.closedStreams[id]; !ok || accountedOffset > prev {
		s.closedStreams[id] = accountedOffset
	}
}

func (s *Session) removeStreamIfDone(st *Stream) {
	if !st.isFullyDone() {
		return
	}
	accounted := st.connAccountedOffset()
	s.streamsMu.Lock()
	if cur, ok := s.streams[st.id]; ok && cur == st && cur.opened {
		delete(s.streams, st.id)
		s.markStreamClosedLocked(st.id, accounted)
	}
	s.streamsMu.Unlock()
}

// reapOrphanStreams 清理超过 orphanStreamTimeout 仍未收到 StreamOpenFrame 的预建孤儿流，
// 防止恶意或首包丢失后的残缺流永久占用内存并阻断会话空闲回收。
func (s *Session) reapOrphanStreams(nowNs int64) {
	if s.pendingOrphans.Load() <= 0 {
		return
	}
	var expired []*Stream
	s.streamsMu.Lock()
	for id, st := range s.streams {
		if !st.opened && nowNs-st.createdAt >= int64(orphanStreamTimeout) {
			delete(s.streams, id)
			s.markStreamClosedLocked(id, st.connAccountedOffset())
			s.pendingOrphans.Add(-1)
			expired = append(expired, st)
		}
	}
	s.streamsMu.Unlock()
	for _, st := range expired {
		st.onPeerReset(ErrStreamClosed)
		finalOff := st.connAccountedOffset()
		s.streamsMu.Lock()
		s.markStreamClosedLocked(st.id, finalOff)
		s.streamsMu.Unlock()
	}
}

// creditClosedStreamDataLocked 为已销毁流晚到的在途 StreamData 补报会话级窗口额度，
// 严格保证 RFC 9000 §4.1 会话级流量守恒，同时校验单流增量上限防恶意伪造偏移撑爆窗口。
func (s *Session) creditClosedStreamData(id uint64, offset uint64, dataLen int) {
	if dataLen <= 0 {
		return
	}
	end := offset + uint64(dataLen)
	maxDelta := s.effectiveStreamRecvWindow() + 64*1024
	var delta uint64
	s.streamsMu.Lock()
	if prev, ok := s.closedStreams[id]; ok && end > prev {
		if end-prev <= maxDelta {
			s.closedStreams[id] = end
			delta = end - prev
		}
	}
	s.streamsMu.Unlock()
	if delta > 0 {
		s.onConnBytesConsumed(delta)
	}
}

func (s *Session) enqueueControlFrame(rf ReliableFrame) {
	s.ctrlMu.Lock()
	s.controlQ = append(s.controlQ, rf)
	s.ctrlLen.Store(int32(len(s.controlQ)))
	s.ctrlMu.Unlock()
	s.wakeTx()
}

func (s *Session) enqueueRetransmitFrames(frames []ReliableFrame) {
	if len(frames) == 0 {
		return
	}
	s.ctrlMu.Lock()
	s.retransmitQ = append(s.retransmitQ, frames...)
	s.retxLen.Store(int32(len(s.retransmitQ)))
	s.ctrlMu.Unlock()
	s.wakeTx()
}

func (s *Session) onConnBytesConsumed(n uint64) {
	effWin := s.effectiveConnRecvWindow()
	s.connWinMu.Lock()
	s.connDataConsumed += n
	newMax := s.connDataConsumed + effWin
	needUpdate := false
	step := effWin / 8
	if step < 128*1024 {
		step = 128 * 1024
	}
	if newMax >= s.connAdvertisedMax+step {
		s.connAdvertisedMax = newMax
		needUpdate = true
	}
	s.connWinMu.Unlock()

	if needUpdate {
		s.enqueueControlFrame(ReliableFrame{
			Kind:   RFConnWindow,
			Offset: newMax,
		})
	}
}

// ==================== 收包路径（服务端 O(1) 投递 & 客户端读循环） ====================

// HandleRawPacket 验证解密单个 UDP 报文，处理源地址无感迁移，并分发内部所有帧。
func (s *Session) HandleRawPacket(raw []byte, from netip.AddrPort) error {
	bp := AcquirePacketBuf()
	defer ReleasePacketBuf(bp)
	var ackScratch [MaxAckRanges]AckRange
	needWake, err := s.HandleRawPacketBatchItem(raw, from, nil, (*bp)[:0], ackScratch[:0], time.Now().UnixNano())
	if needWake {
		s.wakeTx()
	}
	return err
}

// HandleRawPacketBatchItem 为批处理读循环优化的零 Pool / 零 ACK 切片分配单包处理入口：
// 复用调用方协程独占 scratch、ackScratch 与批次级 nowNs，并由调用方在整批收包完成后合并触发一次 wakeTx()。
// 服务端多端口跳跃（Port Hopping）时传入实际收包 socket (recvSock)，同步原子更新回包 socket 与对端地址以通过严格有状态 NAT/防火墙。
func (s *Session) HandleRawPacketBatchItem(raw []byte, from netip.AddrPort, recvSock *PacketSocket, scratch []byte, ackScratch []AckRange, nowNs int64) (bool, error) {
	if s.closed.Load() {
		return false, ErrSessionClosed
	}

	plain, pktNum, _, err := s.recvCipher.OpenPacket(scratch[:0], raw)
	if err != nil {
		return false, err
	}

	s.lastRecvAt.Store(nowNs)
	s.unackedOutSince.Store(0)
	s.blackholeProbeSent.Store(false)
	if s.unrespNotifiedAt.Load() != 0 {
		s.unrespNotifies.Store(0)
		s.unrespNotifiedAt.Store(0)
	}
	s.statPktsRecv.Add(1)
	s.statBytesRecv.Add(uint64(len(raw)))
	s.sockBytes.Add(uint64(len(raw)))
	if !s.isClient && s.cfg.OnUpload != nil {
		s.cfg.OnUpload(int64(len(raw)))
	} else if s.isClient && s.cfg.OnDownload != nil {
		s.cfg.OnDownload(int64(len(raw)))
	}

	// 服务端通过 AEAD 验签后无感接受客户端源地址变更与服务端多口跳跃目标端口切换（确保回包严格从收到包的监听端口发出）
	if !s.isClient && from.IsValid() {
		cur := s.target.Load()
		nextSock := recvSock
		if nextSock == nil && cur != nil {
			nextSock = cur.sock
		}
		if cur != nil && (cur.addr != from || (nextSock != nil && cur.sock != nextSock)) {
			s.target.Store(&sendTarget{sock: nextSock, addr: from})
			s.statMigrations.Add(1)
		}
	}

	ackEliciting, droppedReliable, err := s.dispatchFramesInto(plain, ackScratch, nowNs)
	if err != nil {
		return false, err
	}
	// 若本包内有可靠流数据因超窗被拒收，绝不确认该 pktNum（防止发端误以为已送达而永不重传），并触发即时唤醒以便推进窗口
	if droppedReliable {
		return true, nil
	}

	needAck := s.recvAck.OnRecv(pktNum, ackEliciting, nowNs)
	return needAck, nil
}

// dispatchFrames 执行解密后的全部内部帧（服务端 0-RTT EarlyFrames 与正常数据包共用）。
func (s *Session) dispatchFrames(plain []byte, nowNs int64) (bool, error) {
	var ackScratch [MaxAckRanges]AckRange
	ackEliciting, _, err := s.dispatchFramesInto(plain, ackScratch[:0], nowNs)
	return ackEliciting, err
}

func (s *Session) updateCongestion(acked, lost int, rate float64, nowNs int64) {
	flight := s.sentTracker.InFlightBytes()
	if managed, ok := s.cc.(rttManagedCC); ok {
		managed.OnAckWithRTT(acked, lost, rate, s.rttStats, flight, nowNs)
		return
	}
	srtt, base, _, variation := s.rttStats.Snapshot()
	s.cc.OnAck(acked, lost, rate, srtt, base, variation, flight, nowNs)
}

func (s *Session) dispatchFramesInto(plain []byte, ackScratch []AckRange, nowNs int64) (bool, bool, error) {
	droppedReliable := false
	ackEliciting, err := DecodeFramesInto(plain, FrameHandler{
		OnAck: func(ack AckFrame) {
			out := s.sentTracker.OnAckReceived(ack, s.rttStats, nowNs)
			if out.ConfirmedPeerPkt > 0 {
				s.recvAck.PruneUpTo(out.ConfirmedPeerPkt)
			}
			if out.AckedBytes > 0 || out.LostBytes > 0 {
				s.updateCongestion(out.AckedBytes, out.LostBytes, out.DeliveryRateBps, nowNs)
			}
			if len(out.LostFrames) > 0 {
				s.enqueueRetransmitFrames(out.LostFrames)
			}
			s.wakeTx()
		},
		OnStreamOpen: func(f StreamOpenFrame) {
			s.streamsMu.Lock()
			if _, closed := s.closedStreams[f.StreamID]; closed {
				s.streamsMu.Unlock()
				return
			}
			if existing, exists := s.streams[f.StreamID]; exists {
				if existing.opened {
					// 重复重传的 StreamOpen，幂等忽略
					s.streamsMu.Unlock()
					return
				}
				// 此前已有乱序早到的 Data/Fin/Stop 预建了该流：补全目标地址与精准对端初窗后无缝激活！
				existing.target = f.Target
				existing.setPeerInitialWindow(f.InitWindow)
				existing.opened = true
				s.pendingOrphans.Add(-1)
				s.streamsMu.Unlock()
				if s.cfg.OnNewStream != nil {
					go s.cfg.OnNewStream(existing)
				}
				return
			}
			st := newStream(s, f.StreamID, f.Target, s.isClient, s.effectiveStreamRecvWindow(), s.localInitStreamWin, f.InitWindow, s.cfg.MaxStreamSendQueue)
			s.streams[f.StreamID] = st
			s.streamsMu.Unlock()
			if s.cfg.OnNewStream != nil {
				go s.cfg.OnNewStream(st)
			}
		},
		OnStreamData: func(f StreamDataFrame) {
			s.lastDataRecvAt.Store(nowNs)
			if st := s.getOrCreatePendingStream(f.StreamID); st != nil {
				if !st.onPeerData(f.Offset, f.Data, f.Fin) {
					droppedReliable = true
				}
			} else {
				s.creditClosedStreamData(f.StreamID, f.Offset, len(f.Data))
			}
		},
		OnStreamFin: func(f StreamFinFrame) {
			if st := s.getOrCreatePendingStream(f.StreamID); st != nil {
				if !st.onPeerFin(f.FinalOffset) {
					droppedReliable = true
				}
			}
		},
		OnStreamReset: func(f StreamResetFrame) {
			s.streamsMu.Lock()
			st := s.streams[f.StreamID]
			wasOrphan := st != nil && !st.opened
			delete(s.streams, f.StreamID)
			if wasOrphan {
				s.pendingOrphans.Add(-1)
			}
			var initAcc uint64
			if st != nil {
				initAcc = st.connAccountedOffset()
			}
			s.markStreamClosedLocked(f.StreamID, initAcc)
			s.streamsMu.Unlock()
			if st != nil {
				st.onPeerReset(ErrStreamReset)
				finalAcc := st.connAccountedOffset()
				s.streamsMu.Lock()
				s.markStreamClosedLocked(f.StreamID, finalAcc)
				s.streamsMu.Unlock()
			}
		},
		OnStreamStopSending: func(f StreamStopSendingFrame) {
			// 若 STOP_SENDING 因乱序早于 StreamOpen 到达，通过 getOrCreatePendingStream 预建流保存停发状态，
			// 等 StreamOpen 到达后立即继承写中止状态，未到则由 orphanStreamTimeout 自动回收。
			if st := s.getOrCreatePendingStream(f.StreamID); st != nil {
				st.onPeerStopSending(ErrStreamReset)
			}
		},
		OnStreamWindow: func(f StreamWindowFrame) {
			if st := s.getOrCreatePendingStream(f.StreamID); st != nil {
				st.onPeerWindowUpdate(f.MaxOffset)
			}
		},
		OnConnWindow: func(f ConnWindowFrame) {
			s.connWinMu.Lock()
			if f.MaxData > s.connPeerMaxData {
				s.connPeerMaxData = f.MaxData
			}
			s.connWinMu.Unlock()
			s.wakeTx()
		},
		OnDatagram: func(f DatagramFrame) {
			s.lastDataRecvAt.Store(nowNs)
			s.dgramFlowMu.RLock()
			dg := s.dgramFlows[f.FlowID]
			s.dgramFlowMu.RUnlock()
			if dg != nil {
				dg.pushRecv(f.Addr, f.Data)
			} else if s.cfg.OnDatagram != nil {
				cp := make([]byte, len(f.Data))
				copy(cp, f.Data)
				s.cfg.OnDatagram(f.FlowID, f.Addr, cp)
			}
		},
		OnPing: func(_ uint64) {
			// 仅需触发 ACK（DecodeFrames 已标 ackEliciting=true），同时刷新双端 NAT
		},
		OnMigrate: func(seq uint64) {
			// 服务端收到已验签的新源端口迁移帧，立即原子登记 MigrateAck 确认
			for {
				cur := s.pendingMigAck.Load()
				if seq <= cur || s.pendingMigAck.CompareAndSwap(cur, seq) {
					break
				}
			}
			s.wakeTx()
		},
		OnMigrateAck: func(seq uint64) {
			if s.isClient {
				s.onClientMigrateAck(seq)
			}
		},
		OnClose: func(_ uint64) {
			go s.Close()
		},
	}, ackScratch)
	return ackEliciting, droppedReliable, err
}

// ==================== 客户端独立读循环 & 源端口自动轮转迁移 ====================

func (s *Session) startClientReadLoop(t *sendTarget) {
	s.clientReadWG.Add(1)
	go func() {
		defer s.clientReadWG.Done()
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

		var rxPlain [MaxPacketBufSize]byte
		var rxAckScratch [MaxAckRanges]AckRange
		for {
			if s.closed.Load() {
				return
			}
			n, err := t.sock.ReadBatch(pkts)
			if err != nil {
				return
			}
			nowNs := time.Now().UnixNano()
			needWake := false
			for i := 0; i < n; i++ {
				if pkts[i].N <= 0 {
					continue
				}
				if w, e := s.HandleRawPacketBatchItem(pkts[i].Buf[:pkts[i].N], pkts[i].Addr, nil, rxPlain[:0], rxAckScratch[:0], nowNs); e == nil && w {
					needWake = true
				}
			}
			if needWake {
				s.wakeTx()
			}
		}
	}()
}

// MigrateNow 主动触发客户端无缝切换本地 UDP 源端口（如配置了 ServerHopAddrs 则同时跳服务端端口），
// 用于绕过中间箱单五元组长流截断，全程业务流零断连、零丢数据。
func (s *Session) MigrateNow() error {
	if !s.isClient || s.closed.Load() {
		return nil
	}
	return s.startMigration(false)
}

func (s *Session) startMigration(immediateSwitch bool) error {
	now := time.Now().UnixNano()
	s.migMu.Lock()
	if s.migInProgress || (now-s.migLastAt < int64(3*time.Second) && !immediateSwitch) {
		s.migMu.Unlock()
		return nil
	}
	cur := s.target.Load()
	if cur == nil {
		s.migMu.Unlock()
		return ErrSessionClosed
	}

	nextAddr := cur.addr
	if len(s.cfg.ServerHopAddrs) > 1 {
		s.hopIdx = (s.hopIdx + 1) % len(s.cfg.ServerHopAddrs)
		nextAddr = s.cfg.ServerHopAddrs[s.hopIdx]
	}

	network := "udp4"
	if nextAddr.Addr().Is6() {
		network = "udp6"
	}
	var psock *PacketSocket
	var err error
	if s.cfg.ListenUDP != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		pc, lerr := s.cfg.ListenUDP(ctx, network, nextAddr)
		cancel()
		if lerr != nil {
			s.migMu.Unlock()
			return fmt.Errorf("mirai/udpproto: open migrate socket: %w", lerr)
		}
		psock, err = NewPacketSocketFromPacketConn(pc, s.cfg.SockBufBytes)
		if err != nil {
			_ = pc.Close()
			s.migMu.Unlock()
			return err
		}
	} else {
		rawConn, lerr := net.ListenUDP(network, &net.UDPAddr{Port: 0})
		if lerr != nil {
			s.migMu.Unlock()
			return fmt.Errorf("mirai/udpproto: open migrate socket: %w", lerr)
		}
		psock, err = NewPacketSocket(rawConn, s.cfg.SockBufBytes)
		if err != nil {
			_ = rawConn.Close()
			s.migMu.Unlock()
			return err
		}
	}

	s.migSeq++
	seq := s.migSeq
	cand := &sendTarget{sock: psock, addr: nextAddr}
	s.migCandidate = cand
	s.migInProgress = true
	s.migLastAt = now
	s.migMu.Unlock()

	s.startClientReadLoop(cand)

	// 黑洞逃逸模式直接原子切换发送口，否则先经新口探通收到 MigrateAck 再切换，零掉速！
	if immediateSwitch {
		s.commitMigration(cand, cur)
	}

	// 后台经新 Socket 连发 3 次 FrameMigrate（间隔 50ms 防丢包）
	go func(target *sendTarget, migSeq uint64) {
		var plain [16]byte
		p := AppendMigrateFrame(plain[:0], false, migSeq)
		for i := 0; i < 3; i++ {
			if s.closed.Load() {
				return
			}
			var salt [4]byte
			binary.BigEndian.PutUint32(salt[:], mrand.Uint32())
			pktNum := s.sentTracker.AllocAndTrackSent(len(p)+DataPacketOverhead, true, 0, nil, time.Now().UnixNano())
			bp := AcquirePacketBuf()
			wire, err := s.sendCipher.SealPacket((*bp)[:0], salt, pktNum, 0, p, nil)
			if err == nil {
				_ = target.sock.WriteOne(wire, target.addr)
				s.statPktsSent.Add(1)
				s.statBytesSent.Add(uint64(len(wire)))
			}
			ReleasePacketBuf(bp)
			time.Sleep(50 * time.Millisecond)

			s.migMu.Lock()
			done := !s.migInProgress || s.migSeq != migSeq
			s.migMu.Unlock()
			if done {
				return
			}
		}
		// 若 2 秒后仍未收到 MigrateAck，复位 migInProgress 标志（非黑洞模式回退并关闭候选口）
		time.Sleep(1800 * time.Millisecond)
		s.migMu.Lock()
		if s.migInProgress && s.migSeq == migSeq && s.migCandidate == target {
			s.migInProgress = false
			s.migCandidate = nil
			s.migMu.Unlock()
			if !immediateSwitch {
				_ = target.sock.Close()
			}
			return
		}
		s.migMu.Unlock()
	}(cand, seq)

	return nil
}

func (s *Session) onClientMigrateAck(seq uint64) {
	s.migMu.Lock()
	if !s.migInProgress || s.migSeq != seq || s.migCandidate == nil {
		s.migMu.Unlock()
		return
	}
	cand := s.migCandidate
	s.migCandidate = nil
	s.migInProgress = false
	s.migMu.Unlock()

	old := s.target.Load()
	s.commitMigration(cand, old)
}

func (s *Session) commitMigration(newTarget, oldTarget *sendTarget) {
	if newTarget == nil {
		return
	}
	cur := s.target.Swap(newTarget)
	if cur != newTarget {
		s.sockBytes.Store(0)
		s.rotateThreshold.Store(s.randomRotateBytes())
		s.statMigrations.Add(1)
		if cur != nil && cur.sock != nil {
			// 留 2 秒接收旧路径在途尾包再关闭，零丢包！
			oldSock := cur.sock
			time.AfterFunc(2*time.Second, func() {
				_ = oldSock.Close()
			})
		}
	}
	if oldTarget != nil && oldTarget != cur && oldTarget != newTarget && oldTarget.sock != nil {
		oldSock := oldTarget.sock
		time.AfterFunc(2*time.Second, func() {
			_ = oldSock.Close()
		})
	}
}

// ==================== 高速微秒级 Pacing + 批量 sendmmsg 发送主循环 ====================

func (s *Session) sendLoop() {
	defer s.loopWG.Done()

	// 预分配批量发送缓冲与明文拼帧缓冲，彻底零堆分配！
	var txBatch [txBatchCap]BatchPacket
	var txBufs [txBatchCap][MaxPacketBufSize]byte
	for i := range txBatch {
		txBatch[i].Buf = txBufs[i][:]
	}
	plainBuf := make([]byte, 0, MaxPacketBufSize)
	tailPadBuf := make([]byte, 0, 128)
	var reliableScratch [8]ReliableFrame
	var ackRangeScratch [MaxAckRanges]AckRange

	timer := time.NewTimer(20 * time.Millisecond)
	defer timer.Stop()

	for {
		if s.closed.Load() {
			return
		}
		nowNs := time.Now().UnixNano()

		// 1. 检查会话空闲超时（无活跃流且超时 → 惰性销毁）
		lastAct := s.lastRecvAt.Load()
		if lastSend := s.lastSendAt.Load(); lastSend > lastAct {
			lastAct = lastSend
		}
		if s.ActiveStreamCount() == 0 && nowNs-lastAct > int64(s.cfg.IdleTimeout) {
			go s.Close()
			return
		}
		// 即使有流但对端彻底失联超过 2*IdleTimeout 也回收防僵尸连接
		if nowNs-s.lastRecvAt.Load() > int64(2*s.cfg.IdleTimeout) && s.cfg.IdleTimeout >= 30*time.Second {
			go s.Close()
			return
		}

		// 1b. 多会话内存动态预算同步（每 500ms 检查一次，避免热路径原子读开销）：
		// 并发会话增加时自动平滑收紧 cwnd 上限，防止 128MB/256MB 小机多用户同时下载 OOM！
		if s.cfg.EffectiveConnWinFn != nil && nowNs-s.lastWinCheckNs >= int64(500*time.Millisecond) {
			s.lastWinCheckNs = nowNs
			effCwnd := int(s.effectiveConnRecvWindow())
			if effCwnd > s.cfg.MaxCwndBytes {
				effCwnd = s.cfg.MaxCwndBytes
			}
			s.cc.SetMaxCwnd(effCwnd)
		}

		// 1c. 定期清理超时未收到 StreamOpen 的预建孤儿流（无孤儿时仅 1 次原子读，零开销）
		if s.pendingOrphans.Load() > 0 && nowNs-s.lastOrphanCheckNs >= int64(time.Second) {
			s.lastOrphanCheckNs = nowNs
			s.reapOrphanStreams(nowNs)
		}

		// 2. 客户端：主动源端口轮转（规避单五元组截断）& 双向/纯下行黑洞逃逸 + NAT 老化自学习
		needBlackholeProbe := false
		if s.isClient && s.cfg.EnablePortRotate {
			lastRecv := s.lastRecvAt.Load()
			sinceRecv := nowNs - lastRecv
			outSince := s.unackedOutSince.Load()
			// 有发无收优先于按字节轮转，否则轮转等不到确认时会一直遮住失联检测。
			if outSince > 0 &&
				nowNs-outSince >= int64(s.cfg.BlackholeTimeout) &&
				sinceRecv >= int64(s.cfg.BlackholeTimeout) {
				// 必须确认本轮首个待确认包（或下行黑洞探针 PING）发出后已等待至少 BlackholeTimeout 仍无任何回包，
				// 既杜绝「静默 >1.5s 后刚发新请求就被 1ms 内误判黑洞」，又不会被低 RTT 下的 PTO 重传刷新计时器导致真黑洞漏判！
				if s.recoveryStartedAt.Load() <= lastRecv {
					s.recoveryStartedAt.Store(nowNs)
				}
				// 在途轮转结束前保留待确认计时，收到回包时由收包路径取消。
				s.migMu.Lock()
				busy := s.migInProgress
				s.migMu.Unlock()
				if !busy && s.unackedOutSince.CompareAndSwap(outSince, 0) {
					s.blackholeProbeSent.Store(false)
					if silentBeforeSend := outSince - lastRecv; silentBeforeSend >= int64(8*time.Second) {
						s.adaptKeepAliveOnBlackhole(time.Duration(silentBeforeSend))
					}
					_ = s.startMigration(true)
				}
			} else if s.sockBytes.Load() >= s.rotateThreshold.Load() {
				_ = s.startMigration(false)
			} else if s.ActiveStreamCount() > 0 &&
				outSince == 0 &&
				sinceRecv >= int64(s.cfg.BlackholeTimeout/2) &&
				nowNs-s.lastDataRecvAt.Load() < int64(3*s.cfg.BlackholeTimeout) &&
				!s.blackholeProbeSent.Load() {
				// 仅在刚收到过下行活跃数据时发 1 个黑洞探针 PING；静默空闲长连接走正常随机 KeepAlive，避免 750ms 规律心跳
				if s.blackholeProbeSent.CompareAndSwap(false, true) {
					needBlackholeProbe = true
				}
			}
		}

		// 2b. 客户端：确认失联后通知持有者重建并清理旧会话（仅在已静默超过黑洞阈值时检查）
		if s.isClient && s.cfg.OnUnresponsive != nil && nowNs-s.lastRecvAt.Load() >= int64(s.cfg.BlackholeTimeout) {
			s.notifyIfUnresponsive(nowNs)
		}

		// 3. 检测时间判丢与 PTO 尾包重传
		lostBytes, lostFrames, nextLossDue := s.sentTracker.DetectTimeLoss(s.rttStats, nowNs)
		if lostBytes > 0 {
			s.updateCongestion(0, lostBytes, 0, nowNs)
		}
		if len(lostFrames) > 0 {
			s.enqueueRetransmitFrames(lostFrames)
		}

		// 4. 普适可配置 + 自适应 NAT 老化保活（默认 18~24s，可自由配置或关闭，且遇短 NAT 自动收缩学习）
		needKeepAlive := needBlackholeProbe
		if s.isClient && !s.cfg.DisableKeepAlive && s.ActiveStreamCount() > 0 && nowNs >= s.nextKeepAliveNs {
			kMin := s.effKeepAliveMin.Load()
			if nowNs-s.lastSendAt.Load() >= kMin || nowNs-s.lastRecvAt.Load() >= kMin {
				needKeepAlive = true
			}
			s.nextKeepAliveNs = nowNs + int64(s.randomKeepAlive())
		}

		// 5. 批量组装并经 Pacer 匀速发射 UDP 报文
		t := s.target.Load()
		batchCnt := 0
		var nextPaceWait time.Duration

		if t != nil && t.sock != nil && t.addr.IsValid() {
			cwnd := s.cc.CongestionWindow()
			rateBps := s.cc.PacingRateBps()
			inFlight := s.sentTracker.InFlightBytes()

			for batchCnt < txBatchCap {
				if batchCnt&7 == 0 {
					nowNs = time.Now().UnixNano()
				}
				ackDue, _ := s.recvAck.ShouldSendAck(nowNs)
				migAck := s.pendingMigAck.Swap(0)

				hasRetx := s.retxLen.Load() > 0
				hasRingCap := s.sentTracker.HasRingCapacity()
				canSendCongested := inFlight < cwnd && hasRingCap
				// 重传可突破拥塞窗口，但不能覆盖尚未确认的可靠帧。满环由 ACK 或 PTO 回收。
				allowRetxBypass := hasRingCap && hasRetx && batchCnt == 0
				paceWait := s.pacer.WaitDuration(nowNs, rateBps)
				var rlWait time.Duration
				if s.rateLimitUntilNs > nowNs {
					rlWait = time.Duration(s.rateLimitUntilNs - nowNs)
				}
				effWait := paceWait
				if rlWait > effWait {
					effWait = rlWait
				}

				// 纯 ACK / MigrateAck / KeepAlive 永远豁免拥塞窗口、Pacing 与单用户限速，确保及时送达不误判丢包！
				mustSendCtrl := ackDue || migAck > 0 || needKeepAlive
				if !mustSendCtrl {
					if !canSendCongested && !allowRetxBypass {
						break
					}
					if effWait > 0 {
						nextPaceWait = effWait
						break
					}
				}

				plainBuf = plainBuf[:0]
				relFrames := reliableScratch[:0]
				ackEliciting := false
				var ackLargestSent uint64

				// 预算本包最大明文长度（先预留抗 DPI 尾部 ASCII 填充预算）
				padLen, padKind := obfs.ComputeDataFramePadLen(s.cfg.MTU-DataPacketOverhead, s.pktSeqForObfs, &s.bytesSinceSample, s.cfg.Profile)
				if int(padLen) > 64 {
					padLen = 64
				}
				maxPlain := s.cfg.MTU - DataPacketOverhead - int(padLen)
				if maxPlain < 256 {
					maxPlain = 256
					padLen = 0
				}

				// 5a. 优先捎带 ACK 与 MigrateAck（纯 ACK 包可携带至多 192 个 SACK 区间，拼数据包携带至多 64 个区间）
				if ackDue {
					ackMaxR := MaxAckRanges
					if canSendCongested && effWait == 0 && (hasRetx || s.ctrlLen.Load() > 0 || s.hasAnyWritableStream()) {
						ackMaxR = 64
					}
					if af, ok := s.recvAck.BuildAckFrameInto(ackRangeScratch[:0], ackMaxR, nowNs); ok {
						plainBuf = AppendAckFrame(plainBuf, af)
						ackLargestSent = af.LargestAcked
					}
				}
				if migAck > 0 {
					plainBuf = AppendMigrateFrame(plainBuf, true, migAck)
				}
				if needKeepAlive {
					plainBuf = AppendPingFrame(plainBuf, mrand.Uint64())
					ackEliciting = true
					needKeepAlive = false
				}

				// 5b. 填充高优先级重传帧与控制帧（免锁队列长度快路径，0 空锁争用！）
				preDataLen := len(plainBuf)
				if (canSendCongested || allowRetxBypass) && effWait == 0 {
					if s.retxLen.Load() > 0 {
						plainBuf, relFrames, ackEliciting = s.packReliableQueue(plainBuf, maxPlain, relFrames, ackEliciting, true)
					}
					if s.ctrlLen.Load() > 0 {
						plainBuf, relFrames, ackEliciting = s.packReliableQueue(plainBuf, maxPlain, relFrames, ackEliciting, false)
					}
					if canSendCongested {
						if s.dgramTxLen.Load() > 0 {
							beforeDg := len(plainBuf)
							plainBuf = s.packDatagrams(plainBuf, maxPlain)
							if len(plainBuf) > beforeDg {
								ackEliciting = true
							}
						}
						plainBuf, relFrames, ackEliciting = s.packStreams(plainBuf, maxPlain, relFrames, ackEliciting)
					}
				}
				hasBusinessPayload := len(plainBuf) > preDataLen

				if len(plainBuf) == 0 {
					break
				}

				// 纯下行单向发纯 ACK 时，若累积多个 SACK 区间，每 16 个纯 ACK 顺带 2B Ping 换取对端 ACK 确认，
				// 触发 PruneUpTo 彻底清空过时 SACK 空洞（仅增加 ~0.01% 开销，彻底根治高丢包假重传雪崩！）
				if !ackEliciting && ackLargestSent > 0 {
					s.pureAckStreak++
					if hasRingCap && s.pureAckStreak >= 16 && s.recvAck.RangeCount() > 2 && len(plainBuf)+10 <= maxPlain {
						plainBuf = AppendPingFrame(plainBuf, mrand.Uint64())
						ackEliciting = true
						s.pureAckStreak = 0
					}
				} else if ackEliciting {
					s.pureAckStreak = 0
				}

				// 若有单用户限速（服务端），仅对业务载荷包应用非阻塞令牌桶（绝不阻塞纯 ACK / 控制帧与已打包批次）
				if !s.isClient && hasBusinessPayload {
					if s.cfg.OnRateLimitDelay != nil {
						if delay := s.cfg.OnRateLimitDelay(len(plainBuf) + DataPacketOverhead); delay > 0 {
							s.rateLimitUntilNs = nowNs + int64(delay)
							if nextPaceWait == 0 || delay < nextPaceWait {
								nextPaceWait = delay
							}
						}
					} else if s.cfg.OnRateLimit != nil {
						s.cfg.OnRateLimit(len(plainBuf) + DataPacketOverhead)
					}
				}

				// 构造尾部抗 DPI 混淆填充（零分配）
				tailPadBuf = tailPadBuf[:0]
				if padLen > 0 && len(plainBuf)+DataPacketOverhead+int(padLen) <= s.cfg.MTU {
					tailPadBuf = obfs.FillDataFramePadding(tailPadBuf, padLen, padKind)
				}
				s.pktSeqForObfs++

				var salt [4]byte
				binary.BigEndian.PutUint32(salt[:], mrand.Uint32())
				wireLen := len(plainBuf) + DataPacketOverhead + len(tailPadBuf)
				pktNum := s.sentTracker.AllocAndTrackSent(wireLen, ackEliciting, ackLargestSent, relFrames, nowNs)

				wire, err := s.sendCipher.SealPacket(txBufs[batchCnt][:0], salt, pktNum, 0, plainBuf, tailPadBuf)
				if err != nil {
					break
				}
				txBatch[batchCnt].N = len(wire)
				txBatch[batchCnt].Addr = t.addr
				batchCnt++

				if ackEliciting {
					inFlight += len(wire)
					s.pacer.OnSent(len(wire), rateBps, nowNs)
					s.unackedOutSince.CompareAndSwap(0, nowNs)
				}
				s.lastSendAt.Store(nowNs)
				s.statPktsSent.Add(1)
				s.statBytesSent.Add(uint64(len(wire)))
				s.sockBytes.Add(uint64(len(wire)))
				if !s.isClient && s.cfg.OnDownload != nil {
					s.cfg.OnDownload(int64(len(wire)))
				} else if s.isClient && s.cfg.OnUpload != nil {
					s.cfg.OnUpload(int64(len(wire)))
				}

				// 若当前只是为了发纯 ACK/控制包且 cwnd 已满或处于限速/pacing 窗口内，发完即止
				if !canSendCongested || effWait > 0 || s.rateLimitUntilNs > nowNs {
					break
				}
			}

			if batchCnt > 0 {
				_, _ = t.sock.WriteBatch(txBatch[:batchCnt])
				// 如果这一批打满了 txBatchCap 且还有信用（且未触发单用户限速等待），立刻继续下一轮不休眠！
				afterNs := time.Now().UnixNano()
				if batchCnt == txBatchCap && s.rateLimitUntilNs <= afterNs && s.pacer.WaitDuration(afterNs, s.cc.PacingRateBps()) == 0 {
					continue
				}
			}
		}

		// 6. 计算下一次唤醒间隔（综合 Pacer / 延迟 ACK / Loss-PTO / KeepAlive）
		sleepDur := 50 * time.Millisecond
		if nextPaceWait > 0 && nextPaceWait < sleepDur {
			sleepDur = nextPaceWait
		}
		if _, ackWait := s.recvAck.ShouldSendAck(time.Now().UnixNano()); ackWait > 0 && ackWait < sleepDur {
			sleepDur = ackWait
		}
		if nextLossDue > 0 && nextLossDue < sleepDur {
			sleepDur = nextLossDue
		}
		if sleepDur < 350*time.Microsecond {
			// 亚毫秒 Pacing 让出时间片（Gosched）而非死旋烧核，既突破 OS 1ms 定时器粒度又不饿死同核收包/内核转发！
			deadline := time.Now().Add(sleepDur)
			for time.Now().Before(deadline) {
				if s.closed.Load() {
					return
				}
				runtime.Gosched()
			}
			continue
		}

		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(sleepDur)
		select {
		case <-s.done:
			return
		case <-s.txWake:
		case <-timer.C:
		}
	}
}

func (s *Session) packReliableQueue(dst []byte, maxPlain int, rel []ReliableFrame, ackElicit bool, isRetransmit bool) ([]byte, []ReliableFrame, bool) {
	s.ctrlMu.Lock()
	defer s.ctrlMu.Unlock()

	qPtr := &s.controlQ
	lenPtr := &s.ctrlLen
	if isRetransmit {
		qPtr = &s.retransmitQ
		lenPtr = &s.retxLen
	}
	q := *qPtr
	if len(q) == 0 {
		lenPtr.Store(0)
		return dst, rel, ackElicit
	}

	consumed := 0
	for i := 0; i < len(q); i++ {
		rf := q[i]
		need := estimateReliableFrameSize(rf)
		if len(dst)+need > maxPlain {
			if len(dst) == 0 {
				// 极端情况单帧略超预算，仍允许发单帧避免队头死锁
				if need > s.cfg.MTU-DataPacketOverhead {
					rf.Release()
					consumed = i + 1
					continue
				}
			} else {
				break
			}
		}
		dst = appendReliableFrame(dst, rf)
		rel = append(rel, rf)
		ackElicit = true
		consumed = i + 1
	}

	if consumed > 0 {
		if consumed == len(q) {
			clear(q)
			if cap(q) > 256 {
				*qPtr = nil
			} else {
				*qPtr = q[:0]
			}
		} else {
			rem := copy(q, q[consumed:])
			clear(q[rem:])
			*qPtr = q[:rem]
		}
		lenPtr.Store(int32(len(*qPtr)))
	}
	return dst, rel, ackElicit
}

func estimateReliableFrameSize(rf ReliableFrame) int {
	switch rf.Kind {
	case RFStreamOpen:
		return len(rf.Data)
	case RFStreamData:
		return StreamDataHeaderLen(rf.StreamID, rf.Offset, len(rf.Data)) + len(rf.Data)
	case RFStreamFin, RFStreamReset, RFStreamStopSending, RFStreamWindow:
		return 1 + 20
	case RFConnWindow, RFMigrate:
		return 1 + 10
	default:
		return 16
	}
}

func appendReliableFrame(dst []byte, rf ReliableFrame) []byte {
	switch rf.Kind {
	case RFStreamOpen:
		return append(dst, rf.Data...)
	case RFStreamData:
		return AppendStreamDataFrame(dst, StreamDataFrame{
			StreamID: rf.StreamID,
			Offset:   rf.Offset,
			Fin:      rf.Fin,
			Data:     rf.Data,
		})
	case RFStreamFin:
		return AppendStreamFinFrame(dst, StreamFinFrame{StreamID: rf.StreamID, FinalOffset: rf.Offset})
	case RFStreamReset:
		return AppendStreamResetFrame(dst, StreamResetFrame{StreamID: rf.StreamID, ErrCode: rf.Offset})
	case RFStreamStopSending:
		return AppendStreamStopSendingFrame(dst, StreamStopSendingFrame{StreamID: rf.StreamID, ErrCode: rf.Offset})
	case RFStreamWindow:
		return AppendStreamWindowFrame(dst, StreamWindowFrame{StreamID: rf.StreamID, MaxOffset: rf.Offset})
	case RFConnWindow:
		return AppendConnWindowFrame(dst, ConnWindowFrame{MaxData: rf.Offset})
	case RFMigrate:
		return AppendMigrateFrame(dst, false, rf.Offset)
	default:
		return dst
	}
}

func (s *Session) packDatagrams(dst []byte, maxPlain int) []byte {
	s.dgramTxMu.Lock()
	defer s.dgramTxMu.Unlock()
	if len(s.dgramTxQueue) == 0 {
		return dst
	}
	hardMaxPlain := s.cfg.MTU - DataPacketOverhead
	consumed := 0
	for i := 0; i < len(s.dgramTxQueue); i++ {
		dg := s.dgramTxQueue[i]
		frameLen, err := DatagramFrameLen(dg.flowID, dg.addr, len(dg.data))
		if err != nil || frameLen > hardMaxPlain {
			// 非法地址或单帧本身超过硬 MTU：绝不超 MTU 发出，直接丢弃推进队列
			consumed = i + 1
			continue
		}
		if len(dst)+frameLen > maxPlain {
			if len(dst) > 0 {
				break
			}
			// len(dst)==0 且 frameLen<=hardMaxPlain：说明仅因尾部混淆填充预算收紧了 maxPlain，允许单帧发出（外层会自动跳过尾部填充保 MTU）
		}
		dst, err = AppendDatagramFrame(dst, DatagramFrame{
			FlowID: dg.flowID,
			Addr:   dg.addr,
			Data:   dg.data,
		})
		if err != nil {
			consumed = i + 1
			continue
		}
		consumed = i + 1
	}
	if consumed > 0 {
		if consumed == len(s.dgramTxQueue) {
			clear(s.dgramTxQueue)
			s.dgramTxQueue = s.dgramTxQueue[:0]
		} else {
			rem := copy(s.dgramTxQueue, s.dgramTxQueue[consumed:])
			clear(s.dgramTxQueue[rem:])
			s.dgramTxQueue = s.dgramTxQueue[:rem]
		}
		s.dgramTxLen.Store(int32(len(s.dgramTxQueue)))
	}
	return dst
}

// removeWritableIfEmpty 在持有 writableMu 锁内原子复核 !st.hasWritableData() 后再摘除，
// 彻底消除锁外判空与并发 Write()/markStreamWritable 之间的丢失唤醒竞态。
func (s *Session) removeWritableIfEmpty(st *Stream) {
	s.writableMu.Lock()
	if _, exists := s.writableSet[st.id]; exists && !st.hasWritableData() {
		delete(s.writableSet, st.id)
		for i, item := range s.writableList {
			if item == st {
				s.writableList[i] = s.writableList[len(s.writableList)-1]
				s.writableList[len(s.writableList)-1] = nil
				s.writableList = s.writableList[:len(s.writableList)-1]
				s.writableLen.Store(int32(len(s.writableList)))
				break
			}
		}
	}
	s.writableMu.Unlock()
}

func (s *Session) packStreams(dst []byte, maxPlain int, rel []ReliableFrame, ackElicit bool) ([]byte, []ReliableFrame, bool) {
	if s.writableLen.Load() == 0 {
		return dst, rel, ackElicit
	}
	for {
		rem := maxPlain - len(dst)
		if rem < 24 {
			break
		}

		// 公平轮询可写流（Round-Robin），保证单条大下载流永不饿死并发 AI SSE / 网页小流！
		s.writableMu.Lock()
		n := len(s.writableList)
		if n == 0 {
			s.writableMu.Unlock()
			break
		}
		if s.rrCursor >= n {
			s.rrCursor = 0
		}
		st := s.writableList[s.rrCursor]
		s.rrCursor = (s.rrCursor + 1) % n
		s.writableMu.Unlock()

		s.connWinMu.Lock()
		var connCredit uint64
		if s.connPeerMaxData > s.connDataSent {
			connCredit = s.connPeerMaxData - s.connDataSent
		}
		s.connWinMu.Unlock()

		maxData := rem - 16 // 为 StreamData varint 头预留 16B
		if maxData <= 0 {
			break
		}
		rf, ok, more := st.popSendData(maxData, connCredit)
		if !ok {
			if !st.hasWritableData() {
				s.removeWritableIfEmpty(st)
			}
			// 若会话流控窗口耗尽，立即退出避免空转
			if connCredit == 0 {
				break
			}
			continue
		}

		if rf.Kind == RFStreamData && len(rf.Data) > 0 {
			s.connWinMu.Lock()
			s.connDataSent += uint64(len(rf.Data))
			s.connWinMu.Unlock()
		}
		dst = appendReliableFrame(dst, rf)
		rel = append(rel, rf)
		ackElicit = true

		if !more {
			s.removeWritableIfEmpty(st)
		}

		// 若本包已接近填满（剩 < 64B），立刻打包发出提高拼包效率
		if maxPlain-len(dst) < 64 {
			break
		}
	}
	return dst, rel, ackElicit
}

// Unused import guard for crypto/rand (kept for future random helpers)
var _ = rand.Reader
