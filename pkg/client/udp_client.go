package client

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/zsancc/mirai/pkg/protocol"
	"github.com/zsancc/mirai/pkg/udpproto"
)

var errUDPAutoBlocked = errors.New("mirai/client: udp temporarily in fallback cooldown")

const (
	TransportTCP  = "tcp"
	TransportUDP  = "udp"
	TransportAuto = "auto"

	defaultUDPFallbackTTL      = 60 * time.Second
	defaultAutoUDPHandshakeTTL = 2500 * time.Millisecond
)

func normalizeTransport(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "udp":
		return TransportUDP
	case "auto", "dual":
		return TransportAuto
	default:
		return TransportTCP
	}
}

func parseClientUDPCC(mode string) uint8 {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "brutal":
		return udpproto.CCModeBrutal
	default:
		// ""、"mirai"、"auto"、"bbr" 全部统一映射到自研融合流控 MiraiCC
		return udpproto.CCModeMirai
	}
}

// udpClientManager 管理客户端的复用 UDP 会话（懒建连、0-RTT 首流、断线自动重建、auto 模式冷却回落）。
type udpClientManager struct {
	client *Client

	mu              sync.Mutex
	sess            *udpproto.Session
	draining        map[*udpproto.Session]time.Time // 已被替换的旧会话 → 退役时刻
	dialing         chan struct{}                   // 避免并发请求同时发起多个重复 UDP 握手
	recovering      bool                            // 后台失联恢复单飞
	udpBlockedUntil time.Time
	closed          bool
}

func newUDPClientManager(c *Client) *udpClientManager {
	return &udpClientManager{client: c}
}

func (m *udpClientManager) isUDPBlocked() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return time.Now().Before(m.udpBlockedUntil)
}

func (m *udpClientManager) markUDPBlockedLocked() {
	ttl := m.client.udpFallbackTTL
	if ttl <= 0 {
		ttl = defaultUDPFallbackTTL
	}
	m.udpBlockedUntil = time.Now().Add(ttl)
}

func (m *udpClientManager) buildDialOpts(earlyTarget *protocol.Address, earlyData []byte, autoMode bool) udpproto.DialOptions {
	c := m.client
	addr := c.udpServerAddr
	if addr == "" {
		addr = c.serverAddr
	}
	hsTimeout := c.hsTimeout
	if autoMode && hsTimeout > defaultAutoUDPHandshakeTTL {
		hsTimeout = defaultAutoUDPHandshakeTTL
	}
	return udpproto.DialOptions{
		ServerAddr:          addr,
		ServerHopAddrs:      c.udpHopAddrs,
		ServerPublicKey:     c.serverPub,
		UserID:              c.userID,
		UserPSK:             c.userPSK,
		CipherSuite:         c.cipherSuite,
		ObfsSeed:            c.obfsSeed,
		CCMode:              c.udpCCMode,
		UpMbps:              c.udpUpMbps,
		DownMbps:            c.udpDownMbps,
		MTU:                 c.udpMTU,
		MaxConnRecvWindow:   c.udpMaxConnWin,
		MaxStreamRecvWindow: c.udpMaxStreamWin,
		MaxStreamSendQueue:  c.udpMaxStreamSendQ,
		MaxSentRingCap:      c.udpMaxSentRingCap,
		MaxCwndBytes:        c.udpMaxCwnd,
		SockBufBytes:        c.udpSockBufBytes,
		IdleTimeout:         c.udpIdleTimeout,
		DisableKeepAlive:    c.udpDisableKeepAlive,
		KeepAliveMin:        c.udpKeepAliveMin,
		KeepAliveMax:        c.udpKeepAliveMax,
		DisablePortRotate:   c.udpDisableRotate,
		RotateBytesMin:      c.udpRotateMin,
		RotateBytesMax:      c.udpRotateMax,
		BlackholeTimeout:    c.udpBlackholeTimeout,
		HandshakeTimeout:    hsTimeout,
		ListenUDP:           c.packetDialer,
		ResolveAddr:         c.resolveUDPAddr,
		EarlyTarget:         earlyTarget,
		EarlyData:           earlyData,
		OnUnresponsive:      m.onUnresponsive,
	}
}

// UDPDialEvent 描述一次异常拨号或恢复尝试。Fallback 只表示进入回落冷却期，
// 不表示后续 TCP 拨号已成功。
type UDPDialEvent struct {
	AfterSilence bool
	Connected    bool
	Canceled     bool
	Fallback     bool
	Elapsed      time.Duration
}

// track 在会话建成时登记一次，会话关闭后从当前与退役集合中移除。
func (m *udpClientManager) track(s *udpproto.Session) {
	go func() {
		<-s.Done()
		m.mu.Lock()
		if m.sess == s {
			m.sess = nil
		}
		delete(m.draining, s)
		m.mu.Unlock()
	}()
}

// retireLocked 让新请求改用新会话。旧会话暂不关闭：整个网络中断时它可能自行恢复；
// 一旦同一服务端被其他路径证明可达而它仍无回包，由 settle 关闭（见下）。
func (m *udpClientManager) retireLocked(s *udpproto.Session) {
	m.sess = nil
	if m.draining == nil {
		m.draining = make(map[*udpproto.Session]time.Time)
	}
	m.draining[s] = time.Now()
}

// reinstateLocked 在当前没有会话时，重新启用退役后又收到回包的旧会话，避免短暂断网后多做一次握手。
func (m *udpClientManager) reinstateLocked() *udpproto.Session {
	for s, retiredAt := range m.draining {
		if !s.IsClosed() && !s.Unresponsive() && s.LastRecv().After(retiredAt) {
			delete(m.draining, s)
			m.sess = s
			return s
		}
	}
	return nil
}

// settle 关闭在 evidence 时刻之前就已失联、之后仍无任何回包的旧会话。
// evidence 是同一服务端可达的证明时刻（新会话握手完成、当前会话收包或 TCP 连通）。
// 关闭会让旧会话上的流和数据报立即报错，调用方（如 Mihomo）随即重连到新会话或 TCP，
// 而不是一直等到 2*IdleTimeout 的失联回收。
func (m *udpClientManager) settle(evidence time.Time) {
	m.mu.Lock()
	var dead []*udpproto.Session
	for s := range m.draining {
		if s.Unresponsive() && s.SilentSince().Before(evidence) {
			delete(m.draining, s)
			dead = append(dead, s)
		}
	}
	m.mu.Unlock()
	for _, s := range dead {
		_ = s.Close()
	}
}

func (m *udpClientManager) hasUnresponsiveDraining() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for s := range m.draining {
		if s.Unresponsive() {
			return true
		}
	}
	return false
}

// settleViaTCP 供 auto 模式在 UDP 不可用时使用：仅当服务端 TCP 能连通，才说明是 UDP 单独失效，
// 关闭失联的旧 UDP 会话让应用改走 TCP；整个网络中断时 TCP 也连不上，旧会话保留等待恢复。
func (m *udpClientManager) settleViaTCP(ctx context.Context) {
	if m.client.serverAddr == "" || !m.hasUnresponsiveDraining() {
		return
	}
	conn, err := m.client.dialRawTCP(ctx)
	if err != nil {
		return
	}
	_ = conn.Close()
	m.settle(time.Now())
}

// onUnresponsive 由会话在确认失联时异步调用（同一轮失联按退避重复）。
// 后台走与请求相同的 acquire 建连和冷却逻辑，无需等待新请求触发，
// 也能让只剩旧流和持续数据报的场景及时恢复。
func (m *udpClientManager) onUnresponsive(s *udpproto.Session) {
	m.mu.Lock()
	_, retired := m.draining[s]
	if m.closed || m.recovering || (m.sess != s && !retired) {
		m.mu.Unlock()
		return
	}
	m.recovering = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.recovering = false
		m.mu.Unlock()
	}()

	auto := m.client.transport == TransportAuto
	timeout := m.client.hsTimeout
	if auto && timeout > defaultAutoUDPHandshakeTTL {
		timeout = defaultAutoUDPHandshakeTTL
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout+time.Second)
	defer cancel()
	if _, _, err := m.acquire(ctx, nil, auto); err != nil && auto && !errors.Is(err, net.ErrClosed) {
		tctx, tcancel := context.WithTimeout(context.Background(), timeout)
		defer tcancel()
		m.settleViaTCP(tctx)
	}
}

func (m *udpClientManager) dialStream(ctx context.Context, target protocol.Address, autoMode bool) (*udpproto.Stream, error) {
	for {
		sess, early, err := m.acquire(ctx, &target, autoMode)
		if err != nil || early != nil {
			return early, err
		}
		st, err := sess.OpenStream(target)
		if !errors.Is(err, udpproto.ErrSessionClosed) {
			return st, err
		}
		// 仅当会话恰好关闭、开流帧尚未入队时才重试。
	}
}

func (m *udpClientManager) getOrDialSession(ctx context.Context, autoMode bool) (*udpproto.Session, error) {
	sess, _, err := m.acquire(ctx, nil, autoMode)
	return sess, err
}

// acquire 让流和数据报共用同一次建连、失联判断和冷却决策。
// 仅建连者携带自己的首流，等待者在建成的会话上分别开流。
func (m *udpClientManager) acquire(ctx context.Context, target *protocol.Address, autoMode bool) (*udpproto.Session, *udpproto.Stream, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return nil, nil, net.ErrClosed
		}
		if autoMode && time.Now().Before(m.udpBlockedUntil) {
			m.mu.Unlock()
			return nil, nil, errUDPAutoBlocked
		}
		if m.dialing != nil {
			waitCh := m.dialing
			m.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
		var event UDPDialEvent
		if s := m.sess; s != nil && !s.IsClosed() {
			if !s.Unresponsive() {
				needSettle := len(m.draining) > 0
				m.mu.Unlock()
				if needSettle {
					m.settle(s.LastRecv())
				}
				return s, nil, nil
			}
			m.retireLocked(s)
			event.AfterSilence = true
		}
		if s := m.reinstateLocked(); s != nil {
			needSettle := len(m.draining) > 0
			m.mu.Unlock()
			if needSettle {
				m.settle(s.LastRecv())
			}
			return s, nil, nil
		}
		waitCh := make(chan struct{})
		m.dialing = waitCh
		m.mu.Unlock()

		start := time.Now()
		sess, early, err := udpproto.DialSession(ctx, m.buildDialOpts(target, nil, autoMode))
		event.Elapsed = time.Since(start)
		m.mu.Lock()
		m.dialing = nil
		if m.closed {
			m.mu.Unlock()
			close(waitCh)
			if sess != nil {
				_ = sess.Close()
			}
			return nil, nil, net.ErrClosed
		}
		var connectedAt time.Time
		needSettle := false
		if err == nil {
			m.sess = sess
			m.track(sess)
			event.Connected = true
			connectedAt = time.Now()
			needSettle = len(m.draining) > 0
		} else if ctx.Err() != nil {
			event.Canceled = true
		} else if autoMode && m.client.serverAddr != "" {
			// 先记下冷却再唤醒等待者，避免并发请求重复等握手超时。
			m.markUDPBlockedLocked()
			event.Fallback = true
		}
		m.mu.Unlock()
		close(waitCh)
		if needSettle {
			// 新会话握手成功即证明同一服务端 UDP 可达，仍无回包的旧会话可判定已被对端遗忘。
			m.settle(connectedAt)
		}
		if cb := m.client.onUDPDial; cb != nil && (event.AfterSilence || err != nil) {
			cb(event)
		}
		return sess, early, err
	}
}

func (m *udpClientManager) currentSession() *udpproto.Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sess != nil && !m.sess.IsClosed() {
		return m.sess
	}
	return nil
}

func (m *udpClientManager) Close() {
	m.mu.Lock()
	m.closed = true
	s := m.sess
	m.sess = nil
	draining := m.draining
	m.draining = nil
	m.mu.Unlock()
	for old := range draining {
		_ = old.Close()
	}
	if s != nil {
		_ = s.Close()
	}
}
