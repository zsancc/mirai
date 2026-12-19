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
	dialing         chan struct{} // 避免并发请求同时发起多个重复 UDP 握手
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
	}
}

// dialStream 在已有活跃 UDP 会话上 0 握手开流；若尚无会话则用 0-RTT 首流一次性建连！
func (m *udpClientManager) dialStream(ctx context.Context, target protocol.Address, autoMode bool) (*udpproto.Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return nil, net.ErrClosed
		}
		if autoMode && time.Now().Before(m.udpBlockedUntil) {
			m.mu.Unlock()
			return nil, errUDPAutoBlocked
		}
		if m.sess != nil && !m.sess.IsClosed() {
			s := m.sess
			m.mu.Unlock()
			st, err := s.OpenStream(target)
			if err == nil {
				return st, nil
			}
			// 会话刚好关闭，清理后重试新建
			m.mu.Lock()
			if m.sess == s {
				m.sess = nil
			}
			m.mu.Unlock()
			continue
		}
		if m.dialing != nil {
			waitCh := m.dialing
			m.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		// 当前协程抢到建连权：携带 EarlyTarget 真 0-RTT 打开首流！
		waitCh := make(chan struct{})
		m.dialing = waitCh
		m.mu.Unlock()

		sess, earlySt, err := udpproto.DialSession(ctx, m.buildDialOpts(&target, nil, autoMode))

		m.mu.Lock()
		m.dialing = nil
		if err == nil {
			if m.closed {
				m.mu.Unlock()
				close(waitCh)
				_ = sess.Close()
				return nil, net.ErrClosed
			}
			m.sess = sess
		} else if autoMode && ctx.Err() == nil && m.client.serverAddr != "" {
			// 在唤醒并发等待协程前立刻持锁写入冷却标记，避免其他并发请求白等第二轮 2.5s UDP 超时
			m.markUDPBlockedLocked()
		}
		m.mu.Unlock()
		close(waitCh)

		if err != nil {
			return nil, err
		}
		if earlySt != nil {
			return earlySt, nil
		}
		return sess.OpenStream(target)
	}
}

// getOrDialSession 获取或新建活跃 UDP 会话（供原生 Datagram 通道使用）。
func (m *udpClientManager) getOrDialSession(ctx context.Context, autoMode bool) (*udpproto.Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return nil, net.ErrClosed
		}
		if autoMode && time.Now().Before(m.udpBlockedUntil) {
			m.mu.Unlock()
			return nil, errUDPAutoBlocked
		}
		if m.sess != nil && !m.sess.IsClosed() {
			s := m.sess
			m.mu.Unlock()
			return s, nil
		}
		if m.dialing != nil {
			waitCh := m.dialing
			m.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		waitCh := make(chan struct{})
		m.dialing = waitCh
		m.mu.Unlock()

		sess, _, err := udpproto.DialSession(ctx, m.buildDialOpts(nil, nil, autoMode))

		m.mu.Lock()
		m.dialing = nil
		if err == nil {
			if m.closed {
				m.mu.Unlock()
				close(waitCh)
				_ = sess.Close()
				return nil, net.ErrClosed
			}
			m.sess = sess
		} else if autoMode && ctx.Err() == nil && m.client.serverAddr != "" {
			// 在唤醒并发等待协程前立刻持锁写入冷却标记，避免其他并发请求白等第二轮 2.5s UDP 超时
			m.markUDPBlockedLocked()
		}
		m.mu.Unlock()
		close(waitCh)

		if err != nil {
			return nil, err
		}
		return sess, nil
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
	m.mu.Unlock()
	if s != nil {
		_ = s.Close()
	}
}
