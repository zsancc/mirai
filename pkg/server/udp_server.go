package server

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zsancc/mirai/pkg/protocol"
	"github.com/zsancc/mirai/pkg/udpproto"
)

func parseUDPCCMode(mode string) uint8 {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "brutal":
		return udpproto.CCModeBrutal
	default:
		// ""、"mirai"、"auto"、"bbr" 全部统一映射到自研融合流控 MiraiCC
		return udpproto.CCModeMirai
	}
}

// initUDPServer 懒初始化与 TCP 服务端共用同一套 UserManager/密钥/混淆画像与内存自适应档位的 UDPServer。
func (s *Server) initUDPServer() (*udpproto.UDPServer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	if s.udpSrv != nil {
		return s.udpSrv, nil
	}

	mp := s.memProfile
	maxConnWin := mp.MaxConnWindow
	if s.udpCfg.MaxConnWindowMB > 0 {
		maxConnWin = uint64(s.udpCfg.MaxConnWindowMB) * 1024 * 1024
	}
	maxStreamWin := mp.MaxStreamWindow
	if s.udpCfg.MaxStreamWindowMB > 0 {
		maxStreamWin = uint64(s.udpCfg.MaxStreamWindowMB) * 1024 * 1024
	} else if s.udpCfg.MaxConnWindowMB > 0 {
		maxStreamWin = maxConnWin * 3 / 4
	}
	if maxStreamWin < 512*1024 {
		maxStreamWin = 512 * 1024
	}
	if maxStreamWin > maxConnWin {
		maxStreamWin = maxConnWin
	}

	maxCwnd := mp.MaxCwndBytes
	if s.udpCfg.MaxConnWindowMB > 0 {
		maxCwnd = int(maxConnWin)
		if maxCwnd > 24*1024*1024 {
			maxCwnd = 24 * 1024 * 1024
		}
	}
	sockBuf := mp.SockBufBytes
	if s.udpCfg.SockBufKB > 0 {
		sockBuf = s.udpCfg.SockBufKB * 1024
	}
	udpIdle := s.udpCfg.IdleTimeout
	if udpIdle <= 0 {
		udpIdle = s.idleTTL
	}
	// 若用户手工放大了单会话窗超过默认总预算，同步放宽总预算以免手填被压死
	totalBudget := mp.TotalWindowBudget
	if totalBudget > 0 && totalBudget < maxConnWin {
		totalBudget = maxConnWin
	}

	us, err := udpproto.NewUDPServer(udpproto.UDPServerConfig{
		ServerPrivateKey:    s.privKey,
		ServerPublicKey:     s.pubKey,
		ObfsSeed:            s.obfsSeed,
		Authenticator:       s.users,
		ReplayCache:         s.replayCache,
		DefaultCCMode:       parseUDPCCMode(s.udpCfg.CCMode),
		ForceCCMode:         s.udpCfg.ForceCC,
		MaxSendMbps:         s.udpCfg.MaxSendMbps,
		MaxRecvMbps:         s.udpCfg.MaxRecvMbps,
		MTU:                 s.udpCfg.MTU,
		MaxConnRecvWindow:   maxConnWin,
		MaxStreamRecvWindow: maxStreamWin,
		MaxStreamSendQueue:  mp.MaxStreamSendQueue,
		MaxSentRingCap:      mp.MaxSentRingCap,
		TotalWindowBudget:   totalBudget,
		MaxCwndBytes:        maxCwnd,
		SockBufBytes:        sockBuf,
		IdleTimeout:         udpIdle,
		OnSessionAccept:     s.onUDPSessionAccept,
	})
	if err != nil {
		return nil, err
	}
	s.udpSrv = us
	return us, nil
}

// ServeUDP 在指定 *net.UDPConn 上启动 mirai-udp 批量收发服务循环（可并发监听多个端口支持 Port Hopping）。
func (s *Server) ServeUDP(conn *net.UDPConn) error {
	us, err := s.initUDPServer()
	if err != nil {
		_ = conn.Close()
		return err
	}
	return us.ServeConn(conn)
}

// ServeUDPAddr 在单个或多个逗号分隔地址上启动 UDP 监听（例如 ":55891" 或 ":55524,:55525,:55526"）。
func (s *Server) ServeUDPAddr(listenSpec string) ([]*net.UDPConn, error) {
	parts := strings.Split(listenSpec, ",")
	var conns []*net.UDPConn
	for _, raw := range parts {
		addrStr := strings.TrimSpace(raw)
		if addrStr == "" {
			continue
		}
		ua, err := net.ResolveUDPAddr("udp", addrStr)
		if err != nil {
			for _, c := range conns {
				_ = c.Close()
			}
			return nil, fmt.Errorf("mirai/server: resolve udp listen %q: %w", addrStr, err)
		}
		c, err := net.ListenUDP("udp", ua)
		if err != nil {
			for _, old := range conns {
				_ = old.Close()
			}
			return nil, fmt.Errorf("mirai/server: listen udp %q: %w", addrStr, err)
		}
		conns = append(conns, c)
	}
	if len(conns) == 0 {
		return nil, fmt.Errorf("mirai/server: empty udp listen address")
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
		return nil, net.ErrClosed
	}
	s.wg.Add(len(conns))
	s.mu.Unlock()
	for _, c := range conns {
		go func(uc *net.UDPConn) {
			defer s.wg.Done()
			_ = s.ServeUDP(uc)
		}(c)
	}
	return conns, nil
}

func (s *Server) onUDPSessionAccept(userID string, sess *udpproto.Session) (udpproto.SessionHooks, bool) {
	handle, ok := s.users.AcquireConn(userID, sess)
	if !ok {
		return udpproto.SessionHooks{}, false
	}
	relays := newServerDatagramMux(sess)

	return udpproto.SessionHooks{
		OnNewStream: func(st *udpproto.Stream) {
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				_ = st.Close()
				return
			}
			s.wg.Add(1)
			s.mu.Unlock()
			defer s.wg.Done()
			s.handleUDPStream(handle.ctx, st)
		},
		OnDatagram: func(flowID uint64, addr protocol.Address, payload []byte) {
			relays.Forward(flowID, addr, payload)
		},
		OnUpload:         handle.AddUpload,
		OnDownload:       handle.AddDownload,
		OnRateLimitDelay: handle.LimitDelay,
		OnClose: func(_ uint64) {
			relays.CloseAll()
			handle.Release()
		},
	}, true
}

func (s *Server) handleUDPStream(ctx context.Context, st *udpproto.Stream) {
	defer st.Close()
	target := st.Target().String()
	dst, err := s.dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		_ = st.Reset(1)
		return
	}
	defer dst.Close()
	if tc, ok := dst.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	// 当前协程统一等待两条拷贝路径，不再为每条流常驻额外的监听协程。
	finished := make(chan struct{}, 2)
	go func() {
		defer func() { finished <- struct{}{} }()
		if err := copyTrackedErr(dst, st, nil, nil); err != nil || st.IsWriteAborted() {
			_ = dst.Close()
			return
		}
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer func() { finished <- struct{}{} }()
		if err := copyTrackedErr(st, dst, nil, nil); err != nil && !st.IsWriteAborted() {
			_ = dst.Close()
		}
		_ = st.CloseWrite()
	}()

	stopSending, reset, canceled := st.WriteAborted(), st.ResetDone(), ctx.Done()
	for left := 2; left > 0; {
		select {
		case <-finished:
			left--
		case <-stopSending:
			// 客户端停止接收，但已排队的上传仍须排空。继续监听后续强制中止。
			stopSending = nil
			if err := dst.SetReadDeadline(time.Now()); err != nil {
				_ = dst.Close()
			}
		case <-reset:
			reset = nil
			_ = dst.Close()
		case <-canceled:
			canceled = nil
			_ = dst.Close()
		}
	}
}

const (
	maxDatagramFlowsPerSession = 256              // 单会话原生 Datagram 上游 UDP Socket 上限，防恶意刷 flowID 打爆 FD
	datagramDNSCacheTTL        = 60 * time.Second // 域名 Datagram 轻量 DNS 缓存 TTL
	datagramDNSCacheMax        = 1024
	datagramDNSQueueCap        = 128
	datagramDNSWorkers         = 4
)

type cachedDNSIP struct {
	ip       net.IP
	expireAt int64
}

type asyncDatagramJob struct {
	flowID  uint64
	dstAddr protocol.Address
	payload []byte
}

// serverDatagramMux 管理单条 UDP 会话下各个原生 Datagram FlowID 对应的上游公网 UDP Socket。
// IPv4/IPv6 目标零解析直发；域名目标走 TTL 缓存 + 有界异步 worker 解析，绝不阻塞全服收包循环。
type serverDatagramMux struct {
	sess   *udpproto.Session
	mu     sync.Mutex
	flows  map[uint64]*datagramUpstream
	closed bool

	dnsMu     sync.RWMutex
	dnsCache  map[string]cachedDNSIP
	dnsOnce   sync.Once
	dnsQueue  chan asyncDatagramJob
	dnsCtx    context.Context
	dnsCancel context.CancelFunc
	dnsWG     sync.WaitGroup
}

type datagramUpstream struct {
	conn       *net.UDPConn
	lastActive atomic.Int64
}

func newServerDatagramMux(sess *udpproto.Session) *serverDatagramMux {
	ctx, cancel := context.WithCancel(context.Background())
	return &serverDatagramMux{
		sess:      sess,
		flows:     make(map[uint64]*datagramUpstream),
		dnsCache:  make(map[string]cachedDNSIP),
		dnsCtx:    ctx,
		dnsCancel: cancel,
	}
}

func (m *serverDatagramMux) startDNSWorkers() {
	m.dnsOnce.Do(func() {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return
		}
		m.dnsQueue = make(chan asyncDatagramJob, datagramDNSQueueCap)
		m.dnsWG.Add(datagramDNSWorkers)
		m.mu.Unlock()

		for i := 0; i < datagramDNSWorkers; i++ {
			go func() {
				defer m.dnsWG.Done()
				for {
					select {
					case <-m.dnsCtx.Done():
						return
					case job := <-m.dnsQueue:
						m.resolveAndForward(job)
					}
				}
			}()
		}
	})
}

func (m *serverDatagramMux) lookupCachedIP(host string, nowNs int64) (net.IP, bool) {
	m.dnsMu.RLock()
	ent, ok := m.dnsCache[host]
	m.dnsMu.RUnlock()
	if !ok || nowNs >= ent.expireAt {
		return nil, false
	}
	return ent.ip, true
}

func (m *serverDatagramMux) storeCachedIP(host string, ip net.IP, nowNs int64) {
	cp := append(net.IP(nil), ip...)
	m.dnsMu.Lock()
	if len(m.dnsCache) >= datagramDNSCacheMax {
		for k, v := range m.dnsCache {
			if nowNs >= v.expireAt {
				delete(m.dnsCache, k)
			}
		}
		if len(m.dnsCache) >= datagramDNSCacheMax {
			m.dnsCache = make(map[string]cachedDNSIP)
		}
	}
	m.dnsCache[host] = cachedDNSIP{ip: cp, expireAt: nowNs + int64(datagramDNSCacheTTL)}
	m.dnsMu.Unlock()
}

func (m *serverDatagramMux) resolveAndForward(job asyncDatagramJob) {
	nowNs := time.Now().UnixNano()
	if ip, ok := m.lookupCachedIP(job.dstAddr.Host, nowNs); ok {
		m.sendToResolved(job.flowID, &net.UDPAddr{IP: ip, Port: int(job.dstAddr.Port)}, job.payload)
		return
	}
	ctx, cancel := context.WithTimeout(m.dnsCtx, 3*time.Second)
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, job.dstAddr.Host)
	cancel()
	if err != nil || len(ips) == 0 {
		return
	}
	chosen := ips[0].IP
	for _, item := range ips {
		if ip4 := item.IP.To4(); ip4 != nil {
			chosen = ip4
			break
		}
	}
	m.storeCachedIP(job.dstAddr.Host, chosen, time.Now().UnixNano())
	m.sendToResolved(job.flowID, &net.UDPAddr{IP: chosen, Port: int(job.dstAddr.Port)}, job.payload)
}

func (m *serverDatagramMux) Forward(flowID uint64, dstAddr protocol.Address, payload []byte) {
	// 1. 快路径：IPv4 / IPv6 目标零 DNS 解析、零阻塞直接构造 UDPAddr
	if (dstAddr.Type == protocol.AddrIPv4 || dstAddr.Type == protocol.AddrIPv6) && len(dstAddr.IP) > 0 {
		uaddr := &net.UDPAddr{IP: dstAddr.IP, Port: int(dstAddr.Port)}
		m.sendToResolved(flowID, uaddr, payload)
		return
	}
	if ip := net.ParseIP(dstAddr.Host); ip != nil {
		uaddr := &net.UDPAddr{IP: ip, Port: int(dstAddr.Port)}
		m.sendToResolved(flowID, uaddr, payload)
		return
	}

	// 2. 域名目标：先查本地 TTL 缓存，未命中则非阻塞投递给有界异步 DNS worker，绝不阻塞主收包循环
	if dstAddr.Host == "" {
		return
	}
	if ip, ok := m.lookupCachedIP(dstAddr.Host, time.Now().UnixNano()); ok {
		m.sendToResolved(flowID, &net.UDPAddr{IP: ip, Port: int(dstAddr.Port)}, payload)
		return
	}
	m.startDNSWorkers()
	m.mu.Lock()
	q := m.dnsQueue
	closed := m.closed
	m.mu.Unlock()
	if closed || q == nil {
		return
	}
	select {
	case q <- asyncDatagramJob{flowID: flowID, dstAddr: dstAddr, payload: payload}:
	default:
		// 异步解析队列满时静默丢弃不可靠数据报，保护在线数据面
	}
}

func (m *serverDatagramMux) sendToResolved(flowID uint64, uaddr *net.UDPAddr, payload []byte) {
	nowNs := time.Now().UnixNano()
	var evicted *net.UDPConn

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	up, ok := m.flows[flowID]
	if !ok {
		if len(m.flows) >= maxDatagramFlowsPerSession {
			var oldestID uint64
			var oldestTs int64
			first := true
			for fid, item := range m.flows {
				ts := item.lastActive.Load()
				if first || ts < oldestTs {
					oldestID = fid
					oldestTs = ts
					first = false
				}
			}
			if !first {
				if old := m.flows[oldestID]; old != nil {
					evicted = old.conn
				}
				delete(m.flows, oldestID)
			}
		}
		c, err := net.ListenUDP("udp", nil)
		if err != nil {
			m.mu.Unlock()
			if evicted != nil {
				_ = evicted.Close()
			}
			return
		}
		up = &datagramUpstream{conn: c}
		up.lastActive.Store(nowNs)
		m.flows[flowID] = up
		go m.readLoop(flowID, up)
	}
	m.mu.Unlock()

	if evicted != nil {
		_ = evicted.Close()
	}
	up.lastActive.Store(nowNs)
	_, _ = up.conn.WriteToUDP(payload, uaddr)
}

func (m *serverDatagramMux) readLoop(flowID uint64, up *datagramUpstream) {
	defer func() {
		_ = up.conn.Close()
		m.mu.Lock()
		if cur, ok := m.flows[flowID]; ok && cur == up {
			delete(m.flows, flowID)
		}
		m.mu.Unlock()
	}()

	buf := make([]byte, 2048)
	for {
		_ = up.conn.SetReadDeadline(time.Now().Add(65 * time.Second))
		n, src, err := up.conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if time.Since(time.Unix(0, up.lastActive.Load())) >= 60*time.Second {
					return
				}
				continue
			}
			return
		}
		up.lastActive.Store(time.Now().UnixNano())
		var paddr protocol.Address
		if ip4 := src.IP.To4(); ip4 != nil {
			paddr = protocol.Address{Type: protocol.AddrIPv4, Host: ip4.String(), IP: ip4, Port: uint16(src.Port)}
		} else {
			ip16 := src.IP.To16()
			paddr = protocol.Address{Type: protocol.AddrIPv6, Host: ip16.String(), IP: ip16, Port: uint16(src.Port)}
		}
		_ = m.sess.SendDatagram(flowID, paddr, buf[:n])
	}
}

func (m *serverDatagramMux) CloseAll() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	all := make([]*datagramUpstream, 0, len(m.flows))
	for _, up := range m.flows {
		all = append(all, up)
	}
	m.flows = make(map[uint64]*datagramUpstream)
	m.mu.Unlock()

	m.dnsCancel()
	m.dnsWG.Wait()
	for _, up := range all {
		_ = up.conn.Close()
	}
}
