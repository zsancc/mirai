package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	"github.com/zsancc/mirai/pkg/obfs"
	"github.com/zsancc/mirai/pkg/protocol"
	"github.com/zsancc/mirai/pkg/sysmem"
)

// Dialer 与 mihomo 底层出站拨号器签名对齐，便于直接嵌入 adapter/outbound。
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Config 定义客户端连接配置（零时间依赖、零重依赖，支持 TCP / UDP / auto 双栈无缝回落）。
type Config struct {
	ServerAddr          string        `json:"server" yaml:"server"`
	UDPServerAddr       string        `json:"udp_server,omitempty" yaml:"udp-server,omitempty"`               // 可选独立 UDP 地址（如 TCP 55990 + UDP 55891）；留空则复用 ServerAddr
	UDPHopAddrs         []string      `json:"udp_hop_addrs,omitempty" yaml:"udp-hop-addrs,omitempty"`         // 可选服务端多端口跳跃地址列表
	Transport           string        `json:"transport,omitempty" yaml:"transport,omitempty"`                 // ""/"tcp"(默认)、"udp"、"auto"(UDP优先+不可达自动回落TCP)
	ServerPublicKeyHex  string        `json:"public_key" yaml:"public-key"`
	UserID              string        `json:"user_id" yaml:"user-id"`
	UserPSKHex          string        `json:"psk" yaml:"psk"`
	Cipher              string        `json:"cipher,omitempty" yaml:"cipher,omitempty"`                       // aes-256-gcm (默认) 或 chacha20-poly1305
	ObfsSeed            string        `json:"obfs_seed,omitempty" yaml:"obfs-seed,omitempty"`
	Disable0RTT         bool          `json:"disable_0rtt,omitempty" yaml:"disable-0rtt,omitempty"`
	EnableIdlePool      bool          `json:"enable_idle_pool,omitempty" yaml:"enable-idle-pool,omitempty"`
	PoolMaxIdle         int           `json:"pool_max_idle,omitempty" yaml:"pool-max-idle,omitempty"`
	UDPCCMode              string        `json:"udp_cc,omitempty" yaml:"udp-cc,omitempty"`                                     // "mirai"(默认自研统一融合流控) 或 "brutal"
	UDPUpMbps              uint32        `json:"udp_up_mbps,omitempty" yaml:"udp-up-mbps,omitempty"`                           // 可选上行软目标/上限 Mbps（0=全自动）
	UDPDownMbps            uint32        `json:"udp_down_mbps,omitempty" yaml:"udp-down-mbps,omitempty"`                       // 可选下行软目标/上限 Mbps（0=全自动）
	UDPMTU                 int           `json:"udp_mtu,omitempty" yaml:"udp-mtu,omitempty"`                                   // UDP MTU（默认 1350）
	UDPMaxConnWindowMB     int           `json:"udp_max_conn_window_mb,omitempty" yaml:"udp-max-conn-window-mb,omitempty"`     // 单会话最大接收窗口 MB（0=按本机内存自适应）
	UDPMaxStreamWindowMB   int           `json:"udp_max_stream_window_mb,omitempty" yaml:"udp-max-stream-window-mb,omitempty"` // 单流最大接收窗口 MB（0=自动）
	UDPSockBufKB           int           `json:"udp_sock_buf_kb,omitempty" yaml:"udp-sock-buf-kb,omitempty"`                   // 内核 UDP 收发缓冲 KB（0=按内存自动）
	UDPIdleTimeoutSec      int           `json:"udp_idle_timeout_sec,omitempty" yaml:"udp-idle-timeout-sec,omitempty"`         // 空闲销毁秒数（0=默认 90s）
	UDPDisableKeepAlive    bool          `json:"udp_disable_keepalive,omitempty" yaml:"udp-disable-keepalive,omitempty"`       // 显式关闭空闲保活
	UDPKeepAliveMinSec     int           `json:"udp_keepalive_min_sec,omitempty" yaml:"udp-keepalive-min-sec,omitempty"`       // 保活下限秒数（0=默认普适 18s，且运行期随短 NAT 自动收缩）
	UDPKeepAliveMaxSec     int           `json:"udp_keepalive_max_sec,omitempty" yaml:"udp-keepalive-max-sec,omitempty"`       // 保活上限秒数（0=默认普适 24s）
	UDPDisableRotate       bool          `json:"udp_disable_rotate,omitempty" yaml:"udp-disable-rotate,omitempty"`             // 关闭客户端主动源端口轮转
	UDPRotateMinMB         uint64        `json:"udp_rotate_min_mb,omitempty" yaml:"udp-rotate-min-mb,omitempty"`               // 源端口轮转随机下限 MB（0=默认 1536MB）
	UDPRotateMaxMB         uint64        `json:"udp_rotate_max_mb,omitempty" yaml:"udp-rotate-max-mb,omitempty"`               // 源端口轮转随机上限 MB（0=默认 2560MB）
	UDPBlackholeTimeoutMs  int           `json:"udp_blackhole_timeout_ms,omitempty" yaml:"udp-blackhole-timeout-ms,omitempty"` // 黑洞逃逸判定毫秒（0=默认 1500ms）
	UDPFallbackTTLSec      int           `json:"udp_fallback_ttl_sec,omitempty" yaml:"udp-fallback-ttl-sec,omitempty"`         // auto 模式 UDP 失败回落 TCP 冷却秒数（0=默认 60s）
	MemoryLimitMB          int           `json:"memory_limit_mb,omitempty" yaml:"memory-limit-mb,omitempty"`                   // 显式指定内存档位 MB（0=自动探测）
	UDPRotateBytesMin      uint64        `json:"-" yaml:"-"`
	UDPRotateBytesMax      uint64        `json:"-" yaml:"-"`
	UDPFallbackTTL         time.Duration `json:"-" yaml:"-"`
	Dialer                 Dialer                                                                               `json:"-" yaml:"-"`
	PacketDialer           func(ctx context.Context, network string, remote netip.AddrPort) (net.PacketConn, error) `json:"-" yaml:"-"`
	ResolveUDPAddr         func(ctx context.Context, addr string) (netip.AddrPort, error)                       `json:"-" yaml:"-"`
	HandshakeTimeout       time.Duration                                                                        `json:"-" yaml:"-"`
	// OnUDPDial 仅在握手失败或持续无回包后重建时调用，事件不含节点地址和原始错误。
	OnUDPDial func(UDPDialEvent) `json:"-" yaml:"-"`
}

// Client 为可直接嵌入 mihomo 内核的轻量纯 Go 双栈客户端实例。
type Client struct {
	serverAddr          string
	udpServerAddr       string
	udpHopAddrs         []string
	transport           string
	serverPub           []byte
	userID              string
	userPSK             []byte
	cipherSuite         uint8
	obfsSeed            string
	profile             obfs.Profile
	memProfile          sysmem.Profile
	dialer              Dialer
	packetDialer        func(ctx context.Context, network string, remote netip.AddrPort) (net.PacketConn, error)
	resolveUDPAddr      func(ctx context.Context, addr string) (netip.AddrPort, error)
	hsTimeout           time.Duration
	onUDPDial           func(UDPDialEvent)
	enable0RTT          bool
	enableIdlePool      bool
	pool                *protocol.IdlePool
	udpCCMode           uint8
	udpUpMbps           uint32
	udpDownMbps         uint32
	udpMTU              int
	udpMaxConnWin       uint64
	udpMaxStreamWin     uint64
	udpMaxStreamSendQ   int
	udpMaxSentRingCap   int
	udpMaxCwnd          int
	udpSockBufBytes     int
	udpIdleTimeout      time.Duration
	udpDisableKeepAlive bool
	udpKeepAliveMin     time.Duration
	udpKeepAliveMax     time.Duration
	udpDisableRotate    bool
	udpRotateMin        uint64
	udpRotateMax        uint64
	udpBlackholeTimeout time.Duration
	udpFallbackTTL      time.Duration
	udpMgr              *udpClientManager
}

func New(cfg Config) (*Client, error) {
	if cfg.ServerAddr == "" && cfg.UDPServerAddr == "" {
		return nil, fmt.Errorf("mirai/client: server address is required")
	}
	pub, err := mcrypto.ParseKeyHex(cfg.ServerPublicKeyHex)
	if err != nil {
		return nil, fmt.Errorf("mirai/client: invalid public_key: %w", err)
	}
	if cfg.UserID == "" || len(cfg.UserID) > protocol.MaxUserIDLen {
		return nil, fmt.Errorf("mirai/client: invalid user_id %q", cfg.UserID)
	}
	psk, err := mcrypto.ParseKeyHex(cfg.UserPSKHex)
	if err != nil {
		return nil, fmt.Errorf("mirai/client: invalid psk: %w", err)
	}

	suite := mcrypto.CipherAES256GCM
	switch strings.ToLower(strings.TrimSpace(cfg.Cipher)) {
	case "", "aes-256-gcm", "aes256gcm":
		suite = mcrypto.CipherAES256GCM
	case "chacha20-poly1305", "chacha20":
		suite = mcrypto.CipherChaCha20Poly1305
	default:
		return nil, fmt.Errorf("mirai/client: unsupported cipher %q", cfg.Cipher)
	}

	dialer := cfg.Dialer
	if dialer == nil {
		dialer = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	}
	hsTimeout := cfg.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 15 * time.Second
	}

	mp := sysmem.Resolve(cfg.MemoryLimitMB)
	udpMaxConnWin := mp.MaxConnWindow
	if cfg.UDPMaxConnWindowMB > 0 {
		udpMaxConnWin = uint64(cfg.UDPMaxConnWindowMB) * 1024 * 1024
	}
	udpMaxStreamWin := mp.MaxStreamWindow
	if cfg.UDPMaxStreamWindowMB > 0 {
		udpMaxStreamWin = uint64(cfg.UDPMaxStreamWindowMB) * 1024 * 1024
	} else if cfg.UDPMaxConnWindowMB > 0 {
		udpMaxStreamWin = udpMaxConnWin * 3 / 4
	}
	if udpMaxStreamWin < 512*1024 {
		udpMaxStreamWin = 512 * 1024
	}
	if udpMaxStreamWin > udpMaxConnWin {
		udpMaxStreamWin = udpMaxConnWin
	}
	udpMaxCwnd := mp.MaxCwndBytes
	if cfg.UDPMaxConnWindowMB > 0 {
		udpMaxCwnd = int(udpMaxConnWin)
		if udpMaxCwnd > 24*1024*1024 {
			udpMaxCwnd = 24 * 1024 * 1024
		}
	}
	udpSockBuf := mp.SockBufBytes
	if cfg.UDPSockBufKB > 0 {
		udpSockBuf = cfg.UDPSockBufKB * 1024
	}
	rotateMin := cfg.UDPRotateBytesMin
	if rotateMin == 0 && cfg.UDPRotateMinMB > 0 {
		rotateMin = cfg.UDPRotateMinMB * 1024 * 1024
	}
	rotateMax := cfg.UDPRotateBytesMax
	if rotateMax == 0 && cfg.UDPRotateMaxMB > 0 {
		rotateMax = cfg.UDPRotateMaxMB * 1024 * 1024
	}
	fallbackTTL := cfg.UDPFallbackTTL
	if fallbackTTL <= 0 && cfg.UDPFallbackTTLSec > 0 {
		fallbackTTL = time.Duration(cfg.UDPFallbackTTLSec) * time.Second
	}

	transport := normalizeTransport(cfg.Transport)
	c := &Client{
		serverAddr:          cfg.ServerAddr,
		udpServerAddr:       cfg.UDPServerAddr,
		udpHopAddrs:         append([]string(nil), cfg.UDPHopAddrs...),
		transport:           transport,
		serverPub:           pub,
		userID:              cfg.UserID,
		userPSK:             psk,
		cipherSuite:         suite,
		obfsSeed:            cfg.ObfsSeed,
		profile:             obfs.DeriveProfile(pub, cfg.ObfsSeed),
		memProfile:          mp,
		dialer:              dialer,
		packetDialer:        cfg.PacketDialer,
		resolveUDPAddr:      cfg.ResolveUDPAddr,
		hsTimeout:           hsTimeout,
		onUDPDial:           cfg.OnUDPDial,
		enable0RTT:          !cfg.Disable0RTT,
		enableIdlePool:      cfg.EnableIdlePool,
		udpCCMode:           parseClientUDPCC(cfg.UDPCCMode),
		udpUpMbps:           cfg.UDPUpMbps,
		udpDownMbps:         cfg.UDPDownMbps,
		udpMTU:              cfg.UDPMTU,
		udpMaxConnWin:       udpMaxConnWin,
		udpMaxStreamWin:     udpMaxStreamWin,
		udpMaxStreamSendQ:   mp.MaxStreamSendQueue,
		udpMaxSentRingCap:   mp.MaxSentRingCap,
		udpMaxCwnd:          udpMaxCwnd,
		udpSockBufBytes:     udpSockBuf,
		udpIdleTimeout:      time.Duration(cfg.UDPIdleTimeoutSec) * time.Second,
		udpDisableKeepAlive: cfg.UDPDisableKeepAlive,
		udpKeepAliveMin:     time.Duration(cfg.UDPKeepAliveMinSec) * time.Second,
		udpKeepAliveMax:     time.Duration(cfg.UDPKeepAliveMaxSec) * time.Second,
		udpDisableRotate:    cfg.UDPDisableRotate,
		udpRotateMin:        rotateMin,
		udpRotateMax:        rotateMax,
		udpBlackholeTimeout: time.Duration(cfg.UDPBlackholeTimeoutMs) * time.Millisecond,
		udpFallbackTTL:      fallbackTTL,
	}
	if cfg.EnableIdlePool {
		c.pool = protocol.NewIdlePool(cfg.PoolMaxIdle, protocol.DefaultPoolMinIdleTTL, protocol.DefaultPoolMaxIdleTTL)
	}
	if transport == TransportUDP || transport == TransportAuto {
		c.udpMgr = newUDPClientManager(c)
	}
	return c, nil
}

// MemoryProfile 返回当前客户端解析出的内存自适应档位。
func (c *Client) MemoryProfile() sysmem.Profile {
	return c.memProfile
}

// Close 释放本地连接池与复用 UDP 会话（若有）。
func (c *Client) Close() error {
	if c.pool != nil {
		c.pool.Close()
	}
	if c.udpMgr != nil {
		c.udpMgr.Close()
	}
	return nil
}

// DialContext 建立代理 TCP 连接：
//   - transport=udp  ：走 mirai-udp 多路复用无 HOL 流（首连真 0-RTT）
//   - transport=auto ：优先走 mirai-udp，若 UDP 不可达则自动无缝回落 mirai v3.1 TCP 并记录冷却期
//   - transport=tcp  ：走 mirai v3.1 TCP（开启 EnableIdlePool 时秒取热池，否则 0-RTT 直通）
func (c *Client) DialContext(ctx context.Context, targetAddr string) (net.Conn, error) {
	switch c.transport {
	case TransportUDP:
		target, err := protocol.ParseAddress(targetAddr)
		if err != nil {
			return nil, err
		}
		return c.udpMgr.dialStream(ctx, target, false)
	case TransportAuto:
		if c.udpMgr != nil && !c.udpMgr.isUDPBlocked() {
			target, err := protocol.ParseAddress(targetAddr)
			if err != nil {
				return nil, err
			}
			st, uerr := c.udpMgr.dialStream(ctx, target, true)
			if uerr == nil {
				return st, nil
			}
			// 调用方主动取消/超时或客户端已关闭时，绝不污染全局 UDP 冷却，也无需继续回落拨 TCP
			if ctx.Err() != nil || errors.Is(uerr, net.ErrClosed) {
				return nil, uerr
			}
			// 真正的 UDP 不可达已在 udpMgr 执行握手协程内原子写入冷却，此处仅负责回落 TCP 兜底
			if c.serverAddr == "" {
				return nil, uerr
			}
		}
	}
	if c.enableIdlePool && c.pool != nil {
		return c.DialReusableContext(ctx, targetAddr)
	}
	return c.DialDirectContext(ctx, targetAddr)
}

// DialPacket 建立代理 UDP 通道（返回标准 net.PacketConn，直接对接 mihomo ListenPacketContext）：
// UDP 模式下走原生不可靠 Datagram（0 ARQ / 0 HOL），TCP 模式或 auto 回落时自动走 UDP-over-TCP。
func (c *Client) DialPacket(ctx context.Context) (net.PacketConn, error) {
	switch c.transport {
	case TransportUDP:
		sess, err := c.udpMgr.getOrDialSession(ctx, false)
		if err != nil {
			return nil, err
		}
		return sess.OpenDatagram()
	case TransportAuto:
		if c.udpMgr != nil && !c.udpMgr.isUDPBlocked() {
			sess, err := c.udpMgr.getOrDialSession(ctx, true)
			if err == nil {
				return sess.OpenDatagram()
			}
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil, err
			}
			if c.serverAddr == "" {
				return nil, err
			}
		}
	}
	return c.DialUDP(ctx)
}

// DialDirectContext 建立单条直通 TCP 连接（默认开启真 0-RTT 首包捎带）。
func (c *Client) DialDirectContext(ctx context.Context, targetAddr string) (net.Conn, error) {
	target, err := protocol.ParseAddress(targetAddr)
	if err != nil {
		return nil, err
	}
	raw, err := c.dialRawTCP(ctx)
	if err != nil {
		return nil, err
	}
	opts := c.baseHandshakeOpts(protocol.ModeTCP, target)
	if c.enable0RTT {
		return protocol.NewEarlyConn(raw, opts, nil), nil
	}
	stream, err := c.completeSyncHandshake(ctx, raw, opts)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return stream, nil
}

// DialReusableContext 优先从惰性短保活池秒取热连接（0 握手、1 RTT 响应），池空则新建 0-RTT 可复用隧道。
func (c *Client) DialReusableContext(ctx context.Context, targetAddr string) (net.Conn, error) {
	target, err := protocol.ParseAddress(targetAddr)
	if err != nil {
		return nil, err
	}
	if c.pool != nil {
		if hot := c.pool.Get(); hot != nil {
			return protocol.NewReusedPooledConn(c.pool, hot, target), nil
		}
	}
	raw, err := c.dialRawTCP(ctx)
	if err != nil {
		return nil, err
	}
	opts := c.baseHandshakeOpts(protocol.ModeReusable, target)
	if c.enable0RTT {
		return protocol.NewFreshPooledConn(c.pool, raw, opts), nil
	}
	stream, err := c.completeSyncHandshake(ctx, raw, opts)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return protocol.NewSyncFreshPooledConn(c.pool, stream, target), nil
}

// DialUDP 建立一条 UDP-over-TCP 加密隧道（对应 mihomo outbound.ListenPacketContext）。
func (c *Client) DialUDP(ctx context.Context) (*protocol.UDPTunnelConn, error) {
	raw, err := c.dialRawTCP(ctx)
	if err != nil {
		return nil, err
	}
	opts := c.baseHandshakeOpts(protocol.ModeUDP, protocol.Address{})
	stream, err := c.completeSyncHandshake(ctx, raw, opts)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return protocol.NewUDPTunnelConn(stream), nil
}

func (c *Client) baseHandshakeOpts(mode uint8, target protocol.Address) protocol.ClientHandshakeOptions {
	return protocol.ClientHandshakeOptions{
		ServerPublicKey: c.serverPub,
		UserID:          c.userID,
		UserPSK:         c.userPSK,
		CipherSuite:     c.cipherSuite,
		Mode:            mode,
		TargetAddr:      target,
		Profile:         &c.profile,
	}
}

func (c *Client) dialRawTCP(ctx context.Context) (net.Conn, error) {
	raw, err := c.dialer.DialContext(ctx, "tcp", c.serverAddr)
	if err != nil {
		return nil, fmt.Errorf("mirai/client: dial server: %w", err)
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return raw, nil
}

func (c *Client) completeSyncHandshake(ctx context.Context, raw net.Conn, opts protocol.ClientHandshakeOptions) (*protocol.StreamConn, error) {
	deadline := time.Now().Add(c.hsTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = raw.SetDeadline(deadline)
	stream, err := protocol.ClientHandshake(raw, opts)
	if err != nil {
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return stream, nil
}
