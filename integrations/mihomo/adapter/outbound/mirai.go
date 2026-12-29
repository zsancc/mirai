package outbound

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	miraiclient "github.com/zsancc/mirai/pkg/client"
)

// Mirai 为 mihomo 原生内嵌的 mirai TCP+UDP 双栈抗 DPI 高速出站适配器。
// 支持 0-RTT TCP（含惰性热连接池）、自研非 QUIC/DTLS UDP（Mirai-CC 统一融合流控、
// 原生零 HOL Datagram、源端口无感轮转与多口跳跃）、以及 auto 模式无缝回落。
type Mirai struct {
	*Base
	option *MiraiOption
	client *miraiclient.Client
}

type MiraiOption struct {
	BasicOption
	Name     string `proxy:"name"`
	Server   string `proxy:"server"`
	Port     int    `proxy:"port"`
	UDPPort  int    `proxy:"udp-port,omitempty"`  // 可选独立 UDP 端口（留空则复用 port）
	UDPPorts string `proxy:"udp-ports,omitempty"` // 可选多端口跳跃（支持 "55524-55526" 或 "55524,55525"）

	Transport string `proxy:"transport,omitempty"` // auto(默认，UDP优先+不通回落TCP) | udp | tcp
	PublicKey string `proxy:"public-key"`          // 服务端 64 位十六进制 X25519 公钥
	UserID    string `proxy:"user-id"`             // 用户标识
	PSK       string `proxy:"psk"`                 // 用户 64 位十六进制预共享密钥
	Cipher    string `proxy:"cipher,omitempty"`    // aes-256-gcm (默认) | chacha20-poly1305
	ObfsSeed  string `proxy:"obfs-seed,omitempty"` // 可选混淆种子（须与服务端一致）

	UDP            *bool `proxy:"udp,omitempty"`              // 是否开启代理 UDP 转发（默认 true）
	Disable0RTT    bool  `proxy:"disable-0rtt,omitempty"`     // 关闭 TCP 首包 0-RTT 捎带
	EnableIdlePool *bool `proxy:"enable-idle-pool,omitempty"` // 开启 TCP 惰性热连接池（默认 true）
	PoolMaxIdle    int   `proxy:"pool-max-idle,omitempty"`    // TCP 热池最大空闲数

	// 以下为可选 UDP 进阶与自适应参数（全部留 0 则全自动自适应）
	UDPCC                 string `proxy:"udp-cc,omitempty"`                   // mirai(默认自研统一融合流控) | brutal
	UDPUpMbps             uint32 `proxy:"udp-up-mbps,omitempty"`              // 可选上行软目标/上限 Mbps (0=自动)
	UDPDownMbps           uint32 `proxy:"udp-down-mbps,omitempty"`            // 可选下行软目标/上限 Mbps (0=自动)
	UDPMTU                int    `proxy:"udp-mtu,omitempty"`                  // UDP MTU（默认 1350）
	UDPMaxConnWindowMB    int    `proxy:"udp-max-conn-window-mb,omitempty"`   // 会话总接收窗 MB (0=按内存自动)
	UDPMaxStreamWindowMB  int    `proxy:"udp-max-stream-window-mb,omitempty"` // 单流接收窗 MB (0=自动)
	UDPSockBufKB          int    `proxy:"udp-sock-buf-kb,omitempty"`          // 内核 UDP 缓冲 KB (0=自动)
	UDPIdleTimeoutSec     int    `proxy:"udp-idle-timeout-sec,omitempty"`     // 会话空闲销毁秒数 (0=默认 90s)
	UDPDisableKeepAlive   bool   `proxy:"udp-disable-keepalive,omitempty"`    // 关闭保活
	UDPKeepAliveMinSec    int    `proxy:"udp-keepalive-min-sec,omitempty"`    // 保活下限秒数 (0=默认 18s + 黑洞自学习)
	UDPKeepAliveMaxSec    int    `proxy:"udp-keepalive-max-sec,omitempty"`    // 保活上限秒数 (0=默认 24s)
	UDPDisableRotate      bool   `proxy:"udp-disable-rotate,omitempty"`       // 关闭源端口主动轮转
	UDPRotateMinMB        uint64 `proxy:"udp-rotate-min-mb,omitempty"`        // 源端口轮转随机下限 MB (0=默认 1536MB)
	UDPRotateMaxMB        uint64 `proxy:"udp-rotate-max-mb,omitempty"`        // 源端口轮转随机上限 MB (0=默认 2560MB)
	UDPBlackholeTimeoutMs int    `proxy:"udp-blackhole-timeout-ms,omitempty"` // 黑洞逃逸判定毫秒 (0=默认 1500ms)
	UDPFallbackTTLSec     int    `proxy:"udp-fallback-ttl-sec,omitempty"`     // auto 模式 UDP 失败回落冷却秒数 (0=默认 60s)
	MemoryLimitMB         int    `proxy:"memory-limit-mb,omitempty"`          // 显式指定内存档位 MB (0=自动)
	HandshakeTimeoutSec   int    `proxy:"handshake-timeout,omitempty"`        // 握手超时秒数 (0=默认)
}

// 仅用于本进程内关联异常日志，不记录节点名、地址、密钥或原始错误。
var miraiInstance atomic.Uint64

func NewMirai(option MiraiOption) (*Mirai, error) {
	if option.Server == "" {
		return nil, fmt.Errorf("mirai: server is required")
	}
	if option.Port <= 0 || option.Port > 65535 {
		if option.UDPPort <= 0 || option.UDPPort > 65535 {
			return nil, fmt.Errorf("mirai: valid port (1-65535) is required")
		}
	}
	if option.PublicKey == "" || option.UserID == "" || option.PSK == "" {
		return nil, fmt.Errorf("mirai: public-key, user-id and psk are required")
	}

	transport := strings.ToLower(strings.TrimSpace(option.Transport))
	if transport == "" {
		transport = miraiclient.TransportAuto
	}
	switch transport {
	case miraiclient.TransportTCP, miraiclient.TransportUDP, miraiclient.TransportAuto, "dual":
	default:
		return nil, fmt.Errorf("mirai: unsupported transport %q (expected auto|udp|tcp)", option.Transport)
	}

	udpEnabled := true
	if option.UDP != nil {
		udpEnabled = *option.UDP
	}
	enableIdlePool := true
	if option.EnableIdlePool != nil {
		enableIdlePool = *option.EnableIdlePool
	}

	mainPort := option.Port
	if mainPort <= 0 {
		mainPort = option.UDPPort
	}
	serverAddr := ""
	if option.Port > 0 {
		serverAddr = net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	}
	udpServerAddr := ""
	if option.UDPPort > 0 {
		udpServerAddr = net.JoinHostPort(option.Server, strconv.Itoa(option.UDPPort))
	}
	hopAddrs, err := parseMiraiHopAddrs(option.Server, option.UDPPorts)
	if err != nil {
		return nil, err
	}
	if udpServerAddr == "" && len(hopAddrs) > 0 {
		udpServerAddr = hopAddrs[0]
	}

	outbound := &Mirai{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         net.JoinHostPort(option.Server, strconv.Itoa(mainPort)),
			Type:         C.Mirai,
			ProviderName: option.ProviderName,
			UDP:          udpEnabled,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option: &option,
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())

	var hsTimeout time.Duration
	if option.HandshakeTimeoutSec > 0 {
		hsTimeout = time.Duration(option.HandshakeTimeoutSec) * time.Second
	}

	instance := miraiInstance.Add(1)
	cliCfg := miraiclient.Config{
		ServerAddr:            serverAddr,
		UDPServerAddr:         udpServerAddr,
		UDPHopAddrs:           hopAddrs,
		Transport:             transport,
		ServerPublicKeyHex:    option.PublicKey,
		UserID:                option.UserID,
		UserPSKHex:            option.PSK,
		Cipher:                option.Cipher,
		ObfsSeed:              option.ObfsSeed,
		Disable0RTT:           option.Disable0RTT,
		EnableIdlePool:        enableIdlePool,
		PoolMaxIdle:           option.PoolMaxIdle,
		UDPCCMode:             option.UDPCC,
		UDPUpMbps:             option.UDPUpMbps,
		UDPDownMbps:           option.UDPDownMbps,
		UDPMTU:                option.UDPMTU,
		UDPMaxConnWindowMB:    option.UDPMaxConnWindowMB,
		UDPMaxStreamWindowMB:  option.UDPMaxStreamWindowMB,
		UDPSockBufKB:          option.UDPSockBufKB,
		UDPIdleTimeoutSec:     option.UDPIdleTimeoutSec,
		UDPDisableKeepAlive:   option.UDPDisableKeepAlive,
		UDPKeepAliveMinSec:    option.UDPKeepAliveMinSec,
		UDPKeepAliveMaxSec:    option.UDPKeepAliveMaxSec,
		UDPDisableRotate:      option.UDPDisableRotate,
		UDPRotateMinMB:        option.UDPRotateMinMB,
		UDPRotateMaxMB:        option.UDPRotateMaxMB,
		UDPBlackholeTimeoutMs: option.UDPBlackholeTimeoutMs,
		UDPFallbackTTLSec:     option.UDPFallbackTTLSec,
		MemoryLimitMB:         option.MemoryLimitMB,
		HandshakeTimeout:      hsTimeout,
		OnUDPDial: func(e miraiclient.UDPDialEvent) {
			log.Debugln("[Mirai] instance=%d transport=%s after_silence=%t udp_connected=%t canceled=%t tcp_cooldown=%t dial_ms=%d",
				instance, transport, e.AfterSilence, e.Connected, e.Canceled, e.Fallback, e.Elapsed.Milliseconds())
		},
		// 统一接入 mihomo Dialer / PacketDialer / ProxyServerHostResolver，
		// 自动兼容 TUN 防死循环、interface-name、routing-mark、dialer-proxy 与 Android VPN protect！
		Dialer: outbound.dialer,
		PacketDialer: func(ctx context.Context, network string, remote netip.AddrPort) (net.PacketConn, error) {
			return outbound.dialer.ListenPacket(ctx, network, "", remote)
		},
		ResolveUDPAddr: func(ctx context.Context, addr string) (netip.AddrPort, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return netip.AddrPort{}, err
			}
			port, err := strconv.ParseUint(portStr, 10, 16)
			if err != nil {
				return netip.AddrPort{}, fmt.Errorf("mirai: invalid port %q: %w", portStr, err)
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				return netip.AddrPortFrom(ip.Unmap(), uint16(port)), nil
			}
			ip, err := resolveIPWithResolver(ctx, host, outbound.prefer, resolver.ProxyServerHostResolver)
			if err != nil {
				return netip.AddrPort{}, fmt.Errorf("mirai: resolve server %q: %w", host, err)
			}
			return netip.AddrPortFrom(ip.Unmap(), uint16(port)), nil
		},
	}

	cli, err := miraiclient.New(cliCfg)
	if err != nil {
		return nil, err
	}
	outbound.client = cli
	return outbound, nil
}

// DialContext implements C.ProxyAdapter
func (m *Mirai) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	c, err := m.client.DialContext(ctx, metadata.RemoteAddress())
	if err != nil {
		return nil, err
	}
	return NewConn(c, m), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (m *Mirai) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if err := m.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	pc, err := m.client.DialPacket(ctx)
	if err != nil {
		return nil, err
	}
	return NewPacketConn(N.NewThreadSafePacketConn(pc), m), nil
}

// SupportUOT implements C.ProxyAdapter
func (m *Mirai) SupportUOT() bool {
	return true
}

// ProxyInfo implements C.ProxyAdapter
func (m *Mirai) ProxyInfo() C.ProxyInfo {
	info := m.Base.ProxyInfo()
	info.DialerProxy = m.option.DialerProxy
	return info
}

// Close implements C.ProxyAdapter
func (m *Mirai) Close() error {
	if m.client != nil {
		return m.client.Close()
	}
	return nil
}

func parseMiraiHopAddrs(server, portsSpec string) ([]string, error) {
	spec := strings.TrimSpace(portsSpec)
	if spec == "" {
		return nil, nil
	}
	var out []string
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			s, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			e, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || s < 1 || e > 65535 || s > e {
				return nil, fmt.Errorf("mirai: invalid udp-ports range %q", part)
			}
			if e-s > 1024 {
				return nil, fmt.Errorf("mirai: udp-ports range %q too large (max 1024)", part)
			}
			for p := s; p <= e; p++ {
				out = append(out, net.JoinHostPort(server, strconv.Itoa(p)))
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("mirai: invalid udp-ports entry %q", part)
			}
			out = append(out, net.JoinHostPort(server, strconv.Itoa(p)))
		}
	}
	return out, nil
}
