//go:build linux

package server

import (
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// CCStats 汇总单 Socket 内核拥塞控制自动探测与挂载统计（零后台协程、零轮询开销）。
type CCStats struct {
	SelectedCC   string `json:"selected_cc"`
	AllowedCC    string `json:"allowed_cc"`
	AttachedCnt  int64  `json:"attached_cnt"`
	AttachFailed int64  `json:"attach_failed"`
}

// TCPInfoSnapshot 提供单条连接内核 TCP_INFO X 光诊断快照（供压测与排障使用）。
type TCPInfoSnapshot struct {
	CongestionAlgo  string `json:"cc"`
	RTTMicros       uint32 `json:"rtt_us"`
	MinRTTMicros    uint32 `json:"min_rtt_us"`
	DeliveryRateBps uint64 `json:"delivery_rate_bps"`
	PacingRateBps   uint64 `json:"pacing_rate_bps"`
	SndCwnd         uint32 `json:"snd_cwnd"`
	SegsOut         uint32 `json:"segs_out"`
	TotalRetrans    uint32 `json:"total_retrans"`
	BusyTimeUs      uint64 `json:"busy_time_us"`
	RwndLimitedUs   uint64 `json:"rwnd_limited_us"`
	SndbufLimitedUs uint64 `json:"sndbuf_limited_us"`
}

var (
	ccDetectOnce sync.Once
	ccAllowedRaw string
	ccAllowedSet map[string]struct{}
	ccAttached   atomic.Int64
	ccFailed     atomic.Int64
	ccLastName   atomic.Value
)

func detectPermittedCC() (string, map[string]struct{}) {
	ccDetectOnce.Do(func() {
		ccAllowedSet = make(map[string]struct{})
		// 优先读取 tcp_allowed_congestion_control（在无特权 LXC/Docker 中准确反映非 root 进程被允许设置的算法）
		data, err := os.ReadFile("/proc/sys/net/ipv4/tcp_allowed_congestion_control")
		if err != nil {
			data, err = os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control")
		}
		if err != nil {
			return
		}
		ccAllowedRaw = strings.TrimSpace(string(data))
		for _, tok := range strings.Fields(ccAllowedRaw) {
			ccAllowedSet[tok] = struct{}{}
		}
	})
	return ccAllowedRaw, ccAllowedSet
}

// ResolveCongestionControl 按「KVM 融合模块 > LXC/Docker 非特权 BBR > 宿主机默认」优先级选择最优拥塞控制算法。
// mode: "" / "auto" 自动探测；"off" / "none" / "default" 不干预；其他值按指定名称尝试挂载。
func ResolveCongestionControl(mode string) string {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "off" || m == "none" || m == "default" {
		return ""
	}
	_, allowed := detectPermittedCC()
	if m == "" || m == "auto" {
		for _, pref := range []string{"mirai", "bbr"} {
			if _, ok := allowed[pref]; ok {
				return pref
			}
		}
		return ""
	}
	if _, ok := allowed[m]; ok {
		return m
	}
	return m
}

func unwrapSyscallConn(c net.Conn) (syscall.Conn, bool) {
	for c != nil {
		if sc, ok := c.(syscall.Conn); ok {
			return sc, true
		}
		if u, ok := c.(interface{ Unwrap() net.Conn }); ok {
			c = u.Unwrap()
			continue
		}
		break
	}
	return nil, false
}

// attachCongestionControl 仅在建连瞬间执行一次轻量 setsockopt(TCP_CONGESTION)，零后台协程、零定时器、零额外内存。
// 兼容 KVM（自动启用 tcp_mirai 或 bbr）以及无特权 LXC / Docker 容器（自动在允许范围内开启 bbr，不允许时静默回退）。
func attachCongestionControl(raw net.Conn, targetCC string) {
	if targetCC == "" {
		return
	}
	sc, ok := unwrapSyscallConn(raw)
	if !ok {
		return
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return
	}
	var setErr error
	if err := rc.Control(func(fd uintptr) {
		setErr = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, targetCC)
	}); err != nil || setErr != nil {
		ccFailed.Add(1)
		return
	}
	ccAttached.Add(1)
	ccLastName.Store(targetCC)
}

// CCRuntimeStats 返回服务端拥塞控制自动探测与挂载统计。
func CCRuntimeStats() CCStats {
	allowed, _ := detectPermittedCC()
	sel, _ := ccLastName.Load().(string)
	return CCStats{
		SelectedCC:   sel,
		AllowedCC:    allowed,
		AttachedCnt:  ccAttached.Load(),
		AttachFailed: ccFailed.Load(),
	}
}

// ReadTCPInfo 读取连接底层 Linux 内核 TCP_INFO 与当前拥塞控制名（用于压测诊断）。
func ReadTCPInfo(raw net.Conn) (TCPInfoSnapshot, bool) {
	var out TCPInfoSnapshot
	sc, ok := unwrapSyscallConn(raw)
	if !ok {
		return out, false
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return out, false
	}
	var got bool
	_ = rc.Control(func(fd uintptr) {
		if algo, err := unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION); err == nil {
			out.CongestionAlgo = strings.TrimRight(algo, "\x00")
		}
		if info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil && info != nil {
			out.RTTMicros = info.Rtt
			out.MinRTTMicros = info.Min_rtt
			out.DeliveryRateBps = info.Delivery_rate
			out.PacingRateBps = info.Pacing_rate
			out.SndCwnd = info.Snd_cwnd
			out.SegsOut = info.Segs_out
			out.TotalRetrans = info.Total_retrans
			out.BusyTimeUs = info.Busy_time
			out.RwndLimitedUs = info.Rwnd_limited
			out.SndbufLimitedUs = info.Sndbuf_limited
			got = true
		}
	})
	return out, got
}
