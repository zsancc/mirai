//go:build !linux

package server

import "net"

// CCStats 汇总单 Socket 内核拥塞控制自动探测与挂载统计。
type CCStats struct {
	SelectedCC   string `json:"selected_cc"`
	AllowedCC    string `json:"allowed_cc"`
	AttachedCnt  int64  `json:"attached_cnt"`
	AttachFailed int64  `json:"attach_failed"`
}

// TCPInfoSnapshot 提供单条连接内核 TCP_INFO 诊断快照（非 Linux 平台为空实现）。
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

func ResolveCongestionControl(mode string) string { return "" }

func attachCongestionControl(raw net.Conn, targetCC string) {}

func CCRuntimeStats() CCStats { return CCStats{} }

func ReadTCPInfo(raw net.Conn) (TCPInfoSnapshot, bool) { return TCPInfoSnapshot{}, false }
