package sysmem

import (
	"os"
	"runtime/debug"
	"sync"
)

const (
	mib = 1024 * 1024
	kib = 1024
)

// Profile 描述按宿主机/容器真实可用物理内存自动推导的传输与运行期参数档位。
// 目标：无论 64MB/128MB 极小内存 NAT 机、256MB Docker，还是 2GB~64GB 高配独服，
// 零手工配置即可稳定不 OOM 并跑满对应硬件的吞吐上限。
type Profile struct {
	DetectedBytes      uint64 // 探测到的有效物理/cgroup 内存上限（0 表示未知）
	TierName           string // 人类可读档位名（如 "micro-<=96MB", "tiny-128MB", "small-256MB", "medium-512MB", "large-1GB+"）
	GoMemLimitBytes    int64  // 建议传给 debug.SetMemoryLimit 的软上限（字节）
	GoGCPercent        int    // 建议传给 debug.SetGCPercent 的 GC 目标百分比
	MaxConnWindow      uint64 // 单 UDP 会话最大接收窗口（字节）
	MaxStreamWindow    uint64 // 单流最大接收窗口（字节）
	MaxCwndBytes       int    // 单会话最大拥塞窗口（字节）
	MaxStreamSendQueue int    // 单流最大发送待发队列（字节）
	MaxSentRingCap     int    // 单会话 SentPacketTracker 环形槽上限（2 的幂）
	SockBufBytes       int    // 建议内核 UDP SO_RCVBUF/SO_SNDBUF 大小（字节）
	TotalWindowBudget  uint64 // 服务端多会话共享总接收窗口预算（动态背压防高并发 OOM）
	ReplayCacheCap     int    // 防重放缓存最大条目数
}

var (
	runtimeAppliedMu sync.Mutex
	runtimeApplied   bool
)

// Resolve 根据可选的人工覆盖值 overrideMB（0 表示自动探测宿主机/cgroup 真实内存）计算最适配的运行档位。
func Resolve(overrideMB int) Profile {
	var total uint64
	if overrideMB > 0 {
		total = uint64(overrideMB) * mib
	} else {
		total = DetectMemoryLimitBytes()
	}
	return ProfileForBytes(total)
}

// ProfileForBytes 纯函数：给定物理/容器内存字节数，产出确定性的分档参数（便于单元测试全档覆盖）。
func ProfileForBytes(totalBytes uint64) Profile {
	// 探测失败时回退到 512MB 稳健档（既不浪费也不冒险）
	if totalBytes == 0 {
		totalBytes = 512 * mib
	}
	mb := totalBytes / mib

	switch {
	case mb <= 96:
		// 64MB ~ 96MB 极微内存 Alpine / OpenVZ NAT
		softLimit := int64(totalBytes * 65 / 100)
		if softLimit < 40*mib {
			softLimit = 40 * mib
		}
		return Profile{
			DetectedBytes:      totalBytes,
			TierName:           "micro-<=96MB",
			GoMemLimitBytes:    softLimit,
			GoGCPercent:        30,
			MaxConnWindow:      4 * mib,
			MaxStreamWindow:    3 * mib,
			MaxCwndBytes:       4 * mib,
			MaxStreamSendQueue: 512 * kib,
			MaxSentRingCap:     4096, // ~512KB
			SockBufBytes:       1 * mib,
			TotalWindowBudget:  8 * mib,
			ReplayCacheCap:     32 * 1024,
		}

	case mb <= 160:
		// 128MB 常见小内存 VPS / NAT Docker（核心适配目标！）
		// 留足 ~38MB 给内核 socket 缓冲 + Go runtime 元数据 + 系统进程，Go 堆软上限压在 ~88MB 以内
		softLimit := int64(totalBytes * 68 / 100)
		if softLimit < 64*mib {
			softLimit = 64 * mib
		}
		return Profile{
			DetectedBytes:      totalBytes,
			TierName:           "tiny-128MB",
			GoMemLimitBytes:    softLimit,
			GoGCPercent:        40,
			MaxConnWindow:      6 * mib,
			MaxStreamWindow:    4500 * kib, // ~4.4MB，160ms RTT 单流仍可飙至 ~220Mbps
			MaxCwndBytes:       6 * mib,
			MaxStreamSendQueue: 768 * kib,
			MaxSentRingCap:     8192, // ~1.0MB
			SockBufBytes:       2 * mib,
			TotalWindowBudget:  12 * mib,
			ReplayCacheCap:     64 * 1024,
		}

	case mb <= 320:
		// 256MB Docker / NAT 小机
		softLimit := int64(totalBytes * 72 / 100)
		return Profile{
			DetectedBytes:      totalBytes,
			TierName:           "small-256MB",
			GoMemLimitBytes:    softLimit,
			GoGCPercent:        60,
			MaxConnWindow:      12 * mib,
			MaxStreamWindow:    9 * mib, // 160ms RTT 单流支撑 450Mbps
			MaxCwndBytes:       12 * mib,
			MaxStreamSendQueue: 1 * mib,
			MaxSentRingCap:     16384, // ~2.0MB
			SockBufBytes:       4 * mib,
			TotalWindowBudget:  24 * mib,
			ReplayCacheCap:     128 * 1024,
		}

	case mb <= 640:
		// 512MB VPS
		softLimit := int64(totalBytes * 75 / 100)
		return Profile{
			DetectedBytes:      totalBytes,
			TierName:           "medium-512MB",
			GoMemLimitBytes:    softLimit,
			GoGCPercent:        80,
			MaxConnWindow:      16 * mib,
			MaxStreamWindow:    12 * mib,
			MaxCwndBytes:       16 * mib,
			MaxStreamSendQueue: 1536 * kib,
			MaxSentRingCap:     32768, // ~4.0MB
			SockBufBytes:       6 * mib,
			TotalWindowBudget:  48 * mib,
			ReplayCacheCap:     256 * 1024,
		}

	case mb <= 1536:
		// 1GB VPS
		softLimit := int64(totalBytes * 78 / 100)
		return Profile{
			DetectedBytes:      totalBytes,
			TierName:           "standard-1GB",
			GoMemLimitBytes:    softLimit,
			GoGCPercent:        100,
			MaxConnWindow:      20 * mib,
			MaxStreamWindow:    15 * mib,
			MaxCwndBytes:       20 * mib,
			MaxStreamSendQueue: 2 * mib,
			MaxSentRingCap:     32768,
			SockBufBytes:       8 * mib,
			TotalWindowBudget:  96 * mib,
			ReplayCacheCap:     256 * 1024,
		}

	default:
		// 此档从 1537 MiB 开始。仅在至少 2 GiB 时扩大接收窗口，
		// 发送上限与多会话预算不变。
		recv := uint64(24 * mib)
		if mb >= 2048 {
			recv = 64 * mib
		}
		softLimit := int64(totalBytes * 80 / 100)
		if softLimit > 8*1024*mib {
			softLimit = 8 * 1024 * mib
		}
		return Profile{
			DetectedBytes:      totalBytes,
			TierName:           "large-2GB+",
			GoMemLimitBytes:    softLimit,
			GoGCPercent:        100,
			MaxConnWindow:      recv,
			MaxStreamWindow:    recv * 3 / 4,
			MaxCwndBytes:       24 * mib,
			MaxStreamSendQueue: 2 * mib,
			MaxSentRingCap:     32768,
			SockBufBytes:       8 * mib,
			TotalWindowBudget:  256 * mib,
			ReplayCacheCap:     256 * 1024,
		}
	}
}

// ApplyRuntimeTuning 自动向 Go runtime 注入与本机内存匹配的软内存上限与 GC 节奏。
// 遵循最小惊奇原则：若用户已通过环境变量手动设置 GOMEMLIMIT / GOGC，则完全尊重环境变量不覆盖。
// 仅在独立二进制进程（mirai-server / mirai-client）中生效一次；作为库嵌入 mihomo 时不会篡改宿主全局 GC 策略。
func ApplyRuntimeTuning(p Profile, force bool) bool {
	runtimeAppliedMu.Lock()
	defer runtimeAppliedMu.Unlock()
	if runtimeApplied && !force {
		return false
	}
	applied := false
	if os.Getenv("GOMEMLIMIT") == "" && p.GoMemLimitBytes > 0 {
		debug.SetMemoryLimit(p.GoMemLimitBytes)
		applied = true
	}
	if os.Getenv("GOGC") == "" && p.GoGCPercent > 0 && p.GoGCPercent < 100 {
		debug.SetGCPercent(p.GoGCPercent)
		applied = true
	}
	runtimeApplied = true
	return applied
}
