//go:build !linux

package sysmem

// DetectMemoryLimitBytes 在非 Linux 桌面/移动端系统上返回 0，由 ProfileForBytes 回退至稳健中大内存档位。
// （桌面客户端通常内存充裕，也可通过配置项 memory_limit_mb 或 udp_max_conn_window_mb 精确指定）
func DetectMemoryLimitBytes() uint64 {
	return 2 * 1024 * 1024 * 1024
}
