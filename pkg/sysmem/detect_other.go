//go:build !linux

package sysmem

// DetectMemoryLimitBytes 在非 Linux 桌面/移动端系统上默认返回 2 GiB，落入大内存档位（64 MiB 会话 / 48 MiB 单流接收窗）。
// 如需覆盖，可通过配置项 memory_limit_mb 或 udp_max_conn_window_mb 精确指定。
func DetectMemoryLimitBytes() uint64 {
	return 2 * 1024 * 1024 * 1024
}
