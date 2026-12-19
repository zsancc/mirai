//go:build linux

package sysmem

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

const unlimitedSentinel = uint64(1) << 50 // >= 1 PiB 视为 cgroup 无限制

// DetectMemoryLimitBytes 在 Linux 上综合读取 cgroup v2、cgroup v1 与 /proc/meminfo，
// 返回当前进程实际可用的最小物理内存硬上限（精确兼容 Docker、LXC、OpenVZ、KVM 与物理机）。
func DetectMemoryLimitBytes() uint64 {
	var best uint64
	consider := func(v uint64) {
		if v == 0 || v >= unlimitedSentinel {
			return
		}
		if best == 0 || v < best {
			best = v
		}
	}

	// 1. /proc/meminfo -> MemTotal (kB)
	consider(readProcMemTotal("/proc/meminfo"))

	// 2. cgroup v2 默认路径
	consider(readCgroupLimitFile("/sys/fs/cgroup/memory.max"))

	// 3. cgroup v1 常见路径
	consider(readCgroupLimitFile("/sys/fs/cgroup/memory/memory.limit_in_bytes"))

	// 4. 按 /proc/self/cgroup 解析嵌套子 cgroup 路径（处理某些容器层级配额）
	for _, p := range parseSelfCgroupMemPaths("/proc/self/cgroup") {
		consider(readCgroupLimitFile(p))
	}

	return best
}

func readProcMemTotal(path string) uint64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseUint(fields[1], 10, 64)
				if err == nil && kb > 0 {
					return kb * 1024
				}
			}
			break
		}
	}
	return 0
}

func readCgroupLimitFile(path string) uint64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	s := strings.TrimSpace(string(b))
	if s == "" || s == "max" || strings.HasPrefix(s, "-") {
		return 0
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v == 0 || v >= unlimitedSentinel {
		return 0
	}
	return v
}

func parseSelfCgroupMemPaths(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.SplitN(sc.Text(), ":", 3)
		if len(parts) != 3 {
			continue
		}
		ctrl, rel := parts[1], strings.TrimSpace(parts[2])
		if rel == "" || rel == "/" {
			continue
		}
		if ctrl == "" {
			// cgroup v2 unified hierarchy
			out = append(out, "/sys/fs/cgroup"+rel+"/memory.max")
		} else {
			for _, c := range strings.Split(ctrl, ",") {
				if c == "memory" {
					out = append(out, "/sys/fs/cgroup/memory"+rel+"/memory.limit_in_bytes")
					break
				}
			}
		}
	}
	return out
}
