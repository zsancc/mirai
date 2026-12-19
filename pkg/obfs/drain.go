package obfs

import (
	"io"
	"math/rand/v2"
	"net"
	"time"
)

// DrainConfig 控制非法/重放探测连接触发装死拖延时的随机时间与字节上限。
type DrainConfig struct {
	MinTimeout   time.Duration
	MaxTimeout   time.Duration
	MaxReadBytes int
}

// DefaultDrainConfig 与 mieru 保持一致的高强度反主动探测装死参数（1~60s，最多读 32KB）。
func DefaultDrainConfig() DrainConfig {
	return DrainConfig{
		MinTimeout:   1 * time.Second,
		MaxTimeout:   60 * time.Second,
		MaxReadBytes: 32 * 1024,
	}
}

// DrainAfterError 在鉴权失败、解密失败或检测到首包重放时执行“装死反探测”：
// 不返回任何响应、不立即断开，而是设置随机读超时并默默消费随机字节数，
// 让防火墙主动探测机无法采集到“非法首包秒断”的代理特征。
func DrainAfterError(conn net.Conn, cfg DrainConfig) int {
	if conn == nil {
		return 0
	}
	if cfg.MinTimeout <= 0 {
		cfg.MinTimeout = 1 * time.Second
	}
	if cfg.MaxTimeout < cfg.MinTimeout {
		cfg.MaxTimeout = cfg.MinTimeout
	}
	if cfg.MaxReadBytes <= 0 {
		cfg.MaxReadBytes = 32 * 1024
	}

	timeout := cfg.MinTimeout
	if span := cfg.MaxTimeout - cfg.MinTimeout; span > 0 {
		timeout += time.Duration(rand.Int64N(int64(span) + 1))
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))

	target := rand.IntN(cfg.MaxReadBytes + 1)
	if target == 0 {
		// 即使不要求读满字节，也要读 1 字节直到超时或对端主动关闭，避免立刻断连暴露特征。
		var one [1]byte
		n, _ := conn.Read(one[:])
		return n
	}

	buf := make([]byte, 4096)
	total := 0
	for total < target {
		want := target - total
		if want > len(buf) {
			want = len(buf)
		}
		n, err := conn.Read(buf[:want])
		total += n
		if err != nil {
			if err == io.EOF {
				break
			}
			break
		}
	}
	return total
}
