package server

import (
	"sync"
	"sync/atomic"
	"time"
)

// RateLimiter 是一个极简无依赖令牌桶限速器（单位：字节/秒）。
// rateBps <= 0 时走原子零锁快路径直接返回，彻底消除无限制用户高并发下的互斥锁争抢。
type RateLimiter struct {
	enabled atomic.Bool

	mu      sync.Mutex
	rateBps float64
	burst   float64
	tokens  float64
	last    time.Time
}

func NewRateLimiter(rateBps int64) *RateLimiter {
	rl := &RateLimiter{last: time.Now()}
	rl.SetRate(rateBps)
	return rl
}

func (r *RateLimiter) SetRate(rateBps int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rateBps <= 0 {
		r.enabled.Store(false)
		r.rateBps = 0
		r.burst = 0
		r.tokens = 0
		return
	}
	r.rateBps = float64(rateBps)
	burst := r.rateBps * 0.25 // 250ms 突发容量，兼顾平滑与吞吐
	if burst < 64*1024 {
		burst = 64 * 1024
	}
	r.burst = burst
	if r.tokens > r.burst || r.tokens == 0 {
		r.tokens = r.burst
	}
	r.last = time.Now()
	r.enabled.Store(true)
}

// ReserveDelay 非阻塞消耗 n 字节令牌并返回需要等待的时长（0 表示立即放行，不睡眠）。
// 供 UDP sendLoop 在不阻塞纯 ACK / 控制帧与已打包批次的前提下实现精确单用户限速。
func (r *RateLimiter) ReserveDelay(n int) time.Duration {
	if r == nil || n <= 0 || !r.enabled.Load() {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.rateBps <= 0 {
		return 0
	}
	now := time.Now()
	elapsed := now.Sub(r.last).Seconds()
	if elapsed > 0 {
		r.tokens += elapsed * r.rateBps
		if r.tokens > r.burst {
			r.tokens = r.burst
		}
		r.last = now
	}
	r.tokens -= float64(n)
	// 限制负欠债深度，避免多连接并发突发把单次等待拖成数秒
	minDebt := -r.rateBps * 0.5
	if minDebt > -64*1024 {
		minDebt = -64 * 1024
	}
	if r.tokens < minDebt {
		r.tokens = minDebt
	}
	if r.tokens < 0 {
		return time.Duration((-r.tokens / r.rateBps) * float64(time.Second))
	}
	return 0
}

// Wait 消耗 n 字节令牌；未限速时仅一次原子读零锁返回，不足时按精确缺口时长休眠等待。
func (r *RateLimiter) Wait(n int, done <-chan struct{}) {
	if r == nil || n <= 0 || !r.enabled.Load() {
		return
	}
	r.mu.Lock()
	if r.rateBps <= 0 {
		r.mu.Unlock()
		return
	}
	now := time.Now()
	elapsed := now.Sub(r.last).Seconds()
	if elapsed > 0 {
		r.tokens += elapsed * r.rateBps
		if r.tokens > r.burst {
			r.tokens = r.burst
		}
		r.last = now
	}
	r.tokens -= float64(n)
	var sleepDur time.Duration
	if r.tokens < 0 {
		sleepDur = time.Duration((-r.tokens / r.rateBps) * float64(time.Second))
	}
	r.mu.Unlock()

	if sleepDur > 0 {
		timer := time.NewTimer(sleepDur)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-done:
		}
	}
}
