package crypto

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"time"
)

// ReplayCache 仅用于校验连接握手首包的双表滑动防重放缓存。
// 建连后的数据帧依靠严格递增的 64 位 Nonce 天然防重放，不触碰此缓存，彻底消除数据路径全局锁竞争。
type ReplayCache struct {
	mu             sync.Mutex
	capacity       int
	expireInterval time.Duration
	expireTime     time.Time
	current        map[uint64]struct{}
	previous       map[uint64]struct{}
	nowFunc        func() time.Time
}

// NewReplayCache 创建防重放缓存。capacity <= 0 时禁用缓存。
func NewReplayCache(capacity int, expireInterval time.Duration) *ReplayCache {
	if capacity <= 0 {
		return &ReplayCache{capacity: 0}
	}
	if expireInterval <= 0 {
		expireInterval = 15 * time.Minute
	}
	now := time.Now()
	return &ReplayCache{
		capacity:       capacity,
		expireInterval: expireInterval,
		expireTime:     now.Add(expireInterval),
		current:        make(map[uint64]struct{}),
		previous:       make(map[uint64]struct{}),
		nowFunc:        time.Now,
	}
}

// CheckAndAdd 检测握手首包指纹是否重放；若未见过则记录并返回 false，若已见过则返回 true。
func (c *ReplayCache) CheckAndAdd(parts ...[]byte) bool {
	if c == nil || c.capacity <= 0 {
		return false
	}
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	sig := binary.BigEndian.Uint64(sum[:8])

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.nowFunc()
	if now.Sub(c.expireTime) > c.expireInterval {
		c.current = make(map[uint64]struct{})
		c.previous = make(map[uint64]struct{})
		c.expireTime = now.Add(c.expireInterval)
	} else if len(c.current) >= c.capacity || now.After(c.expireTime) {
		c.previous = c.current
		c.current = make(map[uint64]struct{})
		c.expireTime = now.Add(c.expireInterval)
	}

	if _, ok := c.current[sig]; ok {
		return true
	}
	if _, ok := c.previous[sig]; ok {
		return true
	}
	c.current[sig] = struct{}{}
	return false
}
