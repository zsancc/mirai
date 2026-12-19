package protocol

import (
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultPoolMaxIdle        = 12               // 适配网页并发加载与 AI 频繁请求，同时保持 0 常驻预热
	DefaultPoolMinIdleTTL     = 30 * time.Second // 空闲 30~60s 随机自动销毁，无定时心跳
	DefaultPoolMaxIdleTTL     = 60 * time.Second
	DefaultPoolMinTrafficLife = 512 * 1024 * 1024 // 单条底层连接累计 512~768MB 自动退休轮换
	DefaultPoolMaxTrafficLife = 768 * 1024 * 1024
	MaxFastResetBytes         = 256 * 1024 // 客户端主动关闭时，若本次逻辑流读取 < 256KB（覆盖网页/AI/API），发 StreamReset 安全归还热池
)

type idleEntry struct {
	stream   *StreamConn
	expireAt time.Time
	maxBytes int64
}

// IdlePool 实现“零常驻风险 + 真可归还”的惰性短保活复用连接池：
//  1. 平时没流量时 0 连接（绝不主动预热、绝不发定时心跳）；
//  2. 用完的 ModeReusable 加密隧道仅保留 30~60 秒随机空闲时间，空闲时释放读缓冲占 0 字节；
//  3. 单条底层连接累计超过 512MB~768MB 随机寿命后自动退休销毁，避免单条超长超大流特征；
//  4. 同一时刻一条底层 TCP 仅服务 1 个逻辑请求（零跨流队头阻塞），且支持 reqEpoch+FrameStreamReset：
//     即使真实浏览器/HTTPS/HTTP2/AI 客户端主动先关连接，底层已热身的加密隧道仍可 100% 安全归还复用！
type IdlePool struct {
	maxIdle int
	minTTL  time.Duration
	maxTTL  time.Duration

	mu     sync.Mutex
	idle   []idleEntry
	closed bool
}

func NewIdlePool(maxIdle int, minTTL, maxTTL time.Duration) *IdlePool {
	if maxIdle <= 0 {
		maxIdle = DefaultPoolMaxIdle
	}
	if minTTL <= 0 {
		minTTL = DefaultPoolMinIdleTTL
	}
	if maxTTL < minTTL {
		maxTTL = minTTL
	}
	p := &IdlePool{
		maxIdle: maxIdle,
		minTTL:  minTTL,
		maxTTL:  maxTTL,
	}
	go p.reapLoop()
	return p
}

func (p *IdlePool) reapLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		var expired []*StreamConn
		now := time.Now()
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return
		}
		kept := p.idle[:0]
		for _, e := range p.idle {
			if now.After(e.expireAt) {
				expired = append(expired, e.stream)
			} else {
				kept = append(kept, e)
			}
		}
		p.idle = kept
		p.mu.Unlock()

		for _, s := range expired {
			_ = s.Close()
		}
	}
}

// Get 尝试从惰性池中取出一条尚未过期、未失步且未超流量寿命的空闲热连接（LIFO 优先取最新最热的）。
func (p *IdlePool) Get() *StreamConn {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	for len(p.idle) > 0 {
		last := p.idle[len(p.idle)-1]
		p.idle = p.idle[:len(p.idle)-1]
		if now.After(last.expireAt) || last.stream.TotalBytes() >= last.maxBytes || last.stream.Corrupted() {
			go last.stream.Close()
			continue
		}
		return last.stream
	}
	return nil
}

// Put 将一条干净的 ModeReusable 隧道释放空闲读缓冲后归还到惰性池。
func (p *IdlePool) Put(s *StreamConn) {
	if s == nil {
		return
	}
	if s.Corrupted() {
		_ = s.Close()
		return
	}
	life := int64(DefaultPoolMinTrafficLife) + rand.Int64N(int64(DefaultPoolMaxTrafficLife-DefaultPoolMinTrafficLife)+1)
	if s.TotalBytes() >= life {
		_ = s.Close()
		return
	}

	s.ReleaseIdleReadBuf()

	ttl := p.minTTL
	if span := p.maxTTL - p.minTTL; span > 0 {
		ttl += time.Duration(rand.Int64N(int64(span) + 1))
	}

	p.mu.Lock()
	if p.closed || len(p.idle) >= p.maxIdle {
		p.mu.Unlock()
		_ = s.Close()
		return
	}
	p.idle = append(p.idle, idleEntry{
		stream:   s,
		expireAt: time.Now().Add(ttl),
		maxBytes: life,
	})
	p.mu.Unlock()
}

// IdleCount 返回当前池中空闲热连接数（用于测试与监控）。
func (p *IdlePool) IdleCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.idle)
}

func (p *IdlePool) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	list := p.idle
	p.idle = nil
	p.mu.Unlock()

	for _, e := range list {
		_ = e.stream.Close()
	}
}

// PooledConn 包装一次在 ModeReusable 隧道上的单次逻辑请求：
// 支持 0-RTT 将首包数据合并进 FrameOpenTarget(epoch)；
// 无论是对端正常 EOF 结束，还是浏览器/HTTPS/AI 客户端中途主动 Close()，均可借助 FrameStreamReset(epoch) 安全归还底层热连接！
type PooledConn struct {
	pool   *IdlePool
	stream *StreamConn // 已就绪的复用隧道；新建首次握手完成前为 nil
	early  *EarlyConn  // 首次新建 ModeReusable 隧道时使用
	target Address
	epoch  uint8

	mu         sync.Mutex
	wMu        sync.Mutex // 串行化 Write 与 CloseWrite，确保半关闭后严禁继续写入且不交错帧序
	openOnce   sync.Once
	openErr    error
	opening    bool // FrameOpenTarget 正在发出，此时关闭不能回池
	opened     bool // 对已复用隧道是否已发 FrameOpenTarget
	openedCh   chan struct{}
	bytesRead  atomic.Int64
	eofRead    atomic.Bool
	netErrored atomic.Bool
	writeEnd   atomic.Bool
	closed     atomic.Bool
}

// NewReusedPooledConn 在从惰性池借出的热连接上开启一次新逻辑请求（0 握手，1 RTT 即得响应）。
func NewReusedPooledConn(pool *IdlePool, stream *StreamConn, target Address) *PooledConn {
	return &PooledConn{
		pool:     pool,
		stream:   stream,
		target:   target,
		epoch:    stream.AllocEpoch(),
		openedCh: make(chan struct{}),
	}
}

// NewSyncFreshPooledConn 在已完成 1-RTT 同步握手的 ModeReusable 底层连接上开启首次逻辑请求（epoch=1），
// 用于启用热池且显式配置 Disable0RTT=true 的场景，用完仍可正常归还惰性池。
func NewSyncFreshPooledConn(pool *IdlePool, stream *StreamConn, target Address) *PooledConn {
	stream.SetEpoch(1)
	ch := make(chan struct{})
	close(ch)
	return &PooledConn{
		pool:     pool,
		stream:   stream,
		target:   target,
		epoch:    1,
		opened:   true,
		openedCh: ch,
	}
}

// NewFreshPooledConn 在新建的 ModeReusable 底层连接上开启首次 0-RTT 请求（隐式 epoch=1），用完同样归还惰性池。
func NewFreshPooledConn(pool *IdlePool, raw net.Conn, opts ClientHandshakeOptions) *PooledConn {
	opts.Mode = ModeReusable
	ch := make(chan struct{})
	close(ch)
	pc := &PooledConn{
		pool:     pool,
		target:   opts.TargetAddr,
		epoch:    1,
		opened:   true, // 首包已携带 TargetAddr
		openedCh: ch,
	}
	pc.early = NewEarlyConn(raw, opts, func(res ClientHandshakeResult) {
		pc.mu.Lock()
		pc.stream = res.Stream
		pc.mu.Unlock()
	})
	return pc
}

// Read 等待首包超时和 Write 可能同时发起 OPEN。只有真正发出 OPEN 的调用能
// 把捎带的字节计入返回值，其他调用必须等该帧写完再发送后续数据。
func (c *PooledConn) sendOpenIfNeeded(earlyData []byte) (int, error) {
	sent := 0
	c.openOnce.Do(func() {
		c.mu.Lock()
		if c.opened {
			c.mu.Unlock()
			return
		}
		if c.closed.Load() {
			c.mu.Unlock()
			c.openErr = net.ErrClosed
			close(c.openedCh)
			return
		}
		c.opening = true
		c.mu.Unlock()

		payload, err := EncodeOpenTarget(c.target, earlyData)
		if err == nil {
			err = c.stream.WriteControlFrameEpoch(FrameOpenTarget, c.epoch, payload)
		}
		if err != nil {
			c.netErrored.Store(true)
			c.openErr = err
		} else {
			sent = len(earlyData)
		}
		c.mu.Lock()
		c.opening = false
		c.opened = err == nil
		close(c.openedCh)
		c.mu.Unlock()
	})
	return sent, c.openErr
}

func (c *PooledConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.closed.Load() || c.writeEnd.Load() {
		return 0, net.ErrClosed
	}

	c.wMu.Lock()
	defer c.wMu.Unlock()
	if c.closed.Load() || c.writeEnd.Load() {
		return 0, net.ErrClosed
	}

	if c.early != nil {
		n, err := c.early.WriteForEpoch(p, c.epoch)
		if err != nil {
			c.netErrored.Store(true)
		}
		return n, err
	}

	earlyLen, err := c.sendOpenIfNeeded(p[:min(len(p), MaxEarlyDataLen)])
	if err != nil || earlyLen == len(p) {
		return earlyLen, err
	}
	n, err := c.stream.WriteForEpoch(p[earlyLen:], c.epoch)
	if err != nil {
		c.netErrored.Store(true)
	}
	return earlyLen + n, err
}

func (c *PooledConn) Read(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	var stream *StreamConn
	if c.early != nil {
		var err error
		stream, err = c.early.EnsureStream(true)
		if err != nil {
			c.netErrored.Store(true)
			return 0, err
		}
	} else {
		stream = c.stream
		// 短暂等待并发 Write 合并首包。
		c.mu.Lock()
		opened := c.opened
		c.mu.Unlock()
		if !opened {
			timer := time.NewTimer(2 * time.Millisecond)
			select {
			case <-c.openedCh:
				timer.Stop()
				if c.openErr != nil {
					return 0, c.openErr
				}
			case <-timer.C:
				if _, err := c.sendOpenIfNeeded(nil); err != nil {
					return 0, err
				}
			}
		}
	}
	// 与归还时的读清理共享同一把锁。已排队的旧 Read 不能继续读下一代。
	stream.rMu.Lock()
	defer stream.rMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if c.eofRead.Load() {
		return 0, io.EOF
	}
	n, err := stream.readForEpochLocked(p, c.epoch)
	if n > 0 {
		c.bytesRead.Add(int64(n))
	}
	if err == io.EOF {
		c.eofRead.Store(true)
	} else if err != nil {
		if c.closed.Load() && isTimeoutError(err) {
			return n, net.ErrClosed
		}
		c.netErrored.Store(true)
	}
	return n, err
}

func (c *PooledConn) CloseWrite() error {
	c.wMu.Lock()
	defer c.wMu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	if c.writeEnd.Swap(true) {
		return nil
	}
	if c.early != nil {
		s, err := c.early.EnsureStream(false)
		if err != nil {
			c.netErrored.Store(true)
			return err
		}
		if err := s.EndLogicalStream(c.epoch); err != nil {
			c.netErrored.Store(true)
			return err
		}
		return nil
	}
	if _, err := c.sendOpenIfNeeded(nil); err != nil {
		return err
	}
	if err := c.stream.EndLogicalStream(c.epoch); err != nil {
		c.netErrored.Store(true)
		return err
	}
	return nil
}

func (c *PooledConn) releaseStreamForPool(s *StreamConn) {
	if err := s.SetDeadline(time.Time{}); err != nil {
		_ = s.Close()
		return
	}
	c.pool.Put(s)
}

func (c *PooledConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}

	// 串行等待已进入的 Deadline 调用，之后旧借用者不能再改期限。
	c.mu.Lock()
	s, opening, wasOpened := c.stream, c.opening, c.opened
	c.mu.Unlock()
	if s == nil {
		return c.early.Close()
	}
	if opening || !c.wMu.TryLock() {
		return s.Close()
	}
	defer c.wMu.Unlock()

	if !c.eofRead.Load() {
		s.InterruptAndCleanRead()
	}
	if c.netErrored.Load() || s.Corrupted() || c.pool == nil {
		return s.Close()
	}
	if !wasOpened || (c.eofRead.Load() && c.writeEnd.Load()) {
		c.releaseStreamForPool(s)
		return nil
	}

	// 关闭期间的 END 和 RESET 也可能遇到满写缓冲，写失败的隧道严禁复用。
	if c.writeEnd.Swap(true) || (!c.eofRead.Load() && c.bytesRead.Load() >= MaxFastResetBytes) {
		return s.Close()
	}
	if err := s.SetWriteDeadline(time.Now().Add(closeWriteTimeout)); err != nil {
		return s.Close()
	}
	ft := uint8(FrameStreamReset)
	if c.eofRead.Load() {
		ft = FrameStreamEnd
	}
	if err := s.WriteControlFrameEpoch(ft, c.epoch, nil); err != nil {
		return s.Close()
	}
	c.releaseStreamForPool(s)
	return nil
}

func (c *PooledConn) LocalAddr() net.Addr {
	if c.early != nil {
		return c.early.LocalAddr()
	}
	return c.stream.LocalAddr()
}

func (c *PooledConn) RemoteAddr() net.Addr {
	if c.early != nil {
		return c.early.RemoteAddr()
	}
	return c.stream.RemoteAddr()
}

func (c *PooledConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	if c.early != nil {
		return c.early.SetDeadline(t)
	}
	return c.stream.SetDeadline(t)
}

func (c *PooledConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	if c.early != nil {
		return c.early.SetReadDeadline(t)
	}
	return c.stream.SetReadDeadline(t)
}

func (c *PooledConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	if c.early != nil {
		return c.early.SetWriteDeadline(t)
	}
	return c.stream.SetWriteDeadline(t)
}
