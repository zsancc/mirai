package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
)

// UserConfig 描述单个设备/用户的鉴权与可选策略配置。
type UserConfig struct {
	ID         string `json:"id"`                     // 用户或设备唯一标识（如 device_id）
	PSK        string `json:"psk"`                    // 64 位十六进制 32 字节预共享密钥
	MaxRateBps int64  `json:"max_rate_bps,omitempty"` // 可选单用户限速（字节/秒，0 不限）
	MaxConns   int    `json:"max_conns,omitempty"`    // 可选单用户最大并发连接数（0 不限）
}

// UserStat 为暴露给外部控制面拉取的实时流量与连接快照。
type UserStat struct {
	ID            string `json:"id"`
	UploadBytes   int64  `json:"upload_bytes"`
	DownloadBytes int64  `json:"download_bytes"`
	ActiveConns   int    `json:"active_conns"`
}

type userState struct {
	id         string
	psk        []byte
	maxConns   int
	maxRateBps int64

	uploadBytes   atomic.Int64
	downloadBytes atomic.Int64
	limiter       *RateLimiter

	connMu      sync.Mutex
	activeConns map[io.Closer]*UserSessionHandle
}

func (u *userState) closeAllConns() int {
	u.connMu.Lock()
	conns := u.activeConns
	u.activeConns = make(map[io.Closer]*UserSessionHandle)
	u.connMu.Unlock()

	// 先取消所有上游拨号、读写和限速等待，再关闭各客户端连接。
	for _, h := range conns {
		h.cancel()
	}
	for c := range conns {
		_ = c.Close()
	}
	return len(conns)
}

// UserSessionHandle 绑定到单条已认证连接，负责无锁原子计数、可选限速与退出时自动注销。
type UserSessionHandle struct {
	user   *userState
	conn   io.Closer
	ctx    context.Context
	cancel context.CancelFunc
	closed atomic.Bool
}

func (h *UserSessionHandle) AddUpload(n int64) {
	if n > 0 {
		h.user.uploadBytes.Add(n)
	}
}

func (h *UserSessionHandle) AddDownload(n int64) {
	if n > 0 {
		h.user.downloadBytes.Add(n)
	}
}

func (h *UserSessionHandle) Limit(n int) {
	if h.user.limiter != nil {
		h.user.limiter.Wait(n, h.ctx.Done())
	}
}

// LimitDelay 非阻塞消耗单用户令牌并返回建议延后时长（0 表示立即放行），供 UDP sendLoop 使用。
func (h *UserSessionHandle) LimitDelay(n int) time.Duration {
	if h.user.limiter != nil {
		return h.user.limiter.ReserveDelay(n)
	}
	return 0
}

func (h *UserSessionHandle) Release() {
	if h.closed.Swap(true) {
		return
	}
	h.cancel()
	h.user.connMu.Lock()
	delete(h.user.activeConns, h.conn)
	h.user.connMu.Unlock()
}

// UserManager 管理内存用户表、O(1) 鉴权、热更新踢人及按用户原子流量计数。
type UserManager struct {
	mu    sync.RWMutex
	users map[string]*userState
}

func NewUserManager(initial []UserConfig) (*UserManager, error) {
	um := &UserManager{
		users: make(map[string]*userState),
	}
	if len(initial) > 0 {
		if _, err := um.SyncUsers(initial); err != nil {
			return nil, err
		}
	}
	return um, nil
}

// Authenticate 实现 protocol.UserAuthenticator，执行 O(1) 内存查表与恒定时间摘要校验。
func (m *UserManager) Authenticate(userID string, staticShared, clientPrefix, authTag []byte) ([]byte, bool) {
	m.mu.RLock()
	u, ok := m.users[userID]
	if !ok {
		m.mu.RUnlock()
		return nil, false
	}
	psk := u.psk
	m.mu.RUnlock()

	if !mcrypto.VerifyUserAuthTag(psk, staticShared, clientPrefix, authTag) {
		return nil, false
	}
	return psk, true
}

// AcquireConn 在鉴权成功后登记该用户的存量连接，同时检查并发连接上限。
func (m *UserManager) AcquireConn(userID string, conn io.Closer) (*UserSessionHandle, bool) {
	m.mu.RLock()
	u, ok := m.users[userID]
	if !ok {
		m.mu.RUnlock()
		return nil, false
	}
	u.connMu.Lock()
	if u.maxConns > 0 && len(u.activeConns) >= u.maxConns {
		u.connMu.Unlock()
		m.mu.RUnlock()
		return nil, false
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &UserSessionHandle{user: u, conn: conn, ctx: ctx, cancel: cancel}
	u.activeConns[conn] = h
	u.connMu.Unlock()
	m.mu.RUnlock()
	return h, true
}

// SyncUsers 原子热更新用户表：
// - 被剔除或 PSK 变更的用户立即断开所有存量连接；
// - 保留且 PSK 未变的用户平滑更新限速/并发上限并保留流量计数；
// - 严禁传入 nil（防 JSON 缺失 users 字段或误填 null 清空全服用户），仅显式非 nil 空切片允许清空。
func (m *UserManager) SyncUsers(configs []UserConfig) (kickedConns int, err error) {
	if configs == nil {
		return 0, fmt.Errorf("mirai/server: users list is required (pass empty slice to clear)")
	}
	parsed := make(map[string]struct {
		cfg UserConfig
		psk []byte
	}, len(configs))

	for _, cfg := range configs {
		if cfg.ID == "" {
			return 0, fmt.Errorf("mirai/server: empty user id")
		}
		psk, err := mcrypto.ParseKeyHex(cfg.PSK)
		if err != nil {
			return 0, fmt.Errorf("mirai/server: user %q invalid psk: %w", cfg.ID, err)
		}
		parsed[cfg.ID] = struct {
			cfg UserConfig
			psk []byte
		}{cfg: cfg, psk: psk}
	}

	var toKick []*userState

	m.mu.Lock()
	next := make(map[string]*userState, len(parsed))
	for id, old := range m.users {
		item, exists := parsed[id]
		if !exists || !bytes.Equal(old.psk, item.psk) {
			toKick = append(toKick, old)
			continue
		}
		// 保留存量连接与计数，原地更新限速与并发策略
		old.connMu.Lock()
		old.maxConns = item.cfg.MaxConns
		old.maxRateBps = item.cfg.MaxRateBps
		old.connMu.Unlock()
		old.limiter.SetRate(item.cfg.MaxRateBps)
		next[id] = old
	}

	for id, item := range parsed {
		if _, exists := next[id]; exists {
			continue
		}
		next[id] = &userState{
			id:          id,
			psk:         item.psk,
			maxConns:    item.cfg.MaxConns,
			maxRateBps:  item.cfg.MaxRateBps,
			limiter:     NewRateLimiter(item.cfg.MaxRateBps),
			activeConns: make(map[io.Closer]*UserSessionHandle),
		}
	}
	m.users = next
	m.mu.Unlock()

	for _, u := range toKick {
		kickedConns += u.closeAllConns()
	}
	return kickedConns, nil
}

// RemoveUser 立即移除单个用户并强制踢掉其所有存量连接。
func (m *UserManager) RemoveUser(userID string) (kickedConns int, removed bool) {
	m.mu.Lock()
	u, ok := m.users[userID]
	if ok {
		delete(m.users, userID)
	}
	m.mu.Unlock()

	if !ok {
		return 0, false
	}
	return u.closeAllConns(), true
}

// SnapshotStats 返回按用户 ID 排序的真实流量与活跃连接快照；reset=true 时原子清零增量供控制面周期汇总。
func (m *UserManager) SnapshotStats(reset bool) []UserStat {
	m.mu.RLock()
	list := make([]*userState, 0, len(m.users))
	for _, u := range m.users {
		list = append(list, u)
	}
	m.mu.RUnlock()

	out := make([]UserStat, 0, len(list))
	for _, u := range list {
		var up, down int64
		if reset {
			up = u.uploadBytes.Swap(0)
			down = u.downloadBytes.Swap(0)
		} else {
			up = u.uploadBytes.Load()
			down = u.downloadBytes.Load()
		}
		u.connMu.Lock()
		active := len(u.activeConns)
		u.connMu.Unlock()
		out = append(out, UserStat{
			ID:            u.id,
			UploadBytes:   up,
			DownloadBytes: down,
			ActiveConns:   active,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CloseAll 关闭所有用户的全部活跃连接（用于服务端优雅退出）。
func (m *UserManager) CloseAll() {
	m.mu.RLock()
	list := make([]*userState, 0, len(m.users))
	for _, u := range m.users {
		list = append(list, u)
	}
	m.mu.RUnlock()

	for _, u := range list {
		u.closeAllConns()
	}
}
