package clientcore

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// ForwardingAdapter 表示一块支持按 GUID 持久标识的出口网卡及其 IPv4 转发开关状态。
type ForwardingAdapter struct {
	ID         [16]byte `json:"id"`
	Name       string   `json:"name"`
	Forwarding bool     `json:"forwarding"`
}

// ForwardingBackend 抽象操作系统级单网卡 IPv4 Forwarding 读写原语（便于单元测试完整覆盖故障回滚与崩溃恢复）。
type ForwardingBackend interface {
	ReadAdapter(id [16]byte) (*ForwardingAdapter, error)
	SetForwarding(id [16]byte, enabled bool) error
}

type forwardingJournal struct {
	Version  uint8               `json:"version"`
	Adapters []ForwardingAdapter `json:"adapters"`
}

// RecoverForwardingLease 在启动或新会话开始前按 GUID 恢复上次异常退出遗留的物理网卡 IPv4 转发状态。
func RecoverForwardingLease(backend ForwardingBackend, journalPath string) error {
	if strings.TrimSpace(journalPath) == "" {
		return nil
	}
	f, err := os.Open(journalPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("读取网卡转发恢复记录失败: %w", err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, 16385))
	_ = f.Close()
	if readErr != nil {
		return fmt.Errorf("读取网卡转发恢复记录失败: %w", readErr)
	}
	if len(raw) > 16384 {
		return errors.New("网卡转发恢复记录过大")
	}

	var journal forwardingJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		return fmt.Errorf("网卡转发恢复记录无效: %w", err)
	}
	if journal.Version != 1 || len(journal.Adapters) > 2 {
		return errors.New("网卡转发恢复记录格式不支持")
	}
	for _, a := range journal.Adapters {
		if !a.Forwarding {
			return errors.New("网卡转发恢复记录状态非法")
		}
	}

	var failures []string
	for i := len(journal.Adapters) - 1; i >= 0; i-- {
		orig := journal.Adapters[i]
		if err := restoreSingleAdapter(backend, orig); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", orig.Name, err))
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("恢复网卡转发失败，恢复记录已保留: %s", strings.Join(failures, "；"))
	}
	if err := os.Remove(journalPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("清理已完成的网卡转发恢复记录失败: %w", err)
	}
	return nil
}

func restoreSingleAdapter(backend ForwardingBackend, orig ForwardingAdapter) error {
	cur, err := backend.ReadAdapter(orig.ID)
	if err != nil {
		return err
	}
	if cur == nil {
		// 原网卡已被物理拔除，绝不按名字误恢复另一块同名新网卡
		return nil
	}
	if !cur.Forwarding {
		if err := backend.SetForwarding(orig.ID, true); err != nil {
			return err
		}
	}
	after, err := backend.ReadAdapter(orig.ID)
	if err != nil {
		return err
	}
	if after != nil && !after.Forwarding {
		return errors.New("系统未应用 IPv4 转发恢复设置")
	}
	return nil
}

// ForwardingLease 持有当前 TUN 会话期间对所选物理出口网卡 IPv4 Forwarding 的临时关闭租约。
// 仅当网卡原本开启了 IPv4 Forwarding（例如受 WSL/ICS/Hyper-V 影响会导致 DIRECT 包重入 TUN）时才落盘并临时关闭；
// 原本已关闭的物理网卡完全不触碰、不落盘，断开连接时也绝不替用户开启。
type ForwardingLease struct {
	backend ForwardingBackend
	path    string
	active  bool
}

func AcquireForwardingLease(backend ForwardingBackend, journalPath string, targets []ForwardingAdapter) (*ForwardingLease, error) {
	if err := RecoverForwardingLease(backend, journalPath); err != nil {
		return nil, err
	}
	var toDisable []ForwardingAdapter
	for _, t := range targets {
		cur, err := backend.ReadAdapter(t.ID)
		if err != nil {
			return nil, err
		}
		if cur == nil {
			return nil, fmt.Errorf("所选物理出口网卡「%s」已不存在", t.Name)
		}
		if cur.Forwarding && !hasAdapterID(toDisable, cur.ID) {
			toDisable = append(toDisable, *cur)
		}
	}
	if len(toDisable) > 2 {
		return nil, errors.New("TUN 会话最多调整两个出口网卡")
	}
	if len(toDisable) == 0 {
		return &ForwardingLease{
			backend: backend,
			path:    journalPath,
			active:  false,
		}, nil
	}

	journal := forwardingJournal{
		Version:  1,
		Adapters: toDisable,
	}
	encoded, err := json.Marshal(journal)
	if err != nil {
		return nil, err
	}
	tmpPath := journalPath + ".tmp"
	if err := writeAndSyncFile(tmpPath, encoded); err != nil {
		return nil, fmt.Errorf("无法保存网卡原转发状态，未修改系统设置: %w", err)
	}
	if err := os.Rename(tmpPath, journalPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("无法提交网卡转发恢复记录，未修改系统设置: %w", err)
	}

	lease := &ForwardingLease{
		backend: backend,
		path:    journalPath,
		active:  true,
	}
	for _, a := range toDisable {
		if err := disableSingleAdapter(backend, a); err != nil {
			rbErr := lease.Release()
			if rbErr != nil {
				return nil, fmt.Errorf("调整出口网卡「%s」失败: %v（回滚异常: %v）", a.Name, err, rbErr)
			}
			return nil, fmt.Errorf("调整出口网卡「%s」失败: %w", a.Name, err)
		}
	}
	return lease, nil
}

func disableSingleAdapter(backend ForwardingBackend, a ForwardingAdapter) error {
	if err := backend.SetForwarding(a.ID, false); err != nil {
		return err
	}
	after, err := backend.ReadAdapter(a.ID)
	if err != nil {
		return err
	}
	if after == nil || after.Forwarding {
		return errors.New("系统未关闭所选物理网卡的 IPv4 转发")
	}
	return nil
}

func (l *ForwardingLease) Release() error {
	if l == nil || !l.active {
		return nil
	}
	if err := RecoverForwardingLease(l.backend, l.path); err != nil {
		return err
	}
	l.active = false
	return nil
}

func hasAdapterID(list []ForwardingAdapter, id [16]byte) bool {
	for _, a := range list {
		if a.ID == id {
			return true
		}
	}
	return false
}

func writeAndSyncFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}
