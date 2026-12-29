package clientcore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/zsancc/mirai/client/internal/configmerge"
	"github.com/zsancc/mirai/client/internal/sharelink"
	"github.com/zsancc/mirai/client/internal/version"
)

// NodeStatus 是 UI 列表渲染的单个节点实时视图。
type NodeStatus struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Type            string `json:"type"`
	EndpointSummary string `json:"endpointSummary"`
	Transport       string `json:"transport"`
	DelayMS         int64  `json:"delayMs"`   // 0=未测速, -1=超时, >0=延迟毫秒
	Testing         bool   `json:"testing"`   // true=该节点正在测速中
	UpBytes         int64  `json:"upBytes"`   // 该节点累计代理上传字节数
	DownBytes       int64  `json:"downBytes"` // 该节点累计代理下载字节数
	Selected        bool   `json:"selected"`
}

// StatusSnapshot 是跨平台客户端 UI 订阅的只读状态视图（Windows / Linux / Android 共用）。
type StatusSnapshot struct {
	Connected           bool               `json:"connected"`
	Connecting          bool               `json:"connecting"`
	TestingDelays       bool               `json:"testingDelays"`
	UpdatingGeo         bool               `json:"updatingGeo"`
	CheckingUpdate      bool               `json:"checkingUpdate"`
	BusyText            string             `json:"busyText"`
	ErrorText           string             `json:"errorText"`
	NoticeText          string             `json:"noticeText"`
	Mode                string             `json:"mode"` // "rule" | "global"
	SelectedNode        string             `json:"selectedNode"`
	Nodes               []NodeStatus       `json:"nodes"`
	UpTotal             int64              `json:"upTotal"`
	DownTotal           int64              `json:"downTotal"`
	UpRate              int64              `json:"upRate"`
	DownRate            int64              `json:"downRate"`
	CoreVersion         string             `json:"coreVersion"`
	CoreReady           bool               `json:"coreReady"`
	GeoReady            bool               `json:"geoReady"`
	GeoUpdatedAt        int64              `json:"geoUpdatedAt"`
	GeoDegraded         bool               `json:"geoDegraded"` // true=因暂缺 Geo 规则先行按全局直通，后台正补拉官方 Geo
	ActiveMixedPort     int                `json:"activeMixedPort"`
	ActiveUplink        string             `json:"activeUplink"`
	TunEnabled          bool               `json:"tunEnabled"`
	ClientUpdateVer     string             `json:"clientUpdateVer"`
	ClientUpdateNotes   string             `json:"clientUpdateNotes"`
	ClientUpdateURL     string             `json:"clientUpdateUrl"`
	ClientUpdateState   string             `json:"clientUpdateState"` // "" | "downloading" | "ready" | "applying" | "error"
	ClientUpdatePercent int                `json:"clientUpdatePercent"`
	ClientUpdateError   string             `json:"clientUpdateError"`
	Prefs               LocalPreferences   `json:"prefs"`
}

type coreStarterFunc func(exePath, workDir, configPath, logPath string, ctrlPort int, ctrlSecret string, tunDevice string) (*CoreProcess, error)
type uplinkSwitchFunc func(paths Paths, ownTunName, currentUplink string, proc *CoreProcess) (string, bool, error)

// EngineOptions 定制跨平台客户端内核启动方式。
type EngineOptions struct {
	EmbeddedCore    bool
	DisableAutoConn bool
	GitHubRepo      string
	StartCoreFn     func(exePath, workDir, configPath, logPath string, ctrlPort int, ctrlSecret string, tunDevice string) (*CoreProcess, error)
}

type Engine struct {
	paths          Paths
	traffic        *TrafficTracker
	startCoreFn    coreStarterFunc
	switchUplinkFn uplinkSwitchFunc
	embeddedCore   bool
	githubRepo     string

	mu                 sync.Mutex
	opMu               sync.Mutex
	geoMu              sync.Mutex
	clientUpdateMu     sync.Mutex
	probeMu            sync.Mutex
	state              *LocalState
	core               *CoreProcess
	probeCore          *CoreProcess
	probeTimer         *time.Timer
	probeActiveRefs    int
	probeConfigSig     string
	probeCtx           context.Context
	probeCancel        context.CancelFunc
	watchCancel        context.CancelFunc
	connecting         bool
	closing            bool
	updatingGeo        bool
	checkingUpdate     bool
	geoDegraded        bool
	busyText           string
	errText            string
	noticeText         string
	coreVer            string
	activeMixedPort    int
	activeDNSPort      int
	activeUplink       string
	activeTunDevice    string
	activeTunEnabled   bool
	activeTunFD        int
	activeTunMTU       int
	latestRelease      *GitHubReleaseInfo
	clientUpdateVer    string
	clientUpdateNotes  string
	clientUpdateURL    string
	clientUpdateState  string
	clientUpdatePct    int
	clientUpdateErr    string
	stagedUpdate       *StagedClientUpdate
	updateAutoApplyCb  func(ver string)
	onCoreExitCb       func(reason string)
	delays             map[string]int64
	testingNodes       map[string]bool
	listeners          []func(StatusSnapshot)
	bgCtx              context.Context
	bgCancel           context.CancelFunc
}

func NewEngine(customDataDir string) *Engine {
	return NewEngineWithOptions(customDataDir, EngineOptions{})
}

func NewEngineWithOptions(customDataDir string, opts EngineOptions) *Engine {
	paths := ResolvePaths(customDataDir)
	RecoverStaleTunPlatformState(paths)
	st := LoadState(paths)
	tracker := NewTrafficTracker(paths.UsageTotalsFile)

	starter := coreStarterFunc(StartMihomoProcess)
	if opts.StartCoreFn != nil {
		starter = opts.StartCoreFn
	}
	repo := strings.TrimSpace(opts.GitHubRepo)
	if repo == "" {
		repo = DefaultGitHubRepo
	}

	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{
		paths:          paths,
		traffic:        tracker,
		startCoreFn:    starter,
		switchUplinkFn: SwitchTunUplinkIfNeeded,
		embeddedCore:   opts.EmbeddedCore,
		githubRepo:     repo,
		state:          st,
		delays:         make(map[string]int64),
		testingNodes:   make(map[string]bool),
		bgCtx:          ctx,
		bgCancel:       cancel,
	}

	if staged := CheckStartupStagedUpdate(paths); staged != nil {
		e.stagedUpdate = staged
		e.clientUpdateVer = "v" + version.Normalize(staged.Version)
		e.clientUpdateNotes = staged.Notes
		e.clientUpdateState = "ready"
		e.clientUpdatePct = 100
	}

	go e.backgroundLoop(ctx)

	// 若用户开启了启动自动重连且已有节点，自动拉起连接
	if st.Prefs.AutoConnect && !opts.DisableAutoConn && len(st.Nodes) > 0 {
		go func() {
			_ = e.Connect(ctx)
		}()
	}
	return e
}

func (e *Engine) Paths() Paths { return e.paths }

func (e *Engine) OnCoreExit(fn func(reason string)) {
	e.mu.Lock()
	e.onCoreExitCb = fn
	e.mu.Unlock()
}

func (e *Engine) OnClientUpdateReady(fn func(ver string)) {
	e.mu.Lock()
	e.updateAutoApplyCb = fn
	e.mu.Unlock()
}

func (e *Engine) OnChange(fn func(StatusSnapshot)) {
	if fn == nil {
		return
	}
	e.mu.Lock()
	e.listeners = append(e.listeners, fn)
	e.mu.Unlock()
}

func (e *Engine) notify() {
	snap := e.Snapshot()
	e.mu.Lock()
	ls := append([]func(StatusSnapshot){}, e.listeners...)
	e.mu.Unlock()
	for _, fn := range ls {
		fn(snap)
	}
}

func (e *Engine) setBusy(busy, notice string) {
	e.mu.Lock()
	e.busyText = busy
	if notice != "" {
		e.noticeText = notice
	}
	e.mu.Unlock()
	e.notify()
}

func (e *Engine) setError(msg string) {
	e.mu.Lock()
	e.errText = msg
	e.mu.Unlock()
	e.notify()
}

func (e *Engine) Close() {
	e.mu.Lock()
	e.closing = true
	e.mu.Unlock()
	if e.bgCancel != nil {
		e.bgCancel()
	}
	e.stopProbeCore()
	_ = e.Disconnect()
	e.traffic.FlushTotals()
}

func (e *Engine) backgroundLoop(ctx context.Context) {
	// 启动后延迟 6 秒静默检查一次 GitHub 更新（若未关闭自动检查）
	initTimer := time.NewTimer(6 * time.Second)
	defer initTimer.Stop()

	tick := time.NewTicker(1 * time.Second)
	defer tick.Stop()

	updateTicker := time.NewTicker(6 * time.Hour)
	defer updateTicker.Stop()

	uplinkTickCount := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-initTimer.C:
			if e.autoCheckUpdateEnabled() {
				go func() { _, _ = e.CheckForUpdates(ctx, true) }()
			}
		case <-updateTicker.C:
			if e.autoCheckUpdateEnabled() {
				go func() { _, _ = e.CheckForUpdates(ctx, true) }()
			}
		case <-tick.C:
			e.mu.Lock()
			connected := e.core != nil && e.core.Alive()
			proc := e.core
			tunDev := e.activeTunDevice
			uplink := e.activeUplink
			tunFD := e.activeTunFD
			e.mu.Unlock()

			if connected {
				e.notify()
				uplinkTickCount++
				if tunFD <= 0 && tunDev != "" && uplinkTickCount%5 == 0 {
					go e.checkUplinkChange(tunDev, uplink, proc)
				}
			}
		}
	}
}

func (e *Engine) autoCheckUpdateEnabled() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.Prefs.AutoCheckUpdate == nil || *e.state.Prefs.AutoCheckUpdate
}

func (e *Engine) checkUplinkChange(tunDev, curUplink string, proc *CoreProcess) {
	newUplink, changed, err := e.switchUplinkFn(e.paths, tunDev, curUplink, proc)
	if err != nil || !changed || newUplink == "" {
		return
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()
	e.mu.Lock()
	if e.core != proc || !proc.Alive() {
		e.mu.Unlock()
		return
	}
	e.activeUplink = newUplink
	e.mu.Unlock()
	_ = e.reloadRunningCoreUnlocked()
	_ = proc.ClosePublicConnections()
	e.notify()
}

// EffectiveTunMTU 返回当前生效的 TUN MTU。
func (e *Engine) EffectiveTunMTU() int {
	e.mu.Lock()
	mtu := e.state.Prefs.TunMTU
	e.mu.Unlock()
	if mtu >= 1280 && mtu <= 1500 {
		return mtu
	}
	return 1360
}

// EffectiveTunBypassCIDRs 返回当前生效的全部内核路由级 TUN 绕过网段。
func (e *Engine) EffectiveTunBypassCIDRs() []string {
	e.mu.Lock()
	p := e.state.Prefs
	e.mu.Unlock()
	return configmerge.ExtractEffectiveBypassCIDRs(configmerge.ClientOverrides{
		BypassCIDRs:        p.BypassCIDRs,
		CustomYAMLOverride: p.CustomYAMLOverride,
	})
}

// HandleNetworkChanged 在移动端发生 Wi-Fi / 蜂窝网络切换时清空存量公网连接。
func (e *Engine) HandleNetworkChanged() {
	e.mu.Lock()
	proc := e.core
	e.mu.Unlock()
	if proc != nil && proc.Alive() {
		_ = proc.ClosePublicConnections()
	}
}

// --- 本地节点管理（增删改查、链接导入/导出） ---

// ListNodeProfiles 返回当前保存的完整节点配置副本（供编辑弹窗/表单与链接导出使用）。
func (e *Engine) ListNodeProfiles() []sharelink.NodeProfile {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]sharelink.NodeProfile, len(e.state.Nodes))
	copy(out, e.state.Nodes)
	return out
}

// GetNodeProfile 按 ID 或名称查找单个节点配置。
func (e *Engine) GetNodeProfile(idOrName string) (sharelink.NodeProfile, bool) {
	key := strings.TrimSpace(idOrName)
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, n := range e.state.Nodes {
		if n.ID == key || n.Name == key {
			return n, true
		}
	}
	return sharelink.NodeProfile{}, false
}

// AddOrUpdateNode 添加新节点或按 ID 更新已有节点；若当前已连接则自动无损热重载生效。
func (e *Engine) AddOrUpdateNode(node sharelink.NodeProfile) (sharelink.NodeProfile, error) {
	if err := node.Normalize(); err != nil {
		return sharelink.NodeProfile{}, err
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	oldNodes := append([]sharelink.NodeProfile{}, e.state.Nodes...)
	oldSelected := e.state.Prefs.SelectedNode

	updatedIdx := -1
	for i, existing := range e.state.Nodes {
		if existing.ID == node.ID {
			updatedIdx = i
			break
		}
	}

	// 确保节点名称唯一（避免 Mihomo proxy 重名报错）
	node.Name = uniqueNodeName(node.Name, e.state.Nodes, updatedIdx)

	if updatedIdx >= 0 {
		oldName := e.state.Nodes[updatedIdx].Name
		node.CreatedAtUnix = e.state.Nodes[updatedIdx].CreatedAtUnix
		e.state.Nodes[updatedIdx] = node
		if e.state.Prefs.SelectedNode == oldName {
			e.state.Prefs.SelectedNode = node.Name
		}
	} else {
		if node.CreatedAtUnix == 0 {
			node.CreatedAtUnix = time.Now().Unix()
		}
		e.state.Nodes = append(e.state.Nodes, node)
		if e.state.Prefs.SelectedNode == "" {
			e.state.Prefs.SelectedNode = node.Name
		}
	}

	if err := SaveState(e.paths, e.state); err != nil {
		e.state.Nodes = oldNodes
		e.state.Prefs.SelectedNode = oldSelected
		e.mu.Unlock()
		return sharelink.NodeProfile{}, err
	}
	proc := e.core
	running := proc != nil && proc.Alive()
	e.errText = ""
	e.mu.Unlock()

	if running {
		if err := e.reloadRunningCoreUnlocked(); err != nil {
			e.mu.Lock()
			e.state.Nodes = oldNodes
			e.state.Prefs.SelectedNode = oldSelected
			_ = SaveState(e.paths, e.state)
			e.mu.Unlock()
			e.setError("节点配置重载失败: " + err.Error())
			return sharelink.NodeProfile{}, err
		}
	} else {
		e.stopProbeCore()
	}
	e.notify()
	return node, nil
}

// ImportNodesText 解析并导入单条/多行 mirai:// 链接、Base64 订阅或 Mihomo YAML 节点。
// 返回新增/导入成功的节点列表。
func (e *Engine) ImportNodesText(raw string) ([]sharelink.NodeProfile, error) {
	parsed, err := sharelink.ParseImportText(raw)
	if err != nil {
		return nil, err
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	oldNodes := append([]sharelink.NodeProfile{}, e.state.Nodes...)
	oldSelected := e.state.Prefs.SelectedNode

	added := make([]sharelink.NodeProfile, 0, len(parsed))
	now := time.Now().Unix()
	for _, n := range parsed {
		n.ID = sharelink.NewNodeID()
		n.CreatedAtUnix = now
		n.Name = uniqueNodeName(n.Name, e.state.Nodes, -1)
		e.state.Nodes = append(e.state.Nodes, n)
		added = append(added, n)
	}
	if e.state.Prefs.SelectedNode == "" && len(added) > 0 {
		e.state.Prefs.SelectedNode = added[0].Name
	}

	if err := SaveState(e.paths, e.state); err != nil {
		e.state.Nodes = oldNodes
		e.state.Prefs.SelectedNode = oldSelected
		e.mu.Unlock()
		return nil, err
	}
	proc := e.core
	running := proc != nil && proc.Alive()
	e.errText = ""
	e.noticeText = fmt.Sprintf("已成功导入 %d 个节点", len(added))
	e.mu.Unlock()

	if running {
		if err := e.reloadRunningCoreUnlocked(); err != nil {
			e.mu.Lock()
			e.state.Nodes = oldNodes
			e.state.Prefs.SelectedNode = oldSelected
			_ = SaveState(e.paths, e.state)
			e.mu.Unlock()
			e.setError("导入节点后热重载失败: " + err.Error())
			return nil, err
		}
	} else {
		e.stopProbeCore()
	}
	e.notify()
	return added, nil
}

// DeleteNode 按 ID 或名称删除节点；若删除的是最后一个节点且正在连接，先优雅断开。
func (e *Engine) DeleteNode(idOrName string) error {
	key := strings.TrimSpace(idOrName)
	if key == "" {
		return errors.New("未指定要删除的节点")
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	idx := -1
	for i, n := range e.state.Nodes {
		if n.ID == key || n.Name == key {
			idx = i
			break
		}
	}
	if idx < 0 {
		e.mu.Unlock()
		return errors.New("未找到指定节点")
	}
	removed := e.state.Nodes[idx]
	nextNodes := make([]sharelink.NodeProfile, 0, len(e.state.Nodes)-1)
	nextNodes = append(nextNodes, e.state.Nodes[:idx]...)
	nextNodes = append(nextNodes, e.state.Nodes[idx+1:]...)
	e.state.Nodes = nextNodes
	delete(e.delays, removed.Name)
	if e.state.Prefs.SelectedNode == removed.Name {
		if len(nextNodes) > 0 {
			e.state.Prefs.SelectedNode = nextNodes[0].Name
		} else {
			e.state.Prefs.SelectedNode = ""
		}
	}
	_ = SaveState(e.paths, e.state)
	proc := e.core
	running := proc != nil && proc.Alive()
	empty := len(nextNodes) == 0
	e.mu.Unlock()

	if empty {
		if running {
			e.stopCoreUnlocked()
		}
		e.stopProbeCore()
	} else if running {
		_ = e.reloadRunningCoreUnlocked()
	} else {
		e.stopProbeCore()
	}
	e.notify()
	return nil
}

// ExportNodeLink 将指定 Mirai 节点编码为标准 mirai:// 链接。
func (e *Engine) ExportNodeLink(idOrName string) (string, error) {
	n, ok := e.GetNodeProfile(idOrName)
	if !ok {
		return "", errors.New("未找到指定节点")
	}
	return sharelink.Encode(n)
}

func uniqueNodeName(wanted string, existing []sharelink.NodeProfile, skipIdx int) string {
	base := strings.TrimSpace(wanted)
	if base == "" {
		base = "Mirai 节点"
	}
	inUse := func(cand string) bool {
		for i, n := range existing {
			if i == skipIdx {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(n.Name), cand) {
				return true
			}
		}
		return false
	}
	if !inUse(base) {
		return base
	}
	for i := 2; i < 1000; i++ {
		cand := fmt.Sprintf("%s (%d)", base, i)
		if !inUse(cand) {
			return cand
		}
	}
	return fmt.Sprintf("%s-%s", base, randomHex(2))
}

// --- 官方 Geo 规则管理（MetaCubeX/meta-rules-dat） ---

func (e *Engine) UpdateGeoRules(ctx context.Context) error {
	e.geoMu.Lock()
	defer e.geoMu.Unlock()

	e.mu.Lock()
	e.updatingGeo = true
	proxyPort := 0
	if e.core != nil && e.core.Alive() {
		proxyPort = e.activeMixedPort
	}
	e.mu.Unlock()
	e.notify()

	defer func() {
		e.mu.Lock()
		e.updatingGeo = false
		e.busyText = ""
		e.mu.Unlock()
		e.notify()
	}()

	err := UpdateOfficialGeoFiles(ctx, e.paths.CoreDir, proxyPort, func(msg string) {
		e.setBusy(msg, "")
	})
	if err != nil {
		e.setError(err.Error())
		return err
	}

	e.mu.Lock()
	e.state.GeoUpdatedAt = time.Now().Unix()
	e.state.GeoSource = DefaultGeoRepo
	wasDegraded := e.geoDegraded
	e.geoDegraded = false
	e.errText = ""
	e.noticeText = "官方 Geo 分流规则已更新至最新"
	_ = SaveState(e.paths, e.state)
	running := e.core != nil && e.core.Alive()
	e.mu.Unlock()

	if running {
		e.opMu.Lock()
		reloadErr := e.reloadRunningCoreUnlocked()
		e.opMu.Unlock()
		if reloadErr == nil && wasDegraded {
			e.mu.Lock()
			e.noticeText = "官方 Geo 规则已就绪，已自动恢复智能分流"
			e.mu.Unlock()
		}
	}
	e.notify()
	return nil
}

// --- GitHub Release 客户端更新检测与预下载 ---

func (e *Engine) CheckForUpdates(ctx context.Context, silent bool) (*GitHubReleaseInfo, error) {
	e.mu.Lock()
	if e.checkingUpdate {
		e.mu.Unlock()
		return nil, nil
	}
	e.checkingUpdate = true
	proxyPort := 0
	if e.core != nil && e.core.Alive() {
		proxyPort = e.activeMixedPort
	}
	e.mu.Unlock()
	if !silent {
		e.setBusy("正在连接 GitHub 检测最新版本...", "")
	} else {
		e.notify()
	}

	defer func() {
		e.mu.Lock()
		e.checkingUpdate = false
		if !silent {
			e.busyText = ""
		}
		e.mu.Unlock()
		e.notify()
	}()

	rel, err := CheckLatestGitHubRelease(ctx, e.githubRepo, proxyPort)
	if err != nil {
		if !silent {
			e.setError("检测 GitHub 更新失败: " + err.Error())
		}
		return nil, err
	}

	e.mu.Lock()
	e.latestRelease = rel
	hasNewer := version.Compare(rel.Version, ClientVersion) > 0
	if !hasNewer {
		if !silent {
			e.errText = ""
			e.noticeText = fmt.Sprintf("当前已是最新版本 v%s", version.Normalize(ClientVersion))
		}
		e.mu.Unlock()
		e.notify()
		return rel, nil
	}
	e.clientUpdateVer = rel.TagName
	e.clientUpdateNotes = rel.Notes
	e.clientUpdateURL = rel.ReleaseURL
	e.mu.Unlock()
	e.notify()

	go e.ensureClientUpdateStaged(e.bgCtx, rel)
	return rel, nil
}

func (e *Engine) ensureClientUpdateStaged(ctx context.Context, rel *GitHubReleaseInfo) {
	if rel == nil {
		return
	}
	e.clientUpdateMu.Lock()
	defer e.clientUpdateMu.Unlock()

	e.mu.Lock()
	if e.stagedUpdate != nil && version.Compare(e.stagedUpdate.Version, rel.Version) == 0 {
		e.clientUpdateState = "ready"
		e.clientUpdatePct = 100
		e.mu.Unlock()
		e.notify()
		return
	}
	e.clientUpdateState = "downloading"
	e.clientUpdatePct = 0
	e.clientUpdateErr = ""
	proxyPort := 0
	if e.core != nil && e.core.Alive() {
		proxyPort = e.activeMixedPort
	}
	e.mu.Unlock()
	e.notify()

	staged, err := StageGitHubClientUpdate(ctx, e.paths, rel, proxyPort, func(dl, tot int64) {
		pct := 0
		if tot > 0 {
			pct = int(dl * 100 / tot)
			if pct > 100 {
				pct = 100
			}
		}
		e.mu.Lock()
		changed := pct != e.clientUpdatePct
		e.clientUpdatePct = pct
		e.mu.Unlock()
		if changed {
			e.notify()
		}
	})
	if err != nil {
		e.mu.Lock()
		e.clientUpdateState = "error"
		e.clientUpdateErr = err.Error()
		e.mu.Unlock()
		e.notify()
		return
	}

	e.mu.Lock()
	e.stagedUpdate = staged
	e.clientUpdateVer = rel.TagName
	e.clientUpdateNotes = rel.Notes
	e.clientUpdateState = "ready"
	e.clientUpdatePct = 100
	e.clientUpdateErr = ""
	connected := e.core != nil && e.core.Alive()
	autoCb := e.updateAutoApplyCb
	closing := e.closing
	e.mu.Unlock()
	e.notify()

	if !connected && !closing && autoCb != nil {
		go autoCb(staged.Version)
	}
}

func (e *Engine) StagedClientUpdate() *StagedClientUpdate {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stagedUpdate == nil {
		return nil
	}
	cp := *e.stagedUpdate
	return &cp
}

func (e *Engine) MarkClientUpdateApplying() {
	e.mu.Lock()
	e.clientUpdateState = "applying"
	e.clientUpdateErr = ""
	e.mu.Unlock()
	e.notify()
}

func (e *Engine) SetClientUpdateError(msg string) {
	e.mu.Lock()
	e.clientUpdateState = "error"
	e.clientUpdateErr = msg
	e.mu.Unlock()
	e.notify()
}

func (e *Engine) RetryClientUpdate() {
	e.mu.Lock()
	rel := e.latestRelease
	e.clientUpdateErr = ""
	e.mu.Unlock()
	if rel == nil {
		go func() { _, _ = e.CheckForUpdates(e.bgCtx, false) }()
		return
	}
	go e.ensureClientUpdateStaged(e.bgCtx, rel)
}

func (e *Engine) PrepareForClientUpdate() bool {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	e.stopProbeCore()
	e.mu.Lock()
	wasConnected := e.core != nil && e.core.Alive()
	e.mu.Unlock()
	e.stopCoreUnlocked()
	e.traffic.FlushTotals()
	return wasConnected
}

// --- 连接与内核生命周期管理 ---

// EnsureReadyForConnect 供 Android VpnService 在创建系统 TUN 前校验节点并尽力拉取官方 Geo 规则。
func (e *Engine) EnsureReadyForConnect(ctx context.Context) error {
	e.mu.Lock()
	nodeCount := len(e.state.Nodes)
	e.mu.Unlock()
	if nodeCount == 0 {
		return errors.New("请先添加或导入至少一个 Mirai 节点")
	}
	if !HasGeoFiles(e.paths.CoreDir) {
		geoCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		_ = e.UpdateGeoRules(geoCtx)
		cancel()
	}
	return nil
}

func (e *Engine) Connect(ctx context.Context) error {
	return e.connectInternal(ctx, 0, 0)
}

func (e *Engine) ConnectWithTunFD(ctx context.Context, tunFD int, tunMTU int) error {
	return e.connectInternal(ctx, tunFD, tunMTU)
}

func (e *Engine) connectInternal(ctx context.Context, childTunFD int, childTunMTU int) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	if e.core != nil && e.core.Alive() {
		e.mu.Unlock()
		return nil
	}
	nodes := append([]sharelink.NodeProfile{}, e.state.Nodes...)
	prefs := e.state.Prefs
	e.connecting = true
	e.errText = ""
	e.busyText = "正在初始化本地内核..."
	e.mu.Unlock()
	e.notify()

	connectedOK := false
	defer func() {
		e.mu.Lock()
		e.connecting = false
		if connectedOK {
			e.busyText = ""
		}
		e.mu.Unlock()
		e.notify()
	}()

	if len(nodes) == 0 {
		err := errors.New("尚未配置任何代理节点，请先点击「添加/导入节点」")
		e.setError(err.Error())
		return err
	}

	e.stopProbeCore()

	// 若未启用全球模式且本地尚无官方 Geo 文件，快速尝试拉取（10 秒超时）；
	// 若国内直连拉不到，不阻塞连接！自动先以无 Geo 模式连上节点，连上后立刻走代理后台补拉并热重载！
	skipGeo := false
	needBgGeo := false
	if !HasGeoFiles(e.paths.CoreDir) {
		if prefs.Mode != "global" {
			e.setBusy("首次连接：正在拉取官方 Geo 分流规则...", "")
			geoCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			geoErr := UpdateOfficialGeoFiles(geoCtx, e.paths.CoreDir, 0, func(msg string) {
				e.setBusy(msg, "")
			})
			cancel()
			if geoErr != nil {
				skipGeo = true
				needBgGeo = true
			} else {
				e.mu.Lock()
				e.state.GeoUpdatedAt = time.Now().Unix()
				e.state.GeoSource = DefaultGeoRepo
				_ = SaveState(e.paths, e.state)
				e.mu.Unlock()
			}
		} else {
			skipGeo = true
			needBgGeo = true
		}
	}

	mixedPort := prefs.MixedPort
	if mixedPort <= 0 || mixedPort > 65535 {
		mixedPort = DefaultMixedPort
	}
	bindHost := "127.0.0.1"
	if prefs.AllowLan {
		bindHost = "0.0.0.0"
	}
	if err := CheckTCPPortAvailable(bindHost, mixedPort); err != nil {
		err = fmt.Errorf("混合代理端口 %d 已被占用，请在偏好设置中更换端口", mixedPort)
		e.setError(err.Error())
		return err
	}

	ctrlPort, err := PickFreeLocalPort(19090, 19091, 19092)
	if err != nil {
		e.setError("分配控制端口失败: " + err.Error())
		return err
	}
	dnsPort, err := PickFreeLocalPort(11053, 11054, 11055)
	if err != nil {
		e.setError("分配本地 DNS 端口失败: " + err.Error())
		return err
	}
	ctrlSecret := randomHex(16)

	tunEnabledWanted := true
	if prefs.TunEnable != nil {
		tunEnabledWanted = *prefs.TunEnable
	}
	if childTunFD > 0 {
		tunEnabledWanted = true
	}

	var lease *ForwardingLease
	var uplinkName string
	leaseTransferred := false
	defer func() {
		if lease != nil && !leaseTransferred {
			_ = lease.Release()
		}
	}()

	if tunEnabledWanted && childTunFD <= 0 {
		e.setBusy("正在检测物理出口网卡并准备 TUN 隧道...", "")
		lease, uplinkName, err = PrepareTunUplinkSession(e.paths, configmerge.DefaultTunDevice)
		if err != nil {
			e.setError(err.Error())
			return err
		}
	}

	ov := e.buildOverrides(prefs, ctrlPort, ctrlSecret, dnsPort, uplinkName, childTunFD, childTunMTU, skipGeo)
	yamlText, err := configmerge.BuildLocalRuntime(nodes, ov)
	if err != nil {
		e.setError(err.Error())
		return err
	}
	if err := os.WriteFile(e.paths.RuntimeYAML, []byte(yamlText), 0o600); err != nil {
		e.setError("写入运行时配置失败: " + err.Error())
		return err
	}

	tunEnabled, tunDevice := configmerge.InspectRuntimeTunConfig(yamlText)
	if childTunFD > 0 || !tunEnabled {
		tunDevice = ""
	}
	if prefs.AllowLan {
		exeForFW := e.paths.CoreExecutable()
		if _, sErr := os.Stat(exeForFW); sErr != nil {
			if selfExe, eErr := CurrentExecutablePath(); eErr == nil {
				exeForFW = selfExe
			}
		}
		_ = EnsureLanFirewallRule(exeForFW)
	}

	e.setBusy("正在启动 Mihomo + Mirai 内核...", "")
	proc, err := e.startCoreFn(e.paths.CoreExecutable(), e.paths.CoreDir, e.paths.RuntimeYAML, e.paths.CoreLogFile, ctrlPort, ctrlSecret, tunDevice)
	if err != nil {
		e.setError(err.Error())
		return err
	}
	proc.AttachForwardingLease(lease)
	leaseTransferred = true

	ver, _ := proc.Version()
	nowSel, allNodes, err := proc.CurrentSelectedAndList()
	if err == nil && len(allNodes) > 0 {
		wanted := prefs.SelectedNode
		if wanted == "" || !containsString(allNodes, wanted) {
			wanted = allNodes[0]
		}
		if wanted != nowSel {
			_ = proc.SelectNode(wanted)
		}
		e.mu.Lock()
		e.state.Prefs.SelectedNode = wanted
		e.mu.Unlock()
	}

	watchCtx, watchCancel := context.WithCancel(context.Background())
	go WatchCoreConnections(watchCtx, ctrlPort, ctrlSecret, e.traffic)

	go func(p *CoreProcess) {
		<-p.Exited()
		p.Stop()
		e.mu.Lock()
		if e.core == p {
			e.core = nil
			e.activeUplink = ""
			e.activeTunDevice = ""
			e.activeTunEnabled = false
			e.activeTunFD = 0
			e.activeTunMTU = 0
			e.activeMixedPort = 0
			e.geoDegraded = false
			if e.watchCancel != nil {
				e.watchCancel()
				e.watchCancel = nil
			}
			e.errText = "Mihomo 内核已停止运行"
			exitCb := e.onCoreExitCb
			e.mu.Unlock()
			e.traffic.ClearRates()
			e.notify()
			if exitCb != nil {
				exitCb("Mihomo 内核已停止运行")
			}
			return
		}
		e.mu.Unlock()
	}(proc)

	e.mu.Lock()
	e.core = proc
	e.activeMixedPort = mixedPort
	e.activeDNSPort = dnsPort
	e.activeUplink = uplinkName
	e.activeTunDevice = tunDevice
	e.activeTunEnabled = tunEnabled
	e.activeTunFD = childTunFD
	e.activeTunMTU = childTunMTU
	e.geoDegraded = skipGeo && prefs.Mode != "global"
	e.watchCancel = watchCancel
	e.coreVer = ver
	e.state.Prefs.AutoConnect = true
	if e.geoDegraded {
		e.noticeText = "首次直连拉取 Geo 超时：已先行全局连通，正在经代理下载官方 Geo 规则..."
	} else {
		e.noticeText = ""
	}
	_ = SaveState(e.paths, e.state)
	e.mu.Unlock()

	if tunEnabled && childTunFD <= 0 {
		go FlushSystemDNSCache()
	}
	connectedOK = true

	// 连接成功后若缺少官方 Geo 文件，立即经本地代理后台补拉并自动热重载启用智能分流！
	if needBgGeo {
		go func() {
			bgGeoCtx, cancel := context.WithTimeout(e.bgCtx, 3*time.Minute)
			defer cancel()
			_ = e.UpdateGeoRules(bgGeoCtx)
		}()
	}

	return nil
}

func (e *Engine) buildOverrides(prefs LocalPreferences, ctrlPort int, ctrlSecret string, dnsPort int, uplink string, tunFD int, tunMTU int, skipGeo bool) configmerge.ClientOverrides {
	mtu := prefs.TunMTU
	if tunMTU >= 1280 && tunMTU <= 1500 {
		mtu = tunMTU
	}
	return configmerge.ClientOverrides{
		Mode:               prefs.Mode,
		SelectedNode:       prefs.SelectedNode,
		MixedPort:          prefs.MixedPort,
		AllowLan:           prefs.AllowLan,
		ControllerPort:     ctrlPort,
		ControllerSecret:   ctrlSecret,
		DNSListenPort:      dnsPort,
		TunEnable:          prefs.TunEnable,
		TunStack:           prefs.TunStack,
		TunMTU:             mtu,
		DNSMode:            prefs.DNSMode,
		DisableQUIC:        prefs.DisableQUIC,
		RealIPDomains:      prefs.RealIPDomains,
		ProxyDomains:       prefs.ProxyDomains,
		DirectDomains:      prefs.DirectDomains,
		BypassCIDRs:        prefs.BypassCIDRs,
		DirectProcesses:    prefs.DirectProcesses,
		OutboundInterface:  uplink,
		TunFileDescriptor:  tunFD,
		SkipGeoRules:       skipGeo,
		CustomYAMLOverride: prefs.CustomYAMLOverride,
	}
}

func (e *Engine) stopCoreUnlocked() {
	e.mu.Lock()
	proc := e.core
	e.core = nil
	e.activeUplink = ""
	e.activeTunDevice = ""
	e.activeTunEnabled = false
	e.activeTunFD = 0
	e.activeTunMTU = 0
	e.activeMixedPort = 0
	e.geoDegraded = false
	cancel := e.watchCancel
	e.watchCancel = nil
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if proc != nil {
		proc.Stop()
	}
	e.traffic.ClearRates()
	e.traffic.FlushTotals()
}

func (e *Engine) reloadRunningCoreUnlocked() error {
	e.mu.Lock()
	proc := e.core
	nodes := append([]sharelink.NodeProfile{}, e.state.Nodes...)
	prefs := e.state.Prefs
	dnsPort := e.activeDNSPort
	uplink := e.activeUplink
	tunFD := e.activeTunFD
	tunMTU := e.activeTunMTU
	skipGeo := !HasGeoFiles(e.paths.CoreDir)
	e.mu.Unlock()

	if proc == nil || !proc.Alive() {
		return nil
	}
	ov := e.buildOverrides(prefs, proc.ctrlPort, proc.ctrlSecret, dnsPort, uplink, tunFD, tunMTU, skipGeo)
	yamlText, err := configmerge.BuildLocalRuntime(nodes, ov)
	if err != nil {
		return err
	}
	if err := os.WriteFile(e.paths.RuntimeYAML, []byte(yamlText), 0o600); err != nil {
		return err
	}
	if err := proc.ReloadConfig(e.paths.RuntimeYAML); err != nil {
		return err
	}
	if prefs.SelectedNode != "" {
		_ = proc.SelectNode(prefs.SelectedNode)
	}
	e.mu.Lock()
	e.geoDegraded = skipGeo && prefs.Mode != "global"
	e.mu.Unlock()
	return nil
}

func (e *Engine) Disconnect() error {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	hadCore := e.core != nil
	tunWasOn := e.activeTunEnabled && e.activeTunFD <= 0
	e.mu.Unlock()

	e.stopCoreUnlocked()
	if hadCore && tunWasOn {
		go FlushSystemDNSCache()
	}

	e.mu.Lock()
	e.state.Prefs.AutoConnect = false
	e.errText = ""
	_ = SaveState(e.paths, e.state)
	var autoApplyVer string
	var autoApplyCb func(string)
	if !e.closing && e.stagedUpdate != nil && e.clientUpdateState == "ready" && e.updateAutoApplyCb != nil {
		autoApplyVer = e.stagedUpdate.Version
		autoApplyCb = e.updateAutoApplyCb
	}
	e.mu.Unlock()
	e.notify()

	if autoApplyCb != nil && autoApplyVer != "" {
		go autoApplyCb(autoApplyVer)
	}
	return nil
}

func (e *Engine) Toggle(ctx context.Context) error {
	if e.Snapshot().Connected {
		return e.Disconnect()
	}
	return e.Connect(ctx)
}

func (e *Engine) SelectNode(nodeName string) error {
	nodeName = strings.TrimSpace(nodeName)
	if nodeName == "" {
		return errors.New("节点名称不能为空")
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	proc := e.core
	prevNode := e.state.Prefs.SelectedNode
	e.mu.Unlock()

	if proc != nil && proc.Alive() {
		if err := proc.SelectNode(nodeName); err != nil {
			e.setError("切换节点失败: " + err.Error())
			return err
		}
	}

	e.mu.Lock()
	e.state.Prefs.SelectedNode = nodeName
	if prevNode != nodeName {
		e.errText = ""
	}
	_ = SaveState(e.paths, e.state)
	e.mu.Unlock()
	e.notify()
	return nil
}

func (e *Engine) SetMode(mode string) error {
	if mode != "global" {
		mode = "rule"
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	if e.state.Prefs.Mode == mode {
		e.mu.Unlock()
		return nil
	}
	prevMode := e.state.Prefs.Mode
	e.state.Prefs.Mode = mode
	_ = SaveState(e.paths, e.state)
	proc := e.core
	running := proc != nil && proc.Alive()
	e.mu.Unlock()

	if running {
		if err := e.reloadRunningCoreUnlocked(); err != nil {
			e.mu.Lock()
			e.state.Prefs.Mode = prevMode
			_ = SaveState(e.paths, e.state)
			e.mu.Unlock()
			e.setError("切换模式失败: " + err.Error())
			return err
		}
		_ = proc.ClosePublicConnections()
	}
	e.notify()
	return nil
}

func (e *Engine) SavePreferences(prefs LocalPreferences) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	oldPrefs := e.state.Prefs
	if prefs.SelectedNode == "" {
		prefs.SelectedNode = oldPrefs.SelectedNode
	}
	if prefs.Mode != "global" {
		prefs.Mode = "rule"
	}
	if prefs.MixedPort <= 0 || prefs.MixedPort > 65535 {
		prefs.MixedPort = DefaultMixedPort
	}
	e.state.Prefs = prefs
	_ = SaveState(e.paths, e.state)
	proc := e.core
	running := proc != nil && proc.Alive()
	netChanged := !prefsNetworkEqual(oldPrefs, prefs)
	e.mu.Unlock()

	if netChanged {
		if running {
			if prefs.AllowLan {
				exeForFW := e.paths.CoreExecutable()
				if _, sErr := os.Stat(exeForFW); sErr != nil {
					if selfExe, eErr := CurrentExecutablePath(); eErr == nil {
						exeForFW = selfExe
					}
				}
				_ = EnsureLanFirewallRule(exeForFW)
			}
			if err := e.reloadRunningCoreUnlocked(); err != nil {
				e.mu.Lock()
				e.state.Prefs = oldPrefs
				_ = SaveState(e.paths, e.state)
				e.mu.Unlock()
				e.setError("配置校验或热重载失败: " + err.Error())
				return err
			}
			_ = proc.ClosePublicConnections()
		} else {
			e.stopProbeCore()
		}
	}
	e.setError("")
	e.notify()
	return nil
}

func (e *Engine) ResetLocalUsageStats() {
	e.traffic.ResetDisplayTotals()
	e.notify()
}

// --- 延迟测速（已连接复用主核，未连接自动启动临时无头非 TUN 探测核） ---

const probeIdleTTL = 20 * time.Second

func (e *Engine) TestNodeDelay(ctx context.Context, nodeName string) (int64, error) {
	nodeName = strings.TrimSpace(nodeName)
	if nodeName == "" {
		return 0, errors.New("节点名称不能为空")
	}
	e.mu.Lock()
	if e.testingNodes[nodeName] {
		e.mu.Unlock()
		return 0, nil
	}
	e.testingNodes[nodeName] = true
	e.mu.Unlock()
	e.notify()

	defer func() {
		e.mu.Lock()
		delete(e.testingNodes, nodeName)
		e.mu.Unlock()
		e.notify()
	}()

	proc, testCtx, release, err := e.acquireDelayCore(ctx)
	if err != nil {
		e.setError(err.Error())
		return 0, err
	}
	defer release()

	ms, err := proc.TestNodeDelay(testCtx, nodeName)
	e.mu.Lock()
	if err != nil || ms <= 0 {
		e.delays[nodeName] = -1
	} else {
		e.delays[nodeName] = ms
	}
	e.mu.Unlock()
	return ms, err
}

func (e *Engine) TestAllDelays(ctx context.Context) {
	snap := e.Snapshot()
	names := make([]string, 0, len(snap.Nodes))
	e.mu.Lock()
	for _, n := range snap.Nodes {
		if !e.testingNodes[n.Name] {
			e.testingNodes[n.Name] = true
			names = append(names, n.Name)
		}
	}
	e.mu.Unlock()
	if len(names) == 0 {
		return
	}
	e.notify()

	clearRemaining := func() {
		e.mu.Lock()
		for _, rest := range names {
			delete(e.testingNodes, rest)
		}
		e.mu.Unlock()
		e.notify()
	}

	proc, testCtx, release, err := e.acquireDelayCore(ctx)
	if err != nil {
		e.setError(err.Error())
		clearRemaining()
		return
	}
	defer release()

	var wg sync.WaitGroup
	sem := make(chan struct{}, 5)
	for _, name := range names {
		wg.Add(1)
		go func(node string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ms, dErr := proc.TestNodeDelay(testCtx, node)
			e.mu.Lock()
			if dErr != nil || ms <= 0 {
				e.delays[node] = -1
			} else {
				e.delays[node] = ms
			}
			delete(e.testingNodes, node)
			e.mu.Unlock()
			e.notify()
		}(name)
	}
	wg.Wait()
}

func (e *Engine) acquireDelayCore(ctx context.Context) (*CoreProcess, context.Context, func(), error) {
	for {
		e.mu.Lock()
		running := e.core
		isConnecting := e.connecting
		e.mu.Unlock()

		if running != nil && running.Alive() {
			return running, ctx, func() {}, nil
		}
		if !isConnecting {
			break
		}
		select {
		case <-ctx.Done():
			return nil, nil, nil, ctx.Err()
		case <-time.After(120 * time.Millisecond):
		}
	}

	e.probeMu.Lock()
	defer e.probeMu.Unlock()

	e.mu.Lock()
	nodes := append([]sharelink.NodeProfile{}, e.state.Nodes...)
	prefs := e.state.Prefs
	e.mu.Unlock()
	if len(nodes) == 0 {
		return nil, nil, nil, errors.New("请先添加节点后再测速")
	}

	tunOff := false
	sig := fmt.Sprintf("%d:%s", len(nodes), prefs.SelectedNode)
	for _, n := range nodes {
		sig += "|" + n.ID + ":" + n.Name + ":" + n.Server
	}

	if e.probeCore != nil && e.probeCore.Alive() && e.probeConfigSig == sig {
		if e.probeTimer != nil {
			e.probeTimer.Stop()
		}
		e.probeActiveRefs++
		pCtx := e.probeCtx
		return e.probeCore, pCtx, e.releaseProbeRef, nil
	}

	e.stopProbeCoreLocked()

	ctrlPort, err := PickFreeLocalPort(0)
	if err != nil {
		return nil, nil, nil, err
	}
	mixedPort, err := PickFreeLocalPort(0)
	if err != nil {
		return nil, nil, nil, err
	}
	dnsPort, err := PickFreeLocalPort(0)
	if err != nil {
		return nil, nil, nil, err
	}
	secret := randomHex(12)
	probePrefs := prefs
	probePrefs.MixedPort = mixedPort
	probePrefs.AllowLan = false
	probePrefs.TunEnable = &tunOff
	ov := e.buildOverrides(probePrefs, ctrlPort, secret, dnsPort, "", 0, 0, true)
	yamlText, err := configmerge.BuildLocalRuntime(nodes, ov)
	if err != nil {
		return nil, nil, nil, err
	}
	probeYAML := filepath.Join(e.paths.CacheDir, "probe.yaml")
	probeLog := filepath.Join(e.paths.LogDir, "probe.log")
	if err := os.WriteFile(probeYAML, []byte(yamlText), 0o600); err != nil {
		return nil, nil, nil, err
	}

	proc, err := e.startCoreFn(e.paths.CoreExecutable(), e.paths.CoreDir, probeYAML, probeLog, ctrlPort, secret, "")
	if err != nil {
		return nil, nil, nil, err
	}
	pCtx, pCancel := context.WithCancel(context.Background())
	e.probeCore = proc
	e.probeConfigSig = sig
	e.probeCtx = pCtx
	e.probeCancel = pCancel
	e.probeActiveRefs = 1
	return proc, pCtx, e.releaseProbeRef, nil
}

func (e *Engine) releaseProbeRef() {
	e.probeMu.Lock()
	defer e.probeMu.Unlock()
	if e.probeActiveRefs > 0 {
		e.probeActiveRefs--
	}
	if e.probeActiveRefs == 0 && e.probeCore != nil {
		if e.probeTimer != nil {
			e.probeTimer.Stop()
		}
		e.probeTimer = time.AfterFunc(probeIdleTTL, func() {
			e.stopProbeCore()
		})
	}
}

func (e *Engine) stopProbeCore() {
	e.probeMu.Lock()
	defer e.probeMu.Unlock()
	e.stopProbeCoreLocked()
}

func (e *Engine) stopProbeCoreLocked() {
	if e.probeTimer != nil {
		e.probeTimer.Stop()
		e.probeTimer = nil
	}
	if e.probeCancel != nil {
		e.probeCancel()
		e.probeCancel = nil
	}
	if e.probeCore != nil {
		e.probeCore.Stop()
		e.probeCore = nil
	}
	e.probeActiveRefs = 0
	e.probeConfigSig = ""
}

// Snapshot 返回线程安全的完整界面状态快照。
func (e *Engine) Snapshot() StatusSnapshot {
	upTot, downTot, upRate, downRate := e.traffic.TotalsAndRates()
	nodeTotals := e.traffic.NodeTotalsSnapshot()

	e.mu.Lock()
	defer e.mu.Unlock()

	connected := e.core != nil && e.core.Alive()
	sel := e.state.Prefs.SelectedNode
	if sel == "" && len(e.state.Nodes) > 0 {
		sel = e.state.Nodes[0].Name
	}

	nodes := make([]NodeStatus, 0, len(e.state.Nodes))
	testingAny := false
	for _, n := range e.state.Nodes {
		testing := e.testingNodes[n.Name]
		if testing {
			testingAny = true
		}
		pair := nodeTotals[n.Name]
		nodes = append(nodes, NodeStatus{
			ID:              n.ID,
			Name:            n.Name,
			Type:            n.NormalizedType(),
			EndpointSummary: n.EndpointSummary(),
			Transport:       n.Transport,
			DelayMS:         e.delays[n.Name],
			Testing:         testing,
			UpBytes:         pair[0],
			DownBytes:       pair[1],
			Selected:        n.Name == sel,
		})
	}

	coreReady := e.embeddedCore
	if !coreReady {
		if _, err := os.Stat(e.paths.CoreExecutable()); err == nil {
			coreReady = true
		}
	}

	return StatusSnapshot{
		Connected:           connected,
		Connecting:          e.connecting,
		TestingDelays:       testingAny,
		UpdatingGeo:         e.updatingGeo,
		CheckingUpdate:      e.checkingUpdate,
		BusyText:            e.busyText,
		ErrorText:           e.errText,
		NoticeText:          e.noticeText,
		Mode:                e.state.Prefs.Mode,
		SelectedNode:        sel,
		Nodes:               nodes,
		UpTotal:             upTot,
		DownTotal:           downTot,
		UpRate:              upRate,
		DownRate:            downRate,
		CoreVersion:         e.coreVer,
		CoreReady:           coreReady,
		GeoReady:            HasGeoFiles(e.paths.CoreDir),
		GeoUpdatedAt:        e.state.GeoUpdatedAt,
		GeoDegraded:         e.geoDegraded,
		ActiveMixedPort:     e.activeMixedPort,
		ActiveUplink:        e.activeUplink,
		TunEnabled:          e.activeTunEnabled,
		ClientUpdateVer:     e.clientUpdateVer,
		ClientUpdateNotes:   e.clientUpdateNotes,
		ClientUpdateURL:     e.clientUpdateURL,
		ClientUpdateState:   e.clientUpdateState,
		ClientUpdatePercent: e.clientUpdatePct,
		ClientUpdateError:   e.clientUpdateErr,
		Prefs:               e.state.Prefs,
	}
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func boolPtrEqual(a, b *bool) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func prefsNetworkEqual(a, b LocalPreferences) bool {
	return a.Mode == b.Mode &&
		a.SelectedNode == b.SelectedNode &&
		a.MixedPort == b.MixedPort &&
		a.AllowLan == b.AllowLan &&
		boolPtrEqual(a.TunEnable, b.TunEnable) &&
		a.TunStack == b.TunStack &&
		a.TunMTU == b.TunMTU &&
		a.DNSMode == b.DNSMode &&
		a.DisableQUIC == b.DisableQUIC &&
		a.CustomYAMLOverride == b.CustomYAMLOverride &&
		stringSlicesEqual(a.ProxyDomains, b.ProxyDomains) &&
		stringSlicesEqual(a.DirectDomains, b.DirectDomains) &&
		stringSlicesEqual(a.RealIPDomains, b.RealIPDomains) &&
		stringSlicesEqual(a.BypassCIDRs, b.BypassCIDRs) &&
		stringSlicesEqual(a.DirectProcesses, b.DirectProcesses)
}
