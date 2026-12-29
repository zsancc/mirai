package clientcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/zsancc/mirai/client/internal/configmerge"
)

// CoreProcess 管理受控的 Mihomo 子进程与 REST/WebSocket 控制通道。
type CoreProcess struct {
	cmd             *exec.Cmd
	logFile         *os.File
	pidFile         string
	ctrlPort        int
	ctrlSecret      string
	httpClient      *http.Client
	exitedCh        chan struct{}
	stopOnce        sync.Once
	leaseMu         sync.Mutex
	stopped         bool
	forwardingLease *ForwardingLease
}

func (c *CoreProcess) AttachForwardingLease(lease *ForwardingLease) {
	c.leaseMu.Lock()
	if c.stopped {
		c.leaseMu.Unlock()
		if lease != nil {
			_ = lease.Release()
		}
		return
	}
	c.forwardingLease = lease
	c.leaseMu.Unlock()
}

func (c *CoreProcess) SwapForwardingLease(newLease *ForwardingLease) error {
	c.leaseMu.Lock()
	old := c.forwardingLease
	if c.stopped {
		c.forwardingLease = nil
		c.leaseMu.Unlock()
		var firstErr error
		if old != nil {
			firstErr = old.Release()
		}
		if newLease != nil {
			if err := newLease.Release(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		return firstErr
	}
	c.forwardingLease = newLease
	c.leaseMu.Unlock()
	if old != nil {
		return old.Release()
	}
	return nil
}

func CheckTCPPortAvailable(bindHost string, port int) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("无效端口号 %d", port)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", bindHost, port))
	if err != nil {
		return err
	}
	_ = ln.Close()
	return nil
}

func PickFreeLocalPort(preferred ...int) (int, error) {
	for _, p := range preferred {
		if p > 0 {
			ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
			if err == nil {
				_ = ln.Close()
				return p, nil
			}
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

// StartMihomoProcess 优先检查外部覆盖核心文件，若未部署外部核心且支持自举则返回清晰提示。
func StartMihomoProcess(exePath, workDir, configPath, logPath string, ctrlPort int, ctrlSecret string, tunDevice string) (*CoreProcess, error) {
	if _, err := os.Stat(exePath); err != nil {
		return nil, fmt.Errorf("未找到 Mihomo 内核可执行文件 (%s)", exePath)
	}
	cmd := exec.Command(exePath, "-d", workDir, "-f", configPath)
	hideSubprocessWindow(cmd)
	return StartCoreCommand(cmd, logPath, ctrlPort, ctrlSecret, tunDevice)
}

// StartSelfEmbeddedMihomo 使用当前客户端自身的 `--mihomo` 模式拉起内置 Mihomo + Mirai 内核子进程；
// 若用户在 dataDir/core/mihomo[.exe] 放置了自定义内核文件，则优先使用自定义内核。
func StartSelfEmbeddedMihomo(paths Paths, selfExe string) func(exePath, workDir, configPath, logPath string, ctrlPort int, ctrlSecret string, tunDevice string) (*CoreProcess, error) {
	return func(exePath, workDir, configPath, logPath string, ctrlPort int, ctrlSecret string, tunDevice string) (*CoreProcess, error) {
		var cmd *exec.Cmd
		if exePath != "" {
			if st, err := os.Stat(exePath); err == nil && !st.IsDir() {
				cmd = exec.Command(exePath, "-d", workDir, "-f", configPath)
			}
		}
		if cmd == nil {
			exe := selfExe
			if exe == "" {
				var err error
				exe, err = CurrentExecutablePath()
				if err != nil {
					return nil, fmt.Errorf("定位当前客户端路径失败: %w", err)
				}
			}
			cmd = exec.Command(exe, "--mihomo", "-d", workDir, "-f", configPath)
		}
		hideSubprocessWindow(cmd)
		proc, err := StartCoreCommand(cmd, logPath, ctrlPort, ctrlSecret, tunDevice)
		if err != nil {
			return nil, err
		}
		if paths.CorePIDFile != "" && cmd.Process != nil {
			proc.pidFile = paths.CorePIDFile
			_ = os.WriteFile(paths.CorePIDFile, []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)
		}
		return proc, nil
	}
}

// StartCoreCommand 统一启动受控 Mihomo 子进程。
func StartCoreCommand(cmd *exec.Cmd, logPath string, ctrlPort int, ctrlSecret string, tunDevice string) (*CoreProcess, error) {
	openFlags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	var startOffset int64
	if st, err := os.Stat(logPath); err == nil {
		if st.Size() > 4<<20 {
			openFlags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		} else {
			startOffset = st.Size()
		}
	}
	lf, err := os.OpenFile(logPath, openFlags, 0o600)
	if err != nil {
		return nil, fmt.Errorf("打开内核日志失败: %w", err)
	}

	cmd.Stdout = lf
	cmd.Stderr = lf

	if err := cmd.Start(); err != nil {
		_ = lf.Close()
		return nil, fmt.Errorf("启动 Mihomo 内核进程失败: %w", err)
	}

	cp := &CoreProcess{
		cmd:        cmd,
		logFile:    lf,
		ctrlPort:   ctrlPort,
		ctrlSecret: ctrlSecret,
		httpClient: &http.Client{
			Transport: &http.Transport{Proxy: nil},
			Timeout:   6 * time.Second,
		},
		exitedCh: make(chan struct{}),
	}

	go func() {
		_ = cmd.Wait()
		_ = lf.Close()
		close(cp.exitedCh)
	}()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-cp.exitedCh:
			detail := readRecentCrashReason(logPath, startOffset)
			if detail != "" {
				return nil, fmt.Errorf("Mihomo 内核启动失败: %s", detail)
			}
			return nil, errors.New("Mihomo 内核启动后立即退出（请检查是否具备管理员/TUN 权限，或查看运行日志）")
		default:
		}
		if _, err := cp.Version(); err == nil {
			if strings.TrimSpace(tunDevice) != "" {
				if tunErr := WaitTunInterfaceReady(tunDevice, 15*time.Second, cp.exitedCh); tunErr != nil {
					detail := readRecentCrashReason(logPath, startOffset)
					cp.Stop()
					if detail != "" {
						return nil, fmt.Errorf("%v（内核日志: %s）", tunErr, detail)
					}
					return nil, tunErr
				}
			}
			return cp, nil
		}
		time.Sleep(120 * time.Millisecond)
	}
	cp.Stop()
	return nil, errors.New("等待 Mihomo 控制接口就绪超时")
}

func readRecentCrashReason(logPath string, offset int64) string {
	f, err := os.Open(logPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	if offset > 0 {
		_, _ = f.Seek(offset, io.SeekStart)
	}
	raw, err := io.ReadAll(io.LimitReader(f, 32*1024))
	if err != nil || len(raw) == 0 {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		if strings.Contains(low, "level=fatal") || strings.Contains(low, "level=error") || strings.Contains(low, "error") || strings.Contains(low, "panic") {
			if idx := strings.Index(line, "msg="); idx >= 0 {
				return strings.Trim(line[idx+4:], `" `)
			}
			return line
		}
	}
	return strings.TrimSpace(lines[len(lines)-1])
}

func (c *CoreProcess) Alive() bool {
	select {
	case <-c.exitedCh:
		return false
	default:
		return true
	}
}

func (c *CoreProcess) Exited() <-chan struct{} {
	return c.exitedCh
}

func (c *CoreProcess) Stop() {
	c.stopOnce.Do(func() {
		if c.cmd != nil && c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
			select {
			case <-c.exitedCh:
			case <-time.After(3 * time.Second):
			}
		}
		if c.pidFile != "" {
			_ = os.Remove(c.pidFile)
		}
		c.leaseMu.Lock()
		c.stopped = true
		lease := c.forwardingLease
		c.forwardingLease = nil
		c.leaseMu.Unlock()
		if lease != nil {
			_ = lease.Release()
		}
	})
}

func (c *CoreProcess) ctrlReq(ctx context.Context, method, path string, body any, out any) error {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, fmt.Sprintf("http://127.0.0.1:%d%s", c.ctrlPort, path), r)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.ctrlSecret != "" {
		req.Header.Set("Authorization", "Bearer "+c.ctrlSecret)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("内核接口返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (c *CoreProcess) Version() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var res struct {
		Version string `json:"version"`
	}
	if err := c.ctrlReq(ctx, http.MethodGet, "/version", nil, &res); err != nil {
		return "", err
	}
	return res.Version, nil
}

func (c *CoreProcess) SelectNode(nodeName string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	path := "/proxies/" + url.PathEscape(configmerge.ProxyGroupName)
	if err := c.ctrlReq(ctx, http.MethodPut, path, map[string]string{"name": nodeName}, nil); err != nil {
		return err
	}
	_ = c.CloseProxyConnections()
	return nil
}

func (c *CoreProcess) CurrentSelectedAndList() (string, []string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var resp struct {
		Proxies map[string]struct {
			Now string   `json:"now"`
			All []string `json:"all"`
		} `json:"proxies"`
	}
	if err := c.ctrlReq(ctx, http.MethodGet, "/proxies", nil, &resp); err != nil {
		return "", nil, err
	}
	grp, ok := resp.Proxies[configmerge.ProxyGroupName]
	if !ok {
		return "", nil, errors.New("内核中未找到 PROXY 选择组")
	}
	return grp.Now, grp.All, nil
}

func (c *CoreProcess) ReloadConfig(configPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return c.ctrlReq(ctx, http.MethodPut, "/configs?force=true", map[string]string{"path": configPath}, nil)
}

func (c *CoreProcess) CloseProxyConnections() error {
	return c.closeConnectionsByFilter(func(chains []string, _ string) bool {
		for _, ch := range chains {
			if ch == configmerge.ProxyGroupName {
				return true
			}
		}
		return false
	})
}

func (c *CoreProcess) ClosePublicConnections() error {
	return c.closeConnectionsByFilter(func(_ []string, dstIP string) bool {
		if ip := net.ParseIP(strings.TrimSpace(dstIP)); ip != nil {
			if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
				return false
			}
		}
		return true
	})
}

func (c *CoreProcess) closeConnectionsByFilter(match func(chains []string, dstIP string) bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var resp struct {
		Connections []struct {
			ID       string   `json:"id"`
			Chains   []string `json:"chains"`
			Metadata struct {
				DestinationIP string `json:"destinationIP"`
			} `json:"metadata"`
		} `json:"connections"`
	}
	if err := c.ctrlReq(ctx, http.MethodGet, "/connections", nil, &resp); err != nil {
		return err
	}
	for _, conn := range resp.Connections {
		if match(conn.Chains, conn.Metadata.DestinationIP) {
			_ = c.ctrlReq(ctx, http.MethodDelete, "/connections/"+url.PathEscape(conn.ID), nil, nil)
		}
	}
	return nil
}

func (c *CoreProcess) TestNodeDelay(ctx context.Context, nodeName string) (int64, error) {
	var out struct {
		Delay int64 `json:"delay"`
	}
	q := url.Values{}
	q.Set("url", "https://www.gstatic.com/generate_204")
	q.Set("timeout", "4000")
	path := fmt.Sprintf("/proxies/%s/delay?%s", url.PathEscape(nodeName), q.Encode())
	if err := c.ctrlReq(ctx, http.MethodGet, path, nil, &out); err != nil {
		return 0, err
	}
	return out.Delay, nil
}

// --- 纯本地实时流量与单节点累计流量统计（直连 Mihomo /connections WebSocket） ---

type persistedUsageTotals struct {
	UpTotal   int64               `json:"upTotal"`
	DownTotal int64               `json:"downTotal"`
	Nodes     map[string][2]int64 `json:"nodes"`
}

type TrafficTracker struct {
	upTotal   atomic.Int64
	downTotal atomic.Int64
	upRate    atomic.Int64
	downRate  atomic.Int64

	mu              sync.Mutex
	totalsFile      string
	nodeTotals      map[string][2]int64
	totalsDirty     bool
	lastTotalsSaved time.Time
}

func NewTrafficTracker(totalsFile string) *TrafficTracker {
	tt := &TrafficTracker{
		totalsFile: totalsFile,
		nodeTotals: make(map[string][2]int64),
	}
	if totalsFile != "" {
		if raw, err := os.ReadFile(totalsFile); err == nil && len(raw) > 0 {
			var pt persistedUsageTotals
			if json.Unmarshal(raw, &pt) == nil {
				if pt.UpTotal > 0 {
					tt.upTotal.Store(pt.UpTotal)
				}
				if pt.DownTotal > 0 {
					tt.downTotal.Store(pt.DownTotal)
				}
				for k, pair := range pt.Nodes {
					if strings.TrimSpace(k) != "" && (pair[0] > 0 || pair[1] > 0) {
						tt.nodeTotals[k] = pair
					}
				}
			}
		}
	}
	return tt
}

func (t *TrafficTracker) TotalsAndRates() (up, down, upPerSec, downPerSec int64) {
	return t.upTotal.Load(), t.downTotal.Load(), t.upRate.Load(), t.downRate.Load()
}

func (t *TrafficTracker) NodeTotalsSnapshot() map[string][2]int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string][2]int64, len(t.nodeTotals))
	for k, v := range t.nodeTotals {
		out[k] = v
	}
	return out
}

func (t *TrafficTracker) ClearRates() {
	t.upRate.Store(0)
	t.downRate.Store(0)
}

func (t *TrafficTracker) FlushTotals() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.totalsDirty {
		t.persistTotalsWithGlobalsLocked(t.upTotal.Load(), t.downTotal.Load())
	}
}

func (t *TrafficTracker) ResetDisplayTotals() {
	t.upTotal.Store(0)
	t.downTotal.Store(0)
	t.mu.Lock()
	t.nodeTotals = make(map[string][2]int64)
	t.totalsDirty = false
	if t.totalsFile != "" {
		_ = os.Remove(t.totalsFile)
	}
	t.mu.Unlock()
}

func (t *TrafficTracker) addDelta(proxyUp, proxyDown int64, nodeNameDeltas map[string][2]int64) {
	if proxyUp == 0 && proxyDown == 0 && len(nodeNameDeltas) == 0 {
		return
	}
	newUp := t.upTotal.Add(proxyUp)
	newDown := t.downTotal.Add(proxyDown)

	t.mu.Lock()
	defer t.mu.Unlock()

	for name, pair := range nodeNameDeltas {
		if name == "" || (pair[0] <= 0 && pair[1] <= 0) {
			continue
		}
		cur := t.nodeTotals[name]
		t.nodeTotals[name] = [2]int64{cur[0] + pair[0], cur[1] + pair[1]}
		t.totalsDirty = true
	}
	if proxyUp > 0 || proxyDown > 0 {
		t.totalsDirty = true
	}
	if t.totalsDirty && (t.lastTotalsSaved.IsZero() || time.Since(t.lastTotalsSaved) >= 2*time.Second) {
		t.persistTotalsWithGlobalsLocked(newUp, newDown)
	}
}

func (t *TrafficTracker) persistTotalsWithGlobalsLocked(upTot, downTot int64) {
	if t.totalsFile == "" {
		t.totalsDirty = false
		return
	}
	snap := persistedUsageTotals{
		UpTotal:   upTot,
		DownTotal: downTot,
		Nodes:     t.nodeTotals,
	}
	if data, err := json.Marshal(snap); err == nil {
		tmp := t.totalsFile + ".tmp"
		if os.WriteFile(tmp, data, 0o600) == nil {
			_ = os.Rename(tmp, t.totalsFile)
		}
	}
	t.totalsDirty = false
	t.lastTotalsSaved = time.Now()
}

type wsConnSnapshot struct {
	Connections []struct {
		ID       string   `json:"id"`
		Upload   int64    `json:"upload"`
		Download int64    `json:"download"`
		Chains   []string `json:"chains"`
	} `json:"connections"`
}

func WatchCoreConnections(ctx context.Context, ctrlPort int, ctrlSecret string, tracker *TrafficTracker) {
	defer tracker.ClearRates()
	seenFlows := make(map[string][2]int64)
	lastTick := time.Now()

	for {
		if ctx.Err() != nil {
			return
		}
		wsURL := fmt.Sprintf("ws://127.0.0.1:%d/connections?interval=1000", ctrlPort)
		hdr := http.Header{}
		hdr.Set("Authorization", "Bearer "+ctrlSecret)
		dialer := websocket.Dialer{HandshakeTimeout: 4 * time.Second}
		conn, _, err := dialer.DialContext(ctx, wsURL, hdr)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(1500 * time.Millisecond):
				continue
			}
		}

		for {
			if ctx.Err() != nil {
				_ = conn.Close()
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, msg, err := conn.ReadMessage()
			if err != nil {
				_ = conn.Close()
				break
			}
			var snap wsConnSnapshot
			if json.Unmarshal(msg, &snap) != nil {
				continue
			}

			activeIDs := make(map[string]bool, len(snap.Connections))
			var deltaUp, deltaDown int64
			nodeNameDeltas := make(map[string][2]int64)

			for _, c := range snap.Connections {
				activeIDs[c.ID] = true
				prev := seenFlows[c.ID]
				dUp := max(int64(0), c.Upload-prev[0])
				dDown := max(int64(0), c.Download-prev[1])
				seenFlows[c.ID] = [2]int64{c.Upload, c.Download}

				if dUp == 0 && dDown == 0 {
					continue
				}
				isProxy := false
				var matchedLeafName string
				for _, ch := range c.Chains {
					if ch == configmerge.ProxyGroupName {
						isProxy = true
					}
				}
				if isProxy {
					for _, ch := range c.Chains {
						up := strings.ToUpper(strings.TrimSpace(ch))
						if up != "" && up != configmerge.ProxyGroupName && up != "DIRECT" && up != "REJECT" && up != "REJECT-DROP" && up != "GLOBAL" && up != "PASS" {
							matchedLeafName = ch
							break
						}
					}
					if matchedLeafName != "" {
						curN := nodeNameDeltas[matchedLeafName]
						nodeNameDeltas[matchedLeafName] = [2]int64{curN[0] + dUp, curN[1] + dDown}
					}
					deltaUp += dUp
					deltaDown += dDown
				}
			}

			for oldID := range seenFlows {
				if !activeIDs[oldID] {
					delete(seenFlows, oldID)
				}
			}

			now := time.Now()
			elapsed := now.Sub(lastTick).Seconds()
			if elapsed < 0.2 {
				elapsed = 1.0
			}
			lastTick = now
			tracker.upRate.Store(int64(float64(deltaUp) / elapsed))
			tracker.downRate.Store(int64(float64(deltaDown) / elapsed))
			tracker.addDelta(deltaUp, deltaDown, nodeNameDeltas)
		}
	}
}
