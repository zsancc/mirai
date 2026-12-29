package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/zsancc/mirai/client/app/internal/coreembed"
	"github.com/zsancc/mirai/client/internal/clientcore"
	"github.com/zsancc/mirai/client/internal/configmerge"
	"github.com/zsancc/mirai/client/internal/sharelink"
)

type androidDaemon struct {
	engine   *clientcore.Engine
	receiver *tunFDReceiver
	secret   string
	selfExe  string

	launchMu       sync.Mutex
	launchTunFile  *os.File
	shutdownOnce   sync.Once
	shutdownSignal chan struct{}
}

func main() {
	// 模式 1：多合一内嵌 Mihomo + Mirai 子进程模式（Android 10+ nativeLibraryDir 免 W^X 限制）
	coreembed.HandleSubprocessMode(os.Args, func() {
		initAndroidTLSAndEnv()
		installAndroidDefaultResolver()
	})

	// 模式 2：Android 控制面守护进程（复用 100% 无云控 clientcore.Engine）
	initAndroidTLSAndEnv()
	installAndroidDefaultResolver()

	clientcore.ClientPlatform = "android"
	clientcore.ClientArch = runtime.GOARCH

	var (
		dataDir string
		listen  string
		secret  string
		tunSock string
		dnsCSV  string
	)
	flag.StringVar(&dataDir, "data-dir", "", "Android app filesDir/mirai data directory")
	flag.StringVar(&listen, "listen", "127.0.0.1:0", "local RPC listen address")
	flag.StringVar(&secret, "secret", "", "bearer secret for local RPC")
	flag.StringVar(&tunSock, "tun-sock", "", "unix socket path for receiving VpnService TUN fd")
	flag.StringVar(&dnsCSV, "dns", "", "comma-separated initial Android system DNS servers")
	flag.Parse()

	if strings.TrimSpace(dataDir) == "" {
		fmt.Fprintln(os.Stderr, "missing --data-dir")
		os.Exit(2)
	}
	if strings.TrimSpace(dnsCSV) != "" {
		setSystemDNSServers(strings.Split(dnsCSV, ","))
	}
	if strings.TrimSpace(tunSock) == "" {
		tunSock = filepath.Join(dataDir, "tun_fd.sock")
	}
	selfExe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve executable failed: %v\n", err)
		os.Exit(1)
	}
	if realExe, rErr := filepath.EvalSymlinks(selfExe); rErr == nil && realExe != "" {
		selfExe = realExe
	}

	receiver, err := startTunFDReceiver(tunSock)
	if err != nil {
		fmt.Fprintf(os.Stderr, "start tun fd receiver failed: %v\n", err)
		os.Exit(1)
	}
	defer receiver.Close()

	d := &androidDaemon{
		receiver:       receiver,
		secret:         strings.TrimSpace(secret),
		selfExe:        selfExe,
		shutdownSignal: make(chan struct{}),
	}

	d.engine = clientcore.NewEngineWithOptions(dataDir, clientcore.EngineOptions{
		EmbeddedCore:    true,
		DisableAutoConn: true,
		StartCoreFn:     d.startMihomoChild,
	})
	defer d.engine.Close()

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen RPC failed: %v\n", err)
		os.Exit(1)
	}
	defer ln.Close()

	srv := &http.Server{
		Handler:           d.handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	readyPayload, _ := json.Marshal(map[string]string{
		"addr": ln.Addr().String(),
		"sock": tunSock,
	})
	fmt.Printf("READY %s\n", string(readyPayload))

	go func() {
		_ = srv.Serve(ln)
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-sigCh:
	case <-d.shutdownSignal:
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = srv.Shutdown(ctx)
	cancel()
}

func (d *androidDaemon) startMihomoChild(_, workDir, configPath, logPath string, ctrlPort int, ctrlSecret string, _ string) (*clientcore.CoreProcess, error) {
	d.launchMu.Lock()
	tunFile := d.launchTunFile
	d.launchTunFile = nil
	d.launchMu.Unlock()

	cmd := exec.Command(d.selfExe, "--mihomo", "-d", workDir, "-f", configPath)
	if tunFile != nil {
		// ExtraFiles[0] 在子进程中严格映射为 fd 3（与 configmerge 中 tun.file-descriptor: 3 一致）
		cmd.ExtraFiles = []*os.File{tunFile}
	}
	proc, err := clientcore.StartCoreCommand(cmd, logPath, ctrlPort, ctrlSecret, "")
	if tunFile != nil {
		_ = tunFile.Close()
	}
	return proc, err
}

func (d *androidDaemon) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", d.handleStatus)
	mux.HandleFunc("GET /api/nodes", d.handleNodesList)
	mux.HandleFunc("POST /api/nodes/import", d.handleNodesImport)
	mux.HandleFunc("POST /api/nodes/save", d.handleNodesSave)
	mux.HandleFunc("POST /api/nodes/delete", d.handleNodesDelete)
	mux.HandleFunc("GET /api/nodes/export", d.handleNodesExport)
	mux.HandleFunc("POST /api/prepare-connect", d.handlePrepareConnect)
	mux.HandleFunc("POST /api/connect", d.handleConnect)
	mux.HandleFunc("POST /api/disconnect", d.handleDisconnect)
	mux.HandleFunc("POST /api/select-node", d.handleSelectNode)
	mux.HandleFunc("POST /api/mode", d.handleMode)
	mux.HandleFunc("POST /api/delay/one", d.handleDelayOne)
	mux.HandleFunc("POST /api/delay/all", d.handleDelayAll)
	mux.HandleFunc("POST /api/prefs", d.handlePrefs)
	mux.HandleFunc("POST /api/geo/update", d.handleGeoUpdate)
	mux.HandleFunc("POST /api/update/check", d.handleUpdateCheck)
	mux.HandleFunc("POST /api/retry-update", d.handleRetryUpdate)
	mux.HandleFunc("POST /api/reset-stats", d.handleResetStats)
	mux.HandleFunc("POST /api/network-changed", d.handleNetworkChanged)
	mux.HandleFunc("GET /api/logs", d.handleLogs)
	mux.HandleFunc("POST /api/logs/clear", d.handleLogsClear)
	mux.HandleFunc("POST /api/shutdown", d.handleShutdown)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d.secret != "" {
			if r.Header.Get("Authorization") != "Bearer "+d.secret {
				writeRPCError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func writeRPCJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeRPCError(w http.ResponseWriter, status int, msg string) {
	writeRPCJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func decodeRPCBody(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

func (d *androidDaemon) statusPayload() map[string]any {
	snap := d.engine.Snapshot()
	stagedPath := ""
	if st := d.engine.StagedClientUpdate(); st != nil {
		stagedPath = st.FilePath
	}
	return map[string]any{
		"ok":                      true,
		"clientVersion":           clientcore.ClientVersion,
		"effectiveTunMtu":         d.engine.EffectiveTunMTU(),
		"effectiveTunBypassCidrs": d.engine.EffectiveTunBypassCIDRs(),
		"stagedApkPath":           stagedPath,
		"snapshot":                snap,
	}
}

func (d *androidDaemon) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeRPCJSON(w, http.StatusOK, d.statusPayload())
}

func (d *androidDaemon) handleNodesList(w http.ResponseWriter, _ *http.Request) {
	writeRPCJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"nodes": d.engine.ListNodeProfiles(),
	})
}

func (d *androidDaemon) handleNodesImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if err := decodeRPCBody(r, &req); err != nil {
		writeRPCError(w, http.StatusBadRequest, "参数解析失败")
		return
	}
	added, err := d.engine.ImportNodesText(req.Text)
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, err.Error())
		return
	}
	resp := d.statusPayload()
	resp["importedCount"] = len(added)
	writeRPCJSON(w, http.StatusOK, resp)
}

func (d *androidDaemon) handleNodesSave(w http.ResponseWriter, r *http.Request) {
	var node sharelink.NodeProfile
	if err := decodeRPCBody(r, &node); err != nil {
		writeRPCError(w, http.StatusBadRequest, "节点参数无效")
		return
	}
	saved, err := d.engine.AddOrUpdateNode(node)
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, err.Error())
		return
	}
	resp := d.statusPayload()
	resp["node"] = saved
	writeRPCJSON(w, http.StatusOK, resp)
}

func (d *androidDaemon) handleNodesDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := decodeRPCBody(r, &req); err != nil {
		writeRPCError(w, http.StatusBadRequest, "参数无效")
		return
	}
	key := strings.TrimSpace(req.ID)
	if key == "" {
		key = strings.TrimSpace(req.Name)
	}
	if err := d.engine.DeleteNode(key); err != nil {
		writeRPCError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeRPCJSON(w, http.StatusOK, d.statusPayload())
}

func (d *androidDaemon) handleNodesExport(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimSpace(r.URL.Query().Get("id"))
	if key == "" {
		key = strings.TrimSpace(r.URL.Query().Get("name"))
	}
	link, err := d.engine.ExportNodeLink(key)
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeRPCJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"link": link,
	})
}

func (d *androidDaemon) handlePrepareConnect(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := d.engine.EnsureReadyForConnect(ctx); err != nil {
		writeRPCError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeRPCJSON(w, http.StatusOK, d.statusPayload())
}

func (d *androidDaemon) handleConnect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MTU int `json:"mtu"`
	}
	_ = decodeRPCBody(r, &req)
	if req.MTU < 1280 || req.MTU > 1500 {
		req.MTU = d.engine.EffectiveTunMTU()
	}

	tunFile := d.receiver.takePendingFile()
	if tunFile == nil {
		writeRPCError(w, http.StatusBadRequest, "未接收到系统 VpnService TUN 句柄，请重新点击连接")
		return
	}

	d.launchMu.Lock()
	if d.launchTunFile != nil {
		_ = d.launchTunFile.Close()
	}
	d.launchTunFile = tunFile
	d.launchMu.Unlock()

	defer func() {
		d.launchMu.Lock()
		if d.launchTunFile != nil {
			_ = d.launchTunFile.Close()
			d.launchTunFile = nil
		}
		d.launchMu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	if err := d.engine.ConnectWithTunFD(ctx, 3, req.MTU); err != nil {
		writeRPCError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeRPCJSON(w, http.StatusOK, d.statusPayload())
}

func (d *androidDaemon) handleDisconnect(w http.ResponseWriter, _ *http.Request) {
	_ = d.engine.Disconnect()
	writeRPCJSON(w, http.StatusOK, d.statusPayload())
}

func (d *androidDaemon) handleSelectNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeRPCBody(r, &req); err != nil {
		writeRPCError(w, http.StatusBadRequest, "参数错误")
		return
	}
	if err := d.engine.SelectNode(req.Name); err != nil {
		writeRPCError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeRPCJSON(w, http.StatusOK, d.statusPayload())
}

func (d *androidDaemon) handleMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"`
	}
	if err := decodeRPCBody(r, &req); err != nil {
		writeRPCError(w, http.StatusBadRequest, "参数错误")
		return
	}
	if err := d.engine.SetMode(req.Mode); err != nil {
		writeRPCError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeRPCJSON(w, http.StatusOK, d.statusPayload())
}

func (d *androidDaemon) handleDelayOne(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeRPCBody(r, &req); err != nil {
		writeRPCError(w, http.StatusBadRequest, "参数错误")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	ms, err := d.engine.TestNodeDelay(ctx, req.Name)
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, err.Error())
		return
	}
	resp := d.statusPayload()
	resp["delayMs"] = ms
	writeRPCJSON(w, http.StatusOK, resp)
}

func (d *androidDaemon) handleDelayAll(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	d.engine.TestAllDelays(ctx)
	writeRPCJSON(w, http.StatusOK, d.statusPayload())
}

func (d *androidDaemon) handlePrefs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Prefs clientcore.LocalPreferences `json:"prefs"`
	}
	if err := decodeRPCBody(r, &req); err != nil {
		writeRPCError(w, http.StatusBadRequest, "参数解析失败")
		return
	}
	if len(req.Prefs.BypassCIDRs) > 0 {
		cleanedCIDRs, err := configmerge.ValidateBypassCIDRs(req.Prefs.BypassCIDRs)
		if err != nil {
			writeRPCError(w, http.StatusBadRequest, err.Error())
			return
		}
		req.Prefs.BypassCIDRs = cleanedCIDRs
	}
	req.Prefs.BypassApps = cleanPackageNames(req.Prefs.BypassApps)

	before := d.engine.Snapshot()
	oldMTU := before.Prefs.TunMTU
	oldBypassCIDRs := d.engine.EffectiveTunBypassCIDRs()
	oldBypassApps := cleanPackageNames(before.Prefs.BypassApps)
	if err := d.engine.SavePreferences(req.Prefs); err != nil {
		writeRPCError(w, http.StatusBadRequest, err.Error())
		return
	}
	after := d.engine.Snapshot()
	newBypassCIDRs := d.engine.EffectiveTunBypassCIDRs()
	newBypassApps := cleanPackageNames(after.Prefs.BypassApps)
	resp := d.statusPayload()
	resp["needsVpnRestart"] = after.Connected && (oldMTU != after.Prefs.TunMTU ||
		!stringSlicesEqual(oldBypassCIDRs, newBypassCIDRs) ||
		!stringSlicesEqual(oldBypassApps, newBypassApps))
	writeRPCJSON(w, http.StatusOK, resp)
}

func (d *androidDaemon) handleGeoUpdate(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()
	if err := d.engine.UpdateGeoRules(ctx); err != nil {
		writeRPCError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRPCJSON(w, http.StatusOK, d.statusPayload())
}

func (d *androidDaemon) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if _, err := d.engine.CheckForUpdates(ctx, false); err != nil {
		writeRPCError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRPCJSON(w, http.StatusOK, d.statusPayload())
}

func (d *androidDaemon) handleRetryUpdate(w http.ResponseWriter, _ *http.Request) {
	d.engine.RetryClientUpdate()
	writeRPCJSON(w, http.StatusOK, d.statusPayload())
}

func (d *androidDaemon) handleResetStats(w http.ResponseWriter, _ *http.Request) {
	d.engine.ResetLocalUsageStats()
	writeRPCJSON(w, http.StatusOK, d.statusPayload())
}

func (d *androidDaemon) handleNetworkChanged(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DNSServers []string `json:"dnsServers"`
	}
	_ = decodeRPCBody(r, &req)
	if len(req.DNSServers) > 0 {
		setSystemDNSServers(req.DNSServers)
	}
	d.engine.HandleNetworkChanged()
	writeRPCJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (d *androidDaemon) handleLogs(w http.ResponseWriter, r *http.Request) {
	level := strings.TrimSpace(r.URL.Query().Get("level"))
	keyword := strings.TrimSpace(r.URL.Query().Get("q"))
	maxBytes := clientcore.DefaultLogTailBytes
	if rawMax := strings.TrimSpace(r.URL.Query().Get("maxBytes")); rawMax != "" {
		if v, err := strconv.ParseInt(rawMax, 10, 64); err == nil && v > 0 && v <= 2<<20 {
			maxBytes = v
		}
	}
	snap, err := d.engine.ReadCoreLog(maxBytes, level, keyword)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		writeRPCError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeRPCJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"totalBytes": snap.TotalBytes,
		"truncated":  snap.Truncated,
		"totalLines": snap.TotalLines,
		"matchLines": snap.MatchLines,
		"content":    snap.Content,
	})
}

func (d *androidDaemon) handleLogsClear(w http.ResponseWriter, _ *http.Request) {
	if err := d.engine.ClearCoreLog(); err != nil {
		writeRPCError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeRPCJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (d *androidDaemon) handleShutdown(w http.ResponseWriter, _ *http.Request) {
	writeRPCJSON(w, http.StatusOK, map[string]any{"ok": true})
	d.shutdownOnce.Do(func() {
		close(d.shutdownSignal)
	})
}

func cleanPackageNames(items []string) []string {
	var out []string
	seen := make(map[string]bool, len(items))
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" || strings.HasPrefix(s, "#") || strings.ContainsAny(s, " \t\r\n,;") {
			continue
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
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
