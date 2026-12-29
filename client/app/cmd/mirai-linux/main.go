package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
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
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zsancc/mirai/client/app/internal/coreembed"
	"github.com/zsancc/mirai/client/internal/clientcore"
	"github.com/zsancc/mirai/client/internal/configmerge"
	"github.com/zsancc/mirai/client/internal/sharelink"
)

//go:embed ui.html
var embeddedUIHTML string

type linuxApp struct {
	engine *clientcore.Engine
	token  string
	webURL string
	hasCap bool
}

func main() {
	// 1. 内置 Mihomo + Mirai 子进程自举模式
	if coreembed.HandleSubprocessMode(os.Args, nil) {
		return
	}

	var (
		showVer     bool
		showVerS    bool
		dataDir     string
		webAddr     string
		headless    bool
		autoConnect bool
		importArg   string
		noTun       bool
	)
	flag.BoolVar(&showVer, "version", false, "输出版本号并退出")
	flag.BoolVar(&showVerS, "v", false, "输出版本号并退出（-version 简写）")
	flag.StringVar(&dataDir, "data-dir", "", "本地配置与数据目录（默认 ~/.config/mirai）")
	flag.StringVar(&webAddr, "web", "127.0.0.1:17899", "本地 Web 控制台监听地址")
	flag.BoolVar(&headless, "headless", false, "无头后台模式（不自动打开浏览器）")
	flag.BoolVar(&autoConnect, "connect", false, "启动后自动连接当前已选节点")
	flag.StringVar(&importArg, "import", "", "导入 mirai:// 链接或节点配置文件路径后退出")
	flag.BoolVar(&noTun, "no-tun", false, "强制仅使用本地混合代理端口而不创建 TUN 网卡")
	flag.Parse()

	if showVer || showVerS {
		fmt.Printf("mirai-desktop-linux %s (%s/%s)\n", clientcore.ClientVersion, runtime.GOOS, runtime.GOARCH)
		return
	}

	go clientcore.CleanupOldExecutable()

	paths := clientcore.ResolvePaths(dataDir)
	selfExe, _ := clientcore.CurrentExecutablePath()
	eng := clientcore.NewEngineWithOptions(dataDir, clientcore.EngineOptions{
		EmbeddedCore:    true,
		DisableAutoConn: !autoConnect,
		StartCoreFn:     clientcore.StartSelfEmbeddedMihomo(paths, selfExe),
	})
	defer eng.Close()

	// CLI 快捷导入模式
	if strings.TrimSpace(importArg) != "" {
		raw := strings.TrimSpace(importArg)
		if data, err := os.ReadFile(raw); err == nil {
			raw = string(data)
		}
		added, err := eng.ImportNodesText(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "导入失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("已成功导入 %d 个节点（数据目录: %s）\n", len(added), eng.Paths().RootDir)
		for _, n := range added {
			fmt.Printf("  - %s (%s)\n", n.Name, n.EndpointSummary())
		}
		return
	}

	// 检测 Linux 是否具备 TUN 权限（root 或 CAP_NET_ADMIN）；无特权时首次默认关闭 TUN 仅启用混合代理端口，避免报错
	hasCap := hasLinuxTunPrivilege()
	snap := eng.Snapshot()
	if noTun || (!hasCap && snap.Prefs.TunEnable == nil) {
		tunOff := false
		prefs := snap.Prefs
		prefs.TunEnable = &tunOff
		_ = eng.SavePreferences(prefs)
	}

	if autoConnect && len(eng.ListNodeProfiles()) > 0 {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			if err := eng.Connect(ctx); err != nil {
				fmt.Fprintf(os.Stderr, "自动连接失败: %v\n", err)
			}
		}()
	}

	ln, err := net.Listen("tcp", webAddr)
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Fprintf(os.Stderr, "监听控制台端口失败: %v\n", err)
			os.Exit(1)
		}
	}
	defer ln.Close()

	tokBytes := make([]byte, 16)
	_, _ = rand.Read(tokBytes)
	token := hex.EncodeToString(tokBytes)
	webURL := fmt.Sprintf("http://%s/?token=%s", ln.Addr().String(), token)

	app := &linuxApp{
		engine: eng,
		token:  token,
		webURL: webURL,
		hasCap: hasCap,
	}

	srv := &http.Server{
		Handler:           app.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	fmt.Printf("Mirai Linux 客户端 v%s 已启动\n", clientcore.ClientVersion)
	fmt.Printf("控制台地址: %s\n", webURL)
	fmt.Printf("数据目录  : %s\n", eng.Paths().RootDir)
	if !hasCap {
		fmt.Printf("提示      : 当前为普通用户权限，默认使用本地混合代理端口 (127.0.0.1:%d)；如需全局 TUN 请使用 sudo 运行或授予 CAP_NET_ADMIN。\n", eng.Snapshot().Prefs.MixedPort)
	}

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "Web 控制台异常退出: %v\n", err)
		}
	}()

	if !headless && (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "") {
		go openBrowser(webURL)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	fmt.Println("\n正在关闭 Mirai 客户端...")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = srv.Shutdown(ctx)
	cancel()
}

func hasLinuxTunPrivilege() bool {
	if os.Geteuid() == 0 {
		return true
	}
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			hexVal := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			if v, err := strconv.ParseUint(hexVal, 16, 64); err == nil {
				// CAP_NET_ADMIN = bit 12
				return (v & (1 << 12)) != 0
			}
		}
	}
	return false
}

func openBrowser(targetURL string) {
	time.Sleep(200 * time.Millisecond)
	for _, bin := range []string{"xdg-open", "sensible-browser", "firefox", "chromium", "google-chrome"} {
		if path, err := exec.LookPath(bin); err == nil {
			cmd := exec.Command(path, targetURL)
			_ = cmd.Start()
			return
		}
	}
}

func (a *linuxApp) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, embeddedUIHTML)
	})

	api := http.NewServeMux()
	api.HandleFunc("GET /api/status", a.handleStatus)
	api.HandleFunc("POST /api/toggle", a.handleToggle)
	api.HandleFunc("POST /api/mode", a.handleMode)
	api.HandleFunc("POST /api/select", a.handleSelect)
	api.HandleFunc("POST /api/delay/one", a.handleDelayOne)
	api.HandleFunc("POST /api/delay/all", a.handleDelayAll)
	api.HandleFunc("GET /api/nodes", a.handleNodesList)
	api.HandleFunc("POST /api/nodes/import", a.handleNodesImport)
	api.HandleFunc("POST /api/nodes/save", a.handleNodeSave)
	api.HandleFunc("POST /api/nodes/delete", a.handleNodeDelete)
	api.HandleFunc("GET /api/nodes/export", a.handleNodeExport)
	api.HandleFunc("POST /api/prefs", a.handleSavePrefs)
	api.HandleFunc("POST /api/geo/update", a.handleUpdateGeo)
	api.HandleFunc("POST /api/update/check", a.handleCheckUpdate)
	api.HandleFunc("POST /api/update/apply", a.handleApplyUpdate)
	api.HandleFunc("POST /api/stats/reset", a.handleResetStats)
	api.HandleFunc("GET /api/logs", a.handleLogs)
	api.HandleFunc("POST /api/logs/clear", a.handleLogsClear)

	mux.Handle("/api/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimSpace(r.Header.Get("X-Mirai-Token"))
		if tok == "" {
			tok = strings.TrimSpace(r.URL.Query().Get("token"))
		}
		if tok != a.token {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
			return
		}
		api.ServeHTTP(w, r)
	}))
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeJSON(r *http.Request, dst any) error {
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

func (a *linuxApp) payload() map[string]any {
	return map[string]any{
		"ok":            true,
		"clientVersion": clientcore.ClientVersion,
		"dataDir":       a.engine.Paths().RootDir,
		"hasTunPriv":    a.hasCap,
		"snapshot":      a.engine.Snapshot(),
		"profiles":      a.engine.ListNodeProfiles(),
	}
}

func (a *linuxApp) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.payload())
}

func (a *linuxApp) handleToggle(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	if err := a.engine.Toggle(ctx); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error(), "snapshot": a.engine.Snapshot()})
		return
	}
	writeJSON(w, http.StatusOK, a.payload())
}

func (a *linuxApp) handleMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"`
	}
	_ = decodeJSON(r, &req)
	if err := a.engine.SetMode(req.Mode); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, a.payload())
}

func (a *linuxApp) handleSelect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	_ = decodeJSON(r, &req)
	if err := a.engine.SelectNode(req.Name); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, a.payload())
}

func (a *linuxApp) handleDelayOne(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	_ = decodeJSON(r, &req)
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	ms, err := a.engine.TestNodeDelay(ctx, req.Name)
	resp := a.payload()
	resp["delayMs"] = ms
	if err != nil {
		resp["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *linuxApp) handleDelayAll(w http.ResponseWriter, r *http.Request) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		a.engine.TestAllDelays(ctx)
	}()
	writeJSON(w, http.StatusOK, a.payload())
}

func (a *linuxApp) handleNodesList(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "profiles": a.engine.ListNodeProfiles()})
}

func (a *linuxApp) handleNodesImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式无效"})
		return
	}
	added, err := a.engine.ImportNodesText(req.Text)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	resp := a.payload()
	resp["addedCount"] = len(added)
	writeJSON(w, http.StatusOK, resp)
}

func (a *linuxApp) handleNodeSave(w http.ResponseWriter, r *http.Request) {
	var node sharelink.NodeProfile
	if err := decodeJSON(r, &node); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求参数无效"})
		return
	}
	saved, err := a.engine.AddOrUpdateNode(node)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	resp := a.payload()
	resp["node"] = saved
	writeJSON(w, http.StatusOK, resp)
}

func (a *linuxApp) handleNodeDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	_ = decodeJSON(r, &req)
	if err := a.engine.DeleteNode(req.ID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, a.payload())
}

func (a *linuxApp) handleNodeExport(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	link, err := a.engine.ExportNodeLink(id)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "link": link})
}

func (a *linuxApp) handleSavePrefs(w http.ResponseWriter, r *http.Request) {
	var prefs clientcore.LocalPreferences
	if err := decodeJSON(r, &prefs); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "参数解析失败"})
		return
	}
	if len(prefs.BypassCIDRs) > 0 {
		cleaned, err := configmerge.ValidateBypassCIDRs(prefs.BypassCIDRs)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		prefs.BypassCIDRs = cleaned
	}
	prefs.DirectProcesses = configmerge.CleanProcessNames(prefs.DirectProcesses)
	if err := a.engine.SavePreferences(prefs); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, a.payload())
}

func (a *linuxApp) handleUpdateGeo(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	if err := a.engine.UpdateGeoRules(ctx); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, a.payload())
}

func (a *linuxApp) handleCheckUpdate(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	rel, err := a.engine.CheckForUpdates(ctx, false)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	resp := a.payload()
	if rel != nil {
		resp["latestTag"] = rel.TagName
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *linuxApp) handleApplyUpdate(w http.ResponseWriter, _ *http.Request) {
	staged := a.engine.StagedClientUpdate()
	if staged == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "尚未下载就绪的新版本"})
		return
	}
	a.engine.MarkClientUpdateApplying()
	wasConn := a.engine.PrepareForClientUpdate()
	res, err := clientcore.ApplyStagedClientUpdateToTarget(a.engine.Paths(), staged, "")
	if err != nil {
		a.engine.SetClientUpdateError(err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "newPath": res.NewExePath, "version": res.Version})
	go func() {
		time.Sleep(300 * time.Millisecond)
		args := []string{}
		if wasConn {
			args = append(args, "--connect")
		}
		_ = clientcore.LaunchUpdatedExecutable(res.NewExePath, args...)
		os.Exit(0)
	}()
}

func (a *linuxApp) handleResetStats(w http.ResponseWriter, _ *http.Request) {
	a.engine.ResetLocalUsageStats()
	writeJSON(w, http.StatusOK, a.payload())
}

func (a *linuxApp) handleLogs(w http.ResponseWriter, r *http.Request) {
	level := r.URL.Query().Get("level")
	q := r.URL.Query().Get("q")
	snap, err := a.engine.ReadCoreLog(clientcore.DefaultLogTailBytes, level, q)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"content":    snap.Content,
		"totalLines": snap.TotalLines,
		"matchLines": snap.MatchLines,
	})
}

func (a *linuxApp) handleLogsClear(w http.ResponseWriter, _ *http.Request) {
	_ = a.engine.ClearCoreLog()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
