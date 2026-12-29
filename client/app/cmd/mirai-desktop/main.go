//go:build windows

package main

import (
	"context"
	"fmt"
	"math"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/zsancc/mirai/client/app/internal/coreembed"
	"github.com/zsancc/mirai/client/internal/clientcore"
	"golang.org/x/sys/windows"
)

const (
	menuTrayShow       = 3001
	menuTrayToggle     = 3002
	menuTrayModeRule   = 3003
	menuTrayModeGlobal = 3004
	menuTrayAddNode    = 3005
	menuTraySettings   = 3006
	menuTrayQuit       = 3007
	menuTrayLogs       = 3008
	menuTrayNodeBase   = 3100

	menuNodeSelect = 3301
	menuNodeTest   = 3302
	menuNodeEdit   = 3303
	menuNodeCopy   = 3304
	menuNodeDelete = 3305

	timerTrayRetry = 9001
)

type hitZone struct {
	id   string
	arg  string
	rect RECT
}

var (
	globalEngine *clientcore.Engine
	mainHwnd     uintptr
	mainClassReg bool

	snapMu     sync.Mutex
	latestSnap clientcore.StatusSnapshot

	fontHeroBig    uintptr
	fontBrand      uintptr
	fontMetric     uintptr
	fontSecH2      uintptr
	fontNode       uintptr
	fontNodeSel    uintptr
	fontBold       uintptr
	fontBody       uintptr
	fontSmall      uintptr
	fontTiny       uintptr
	mainFontDPI    uint32
	pendingMainDPI uint32

	brushCanvas     uintptr
	brushInputIdle  uintptr
	brushInputFocus uintptr

	hitZones          []hitZone
	scrollY           int32
	hoverZone         string
	ctxMenuNodeName   string
	trayIcon          NOTIFYICONDATAW
	trayIcons         [4]uintptr
	trayRegistered    bool
	trayRetryActive   bool
	currentTrayState  trayVisualState = -1
	lastTrayTip       string
	msgTaskbarCreated uint32
	quitting          atomic.Bool
	instanceMutexMu   sync.Mutex
	instanceMutex     windows.Handle
)

func escapeWinArgs(args []string) string {
	escaped := make([]string, 0, len(args))
	for _, a := range args {
		escaped = append(escaped, syscall.EscapeArg(a))
	}
	return strings.Join(escaped, " ")
}

func ensureAdminElevated() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err == nil {
		defer token.Close()
		if token.IsElevated() {
			return true
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return true
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	cwdStr, _ := os.Getwd()
	cwd, _ := syscall.UTF16PtrFromString(cwdStr)
	var argPtr *uint16
	if len(os.Args) > 1 {
		argPtr, _ = syscall.UTF16PtrFromString(escapeWinArgs(os.Args[1:]))
	}
	if err := windows.ShellExecute(0, verb, file, argPtr, cwd, SW_SHOWNORMAL); err == nil {
		return false
	}
	return true
}

func main() {
	// 1. 内置 Mihomo + Mirai 子进程自举入口（必须在 UAC/单实例检查前执行！）
	if coreembed.HandleSubprocessMode(os.Args, nil) {
		return
	}

	runtime.LockOSThread()

	if !ensureAdminElevated() {
		return
	}
	enablePerMonitorDPI()
	enableVisualStyles()
	initGdiplus()
	defer shutdownGdiplus()

	flags := parseLaunchFlags(os.Args[1:])
	if !acquireSingleInstanceMutex(flags.updatedFromPID) {
		return
	}
	defer releaseSingleInstanceMutex()

	go clientcore.CleanupOldExecutable()
	go refreshScheduledAutoStartIfStale()
	if tryApplyStagedUpdateAtStartup(flags) {
		return
	}

	paths := clientcore.ResolvePaths("")
	selfExe, _ := clientcore.CurrentExecutablePath()
	globalEngine = clientcore.NewEngineWithOptions("", clientcore.EngineOptions{
		EmbeddedCore: true,
		StartCoreFn:  clientcore.StartSelfEmbeddedMihomo(paths, selfExe),
	})
	defer func() {
		if globalEngine != nil && !updateApplyInFlight.Load() && globalEngine.StagedClientUpdate() != nil {
			triggerClientUpdateAndRestart(false, false)
			return
		}
		if globalEngine != nil {
			globalEngine.Close()
		}
	}()

	globalEngine.OnClientUpdateReady(func(_ string) {
		go triggerClientUpdateAndRestart(true, false)
	})

	snapMu.Lock()
	latestSnap = globalEngine.Snapshot()
	initSnap := latestSnap
	snapMu.Unlock()
	syncThemeFromID(initSnap.Prefs.Theme)

	if flags.autoResume && len(initSnap.Nodes) > 0 && !initSnap.Prefs.AutoConnect {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			_ = globalEngine.Connect(ctx)
		}()
	}

	hInst, _, _ := procGetModuleHandleW.Call(0)
	hwnd, icon := createMainAppWindow(hInst)
	if hwnd == 0 {
		return
	}
	if icon != 0 {
		defer procDestroyIcon.Call(icon)
	}

	initSystemTray(hwnd, initSnap)
	defer removeSystemTray()

	globalEngine.OnChange(func(snap clientcore.StatusSnapshot) {
		snapMu.Lock()
		latestSnap = snap
		snapMu.Unlock()
		if mainHwnd != 0 {
			procPostMessageW.Call(mainHwnd, WM_APP_SNAPSHOT, 0, 0)
		}
	})

	if !flags.minimized {
		procShowWindow.Call(hwnd, SW_SHOWNORMAL)
		procUpdateWindow.Call(hwnd)
		if flags.updatedFromPID > 0 {
			procSetForegroundWindow.Call(hwnd)
		}
	}

	var m MSG
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		if m.Message == WM_KEYDOWN && (m.WParam == 'A' || m.WParam == 'a') {
			st, _, _ := procGetKeyState.Call(VK_CONTROL)
			if (uint16(st) & 0x8000) != 0 {
				focus, _, _ := procGetFocus.Call()
				if focus != 0 && ((activeLogViewer != nil && (focus == activeLogViewer.edLog || focus == activeLogViewer.edSearch)) ||
					(activeNodeDlg != nil && focus == activeNodeDlg.edImport)) {
					procSendMessageW.Call(focus, EM_SETSEL, 0, ^uintptr(0))
					continue
				}
			}
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func initSharedBrushes() {
	ensureThemeBrushes(currentTheme())
}

func effectiveRenderTheme(snapTheme string) uiTheme {
	if themePreviewActive {
		return currentTheme()
	}
	if strings.TrimSpace(snapTheme) != "" {
		return resolveTheme(snapTheme)
	}
	return currentTheme()
}

func ensureTrayIconsLoaded() {
	if trayIcons[trayStateIdle] != 0 {
		return
	}
	trayIcons[trayStateIdle] = createTrayStateIcon(trayStateIdle)
	trayIcons[trayStateConnecting] = createTrayStateIcon(trayStateConnecting)
	trayIcons[trayStateConnectedRule] = createTrayStateIcon(trayStateConnectedRule)
	trayIcons[trayStateConnectedGlobal] = createTrayStateIcon(trayStateConnectedGlobal)
}

func destroyTrayIcons() {
	for i, ic := range trayIcons {
		if ic != 0 {
			procDestroyIcon.Call(ic)
			trayIcons[i] = 0
		}
	}
	currentTrayState = -1
}

func resolveTrayStateAndTip(snap clientcore.StatusSnapshot) (trayVisualState, string) {
	if snap.Connecting {
		return trayStateConnecting, "Mirai · 正在建立 TUN 连接..."
	}
	if snap.Connected {
		node := defaultIfEmpty(snap.SelectedNode, "默认节点")
		if snap.Mode == "global" {
			return trayStateConnectedGlobal, fmt.Sprintf("Mirai · 已连接 [全局代理] · %s (↓%s/s)", node, humanBytes(snap.DownRate))
		}
		return trayStateConnectedRule, fmt.Sprintf("Mirai · 已连接 [绕过大陆] · %s (↓%s/s)", node, humanBytes(snap.DownRate))
	}
	return trayStateIdle, "Mirai · 未连接 (点击打开主面板)"
}

func ensureMainFonts(dpi uint32) {
	if dpi < 96 {
		dpi = 96
	}
	if mainFontDPI == dpi && fontHeroBig != 0 {
		return
	}
	oldFonts := []uintptr{
		fontHeroBig, fontBrand, fontMetric, fontSecH2,
		fontNode, fontNodeSel, fontBold, fontBody, fontSmall, fontTiny,
	}
	s := func(v int32) int32 { return scalePxForDPI(dpi, v) }

	fontHeroBig = createUIFont(s(22), 700, "Microsoft YaHei UI")
	fontBrand = createUIFont(s(18), 700, "Microsoft YaHei UI")
	fontMetric = createUIFont(s(16), 700, "Microsoft YaHei UI")
	fontSecH2 = createUIFont(s(15), 700, "Microsoft YaHei UI")
	fontNode = createUIFont(s(14), 400, "Microsoft YaHei UI")
	fontNodeSel = createUIFont(s(14), 600, "Microsoft YaHei UI")
	fontBold = createUIFont(s(13), 600, "Microsoft YaHei UI")
	fontBody = createUIFont(s(13), 400, "Microsoft YaHei UI")
	fontSmall = createUIFont(s(12), 400, "Microsoft YaHei UI")
	fontTiny = createUIFont(s(11), 600, "Microsoft YaHei UI")
	mainFontDPI = dpi

	for _, f := range oldFonts {
		if f != 0 {
			procDeleteObject.Call(f)
		}
	}
}

func destroyMainFonts() {
	for _, ptr := range []*uintptr{
		&fontHeroBig, &fontBrand, &fontMetric, &fontSecH2,
		&fontNode, &fontNodeSel, &fontBold, &fontBody, &fontSmall, &fontTiny,
	} {
		if *ptr != 0 {
			procDeleteObject.Call(*ptr)
			*ptr = 0
		}
	}
	mainFontDPI = 0
}

func restoreMainWindow(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	if !trayRegistered && trayIcon.HWnd == hwnd {
		tryRegisterTrayIcon(hwnd)
	}
	if trayIcon.HIcon != 0 {
		applyWindowIcons(hwnd, trayIcon.HIcon)
	}
	procShowWindow.Call(hwnd, SW_SHOWNORMAL)
	dpi := windowDPI(hwnd)
	ensureMainFonts(dpi)
	s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
	ensureWindowOnScreen(hwnd, s(760), s(560))
	procSetForegroundWindow.Call(hwnd)
	procInvalidateRect.Call(hwnd, 0, 0)
}

func createMainAppWindow(hInst uintptr) (uintptr, uintptr) {
	initSharedBrushes()
	if msgTaskbarCreated == 0 && procRegisterWindowMessageW.Find() == nil {
		r, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(utf16Ptr("TaskbarCreated"))))
		msgTaskbarCreated = uint32(r)
	}

	clsName := utf16Ptr("MiraiMainWindow")
	cursor, _, _ := procLoadCursorW.Call(0, IDC_ARROW)
	icon := createBrandAppIcon()

	if !mainClassReg {
		wcx := WNDCLASSEXW{
			Size:       uint32(unsafe.Sizeof(WNDCLASSEXW{})),
			Style:      CS_DBLCLKS,
			WndProc:    syscall.NewCallback(mainWndProc),
			Instance:   hInst,
			Icon:       icon,
			Cursor:     cursor,
			Background: brushCanvas,
			ClassName:  clsName,
			IconSm:     icon,
		}
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wcx)))
		mainClassReg = true
	}

	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(utf16Ptr("Mirai"))),
		WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,
		180, 100, 880, 650,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return 0, icon
	}
	mainHwnd = hwnd
	allowWindowMessageFromLowerIntegrity(hwnd, msgTaskbarCreated)
	allowWindowMessageFromLowerIntegrity(hwnd, WM_APP_ACTIVATE_MAIN)
	th := currentTheme()
	applyWin11WindowTheme(hwnd, th.CaptionRGB, th.CaptionTextRGB, th.IsDark)
	applyWindowIcons(hwnd, icon)

	dpi := windowDPI(hwnd)
	s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
	winW, winH := s(880), s(650)
	wx, wy := centerWindowRect(0, winW, winH)
	procMoveWindow.Call(hwnd, uintptr(wx), uintptr(wy), uintptr(winW), uintptr(winH), 1)

	ensureMainFonts(windowDPI(hwnd))
	return hwnd, icon
}

func setTrayTipBuffer(tip string) {
	u16, _ := syscall.UTF16FromString(tip)
	for i := range trayIcon.SzTip {
		trayIcon.SzTip[i] = 0
	}
	copy(trayIcon.SzTip[:127], u16)
}

func applyWindowIcons(hwnd, hIcon uintptr) {
	if hwnd == 0 || hIcon == 0 {
		return
	}
	procSendMessageW.Call(hwnd, WM_SETICON, ICON_SMALL, hIcon)
	procSendMessageW.Call(hwnd, WM_SETICON, ICON_BIG, hIcon)
}

func stopTrayRetryTimer(hwnd uintptr) {
	if trayRetryActive && hwnd != 0 {
		procKillTimer.Call(hwnd, timerTrayRetry)
		trayRetryActive = false
	}
}

func startTrayRetryTimer(hwnd uintptr) {
	if !trayRetryActive && hwnd != 0 {
		procSetTimer.Call(hwnd, timerTrayRetry, 1500, 0)
		trayRetryActive = true
	}
}

func tryRegisterTrayIcon(hwnd uintptr) bool {
	if hwnd == 0 || trayIcon.HWnd == 0 {
		return false
	}
	trayIcon.UFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
	r, _, _ := procShellNotifyIconW.Call(NIM_ADD, uintptr(unsafe.Pointer(&trayIcon)))
	if r != 0 {
		trayRegistered = true
		stopTrayRetryTimer(hwnd)
		applyWindowIcons(hwnd, trayIcon.HIcon)
		return true
	}
	trayRegistered = false
	startTrayRetryTimer(hwnd)
	return false
}

func initSystemTray(hwnd uintptr, snap clientcore.StatusSnapshot) {
	ensureTrayIconsLoaded()
	st, tip := resolveTrayStateAndTip(snap)
	hIcon := trayIcons[st]
	currentTrayState = st
	lastTrayTip = tip
	trayRegistered = false

	trayIcon = NOTIFYICONDATAW{
		CbSize:           uint32(unsafe.Sizeof(NOTIFYICONDATAW{})),
		HWnd:             hwnd,
		UID:              1,
		UFlags:           NIF_MESSAGE | NIF_ICON | NIF_TIP,
		UCallbackMessage: WM_APP_TRAY,
		HIcon:            hIcon,
	}
	setTrayTipBuffer(tip)
	tryRegisterTrayIcon(hwnd)
	applyWindowIcons(hwnd, hIcon)
}

func syncSystemTray(hwnd uintptr, snap clientcore.StatusSnapshot) {
	ensureTrayIconsLoaded()
	st, tip := resolveTrayStateAndTip(snap)
	hIcon := trayIcons[st]

	stateChanged := st != currentTrayState
	tipChanged := tip != lastTrayTip
	if !stateChanged && !tipChanged && trayRegistered {
		return
	}
	currentTrayState = st
	lastTrayTip = tip

	if stateChanged || !trayRegistered {
		applyWindowIcons(hwnd, hIcon)
	}
	if trayIcon.HWnd != 0 {
		trayIcon.UFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
		trayIcon.HIcon = hIcon
		setTrayTipBuffer(tip)
		if !trayRegistered {
			tryRegisterTrayIcon(hwnd)
			return
		}
		if r, _, _ := procShellNotifyIconW.Call(NIM_MODIFY, uintptr(unsafe.Pointer(&trayIcon))); r == 0 {
			trayRegistered = false
			tryRegisterTrayIcon(hwnd)
		}
	}
}

func removeSystemTray() {
	if trayIcon.HWnd != 0 {
		stopTrayRetryTimer(trayIcon.HWnd)
		if trayRegistered {
			procShellNotifyIconW.Call(NIM_DELETE, uintptr(unsafe.Pointer(&trayIcon)))
		}
		trayIcon.HWnd = 0
	}
	trayRegistered = false
	destroyTrayIcons()
}

func showTrayContextMenu(hwnd uintptr) {
	snapMu.Lock()
	snap := latestSnap
	snapMu.Unlock()

	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	procAppendMenuW.Call(hMenu, MF_STRING, menuTrayShow, uintptr(unsafe.Pointer(utf16Ptr("打开主界面"))))
	toggleTxt := "开启连接 (TUN)"
	if snap.Connected {
		toggleTxt = "断开连接"
	}
	procAppendMenuW.Call(hMenu, MF_STRING, menuTrayToggle, uintptr(unsafe.Pointer(utf16Ptr(toggleTxt))))
	procAppendMenuW.Call(hMenu, MF_SEPARATOR, 0, 0)

	rFlag := uintptr(MF_STRING)
	gFlag := uintptr(MF_STRING)
	if snap.Mode == "global" {
		gFlag |= MF_CHECKED
	} else {
		rFlag |= MF_CHECKED
	}
	procAppendMenuW.Call(hMenu, rFlag, menuTrayModeRule, uintptr(unsafe.Pointer(utf16Ptr("分流：绕过大陆"))))
	procAppendMenuW.Call(hMenu, gFlag, menuTrayModeGlobal, uintptr(unsafe.Pointer(utf16Ptr("分流：全局代理"))))

	if len(snap.Nodes) > 0 {
		procAppendMenuW.Call(hMenu, MF_SEPARATOR, 0, 0)
		for i, n := range snap.Nodes {
			if i >= 25 {
				break
			}
			nf := uintptr(MF_STRING)
			if n.Selected {
				nf |= MF_CHECKED
			}
			label := n.Name
			if n.DelayMS > 0 {
				label = fmt.Sprintf("%s (%dms)", n.Name, n.DelayMS)
			}
			procAppendMenuW.Call(hMenu, nf, uintptr(menuTrayNodeBase+i), uintptr(unsafe.Pointer(utf16Ptr(label))))
		}
	}
	procAppendMenuW.Call(hMenu, MF_SEPARATOR, 0, 0)
	procAppendMenuW.Call(hMenu, MF_STRING, menuTrayAddNode, uintptr(unsafe.Pointer(utf16Ptr("导入 / 添加节点..."))))
	procAppendMenuW.Call(hMenu, MF_STRING, menuTrayLogs, uintptr(unsafe.Pointer(utf16Ptr("查看运行日志..."))))
	procAppendMenuW.Call(hMenu, MF_STRING, menuTraySettings, uintptr(unsafe.Pointer(utf16Ptr("偏好与网络设置..."))))
	procAppendMenuW.Call(hMenu, MF_SEPARATOR, 0, 0)
	procAppendMenuW.Call(hMenu, MF_STRING, menuTrayQuit, uintptr(unsafe.Pointer(utf16Ptr("彻底退出"))))

	var pt POINT
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindow.Call(hwnd)
	procTrackPopupMenu.Call(hMenu, TPM_RIGHTBUTTON|TPM_BOTTOMALIGN, uintptr(pt.X), uintptr(pt.Y), 0, hwnd, 0)
}

func showNodeContextMenu(hwnd uintptr, nodeName string) {
	ctxMenuNodeName = nodeName
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	procAppendMenuW.Call(hMenu, MF_STRING, menuNodeSelect, uintptr(unsafe.Pointer(utf16Ptr("切换到该线路"))))
	procAppendMenuW.Call(hMenu, MF_STRING, menuNodeTest, uintptr(unsafe.Pointer(utf16Ptr("测试延迟"))))
	procAppendMenuW.Call(hMenu, MF_SEPARATOR, 0, 0)
	procAppendMenuW.Call(hMenu, MF_STRING, menuNodeEdit, uintptr(unsafe.Pointer(utf16Ptr("编辑节点配置..."))))
	procAppendMenuW.Call(hMenu, MF_STRING, menuNodeCopy, uintptr(unsafe.Pointer(utf16Ptr("复制 mirai:// 分享链接"))))
	procAppendMenuW.Call(hMenu, MF_SEPARATOR, 0, 0)
	procAppendMenuW.Call(hMenu, MF_STRING, menuNodeDelete, uintptr(unsafe.Pointer(utf16Ptr("删除该节点"))))

	var pt POINT
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindow.Call(hwnd)
	procTrackPopupMenu.Call(hMenu, TPM_RIGHTBUTTON, uintptr(pt.X), uintptr(pt.Y), 0, hwnd, 0)
}

func mainWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	if msgTaskbarCreated != 0 && msg == msgTaskbarCreated && trayIcon.HWnd != 0 {
		trayRegistered = false
		tryRegisterTrayIcon(hwnd)
		return 0
	}

	switch msg {
	case WM_ERASEBKGND:
		return 1

	case WM_GETMINMAXINFO:
		if lParam != 0 {
			dpi := pendingMainDPI
			if dpi < 96 {
				dpi = windowDPI(hwnd)
			}
			s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
			setMinTrackSize(lParam, s(760), s(560))
			return 0
		}

	case WM_DPICHANGED:
		oldDPI := mainFontDPI
		newDPI := uint32(wParam & 0xffff)
		if newDPI < 96 {
			newDPI = windowDPI(hwnd)
		}
		ensureMainFonts(newDPI)
		if oldDPI >= 96 && oldDPI != newDPI && scrollY > 0 {
			scrollY = int32(math.Round(float64(scrollY) * float64(newDPI) / float64(oldDPI)))
		}
		s := func(v int32) int32 { return scalePxForDPI(newDPI, v) }
		if lParam != 0 {
			pendingMainDPI = newDPI
			applySuggestedDPIRect(hwnd, lParam, s(760), s(560))
			pendingMainDPI = 0
		}
		procInvalidateRect.Call(hwnd, 0, 0)
		return 0

	case WM_DISPLAYCHANGE:
		dpi := windowDPI(hwnd)
		ensureMainFonts(dpi)
		s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
		ensureWindowOnScreen(hwnd, s(760), s(560))
		procInvalidateRect.Call(hwnd, 0, 0)
		return 0

	case WM_SIZE:
		procInvalidateRect.Call(hwnd, 0, 0)
		return 0

	case WM_APP_SNAPSHOT:
		snapMu.Lock()
		s := latestSnap
		snapMu.Unlock()
		if !themePreviewActive {
			syncThemeFromID(s.Prefs.Theme)
		}
		syncSystemTray(hwnd, s)
		maybePromptConnectedClientUpdate(s)
		vis, _, _ := procIsWindowVisible.Call(hwnd)
		if vis != 0 {
			procInvalidateRect.Call(hwnd, 0, 0)
		}
		return 0

	case WM_APP_ACTIVATE_MAIN:
		restoreMainWindow(hwnd)
		return 0

	case WM_TIMER:
		if wParam == timerTrayRetry && trayIcon.HWnd == hwnd {
			tryRegisterTrayIcon(hwnd)
			return 0
		}

	case WM_APP_QUIT_FOR_UPDATE:
		quitting.Store(true)
		removeSystemTray()
		procDestroyWindow.Call(hwnd)
		return 0

	case WM_QUERYENDSESSION:
		return 1

	case WM_ENDSESSION:
		if wParam != 0 {
			quitting.Store(true)
			if globalEngine != nil {
				if !updateApplyInFlight.Load() && globalEngine.StagedClientUpdate() != nil {
					triggerClientUpdateAndRestart(false, false)
				} else {
					globalEngine.Close()
				}
			}
			removeSystemTray()
			releaseSingleInstanceMutex()
		}
		return 0

	case WM_SETCURSOR:
		if wParam == hwnd && (lParam&0xffff) == HTCLIENT && hoverZone != "" {
			cur, _, _ := procLoadCursorW.Call(0, IDC_HAND)
			procSetCursor.Call(cur)
			return 1
		}

	case WM_MOUSEMOVE:
		x := int32(int16(lParam & 0xffff))
		y := int32(int16((lParam >> 16) & 0xffff))
		found := ""
		for _, z := range hitZones {
			if z.rect.Contains(x, y) {
				found = z.id + ":" + z.arg
				break
			}
		}
		if found != hoverZone {
			hoverZone = found
			procInvalidateRect.Call(hwnd, 0, 0)
		}
		return 0

	case WM_MOUSEWHEEL:
		delta := int16((wParam >> 16) & 0xffff)
		scrollY -= int32(math.Round(float64(delta) / 3.0 * windowScale(hwnd)))
		if scrollY < 0 {
			scrollY = 0
		}
		procInvalidateRect.Call(hwnd, 0, 0)
		return 0

	case WM_LBUTTONUP:
		x := int32(int16(lParam & 0xffff))
		y := int32(int16((lParam >> 16) & 0xffff))
		for _, z := range hitZones {
			if z.rect.Contains(x, y) {
				if z.id == "node" {
					return 0
				}
				handleZoneClick(hwnd, z)
				return 0
			}
		}
		return 0

	case WM_RBUTTONUP:
		x := int32(int16(lParam & 0xffff))
		y := int32(int16((lParam >> 16) & 0xffff))
		for _, z := range hitZones {
			if z.rect.Contains(x, y) && (z.id == "node" || z.id == "delay_one") && z.arg != "" {
				showNodeContextMenu(hwnd, z.arg)
				return 0
			}
		}
		return 0

	case WM_LBUTTONDBLCLK:
		x := int32(int16(lParam & 0xffff))
		y := int32(int16((lParam >> 16) & 0xffff))
		for _, z := range hitZones {
			if z.rect.Contains(x, y) && z.id == "node" {
				handleZoneClick(hwnd, z)
				return 0
			}
		}
		return 0

	case WM_COMMAND:
		id := int(wParam & 0xffff)
		switch {
		case id == menuTrayShow:
			restoreMainWindow(hwnd)
		case id == menuTrayToggle && globalEngine != nil:
			go func() { _ = globalEngine.Toggle(context.Background()) }()
		case id == menuTrayModeRule && globalEngine != nil:
			go func() { _ = globalEngine.SetMode("rule") }()
		case id == menuTrayModeGlobal && globalEngine != nil:
			go func() { _ = globalEngine.SetMode("global") }()
		case id == menuTrayAddNode:
			restoreMainWindow(hwnd)
			openNodeDialog(hwnd, globalEngine, nil)
		case id == menuTrayLogs:
			openLogViewerWindow(hwnd, globalEngine)
		case id == menuTraySettings:
			openSettingsWindow(hwnd, globalEngine)
		case id == menuTrayQuit:
			quitting.Store(true)
			procDestroyWindow.Call(hwnd)
		case id >= menuTrayNodeBase && id < menuTrayNodeBase+30 && globalEngine != nil:
			idx := id - menuTrayNodeBase
			snapMu.Lock()
			var target string
			if idx < len(latestSnap.Nodes) {
				target = latestSnap.Nodes[idx].Name
			}
			snapMu.Unlock()
			if target != "" {
				go func() { _ = globalEngine.SelectNode(target) }()
			}
		case id == menuNodeSelect && globalEngine != nil && ctxMenuNodeName != "":
			name := ctxMenuNodeName
			go func() { _ = globalEngine.SelectNode(name) }()
		case id == menuNodeTest && globalEngine != nil && ctxMenuNodeName != "":
			name := ctxMenuNodeName
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				_, _ = globalEngine.TestNodeDelay(ctx, name)
			}()
		case id == menuNodeEdit && globalEngine != nil && ctxMenuNodeName != "":
			if prof, ok := globalEngine.GetNodeProfile(ctxMenuNodeName); ok {
				openNodeDialog(hwnd, globalEngine, &prof)
			}
		case id == menuNodeCopy && globalEngine != nil && ctxMenuNodeName != "":
			link, err := globalEngine.ExportNodeLink(ctxMenuNodeName)
			if err != nil {
				msgBox(hwnd, "复制失败", err.Error(), MB_ICONERROR)
			} else {
				copyTextToClipboard(hwnd, link)
				msgBox(hwnd, "已复制分享链接", "已将该节点的 mirai:// 分享链接复制到剪贴板。", MB_ICONINFORMATION)
			}
		case id == menuNodeDelete && globalEngine != nil && ctxMenuNodeName != "":
			name := ctxMenuNodeName
			ans, _, _ := procMessageBoxW.Call(
				hwnd,
				uintptr(unsafe.Pointer(utf16Ptr(fmt.Sprintf("确定要删除节点「%s」吗？", name)))),
				uintptr(unsafe.Pointer(utf16Ptr("删除节点"))),
				MB_YESNO|MB_ICONWARNING,
			)
			if ans == IDYES {
				_ = globalEngine.DeleteNode(name)
			}
		}
		return 0

	case WM_APP_TRAY:
		ev := uint32(lParam & 0xffff)
		if ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK {
			restoreMainWindow(hwnd)
		} else if ev == WM_RBUTTONUP {
			showTrayContextMenu(hwnd)
		}
		return 0

	case WM_PAINT:
		paintMainWindow(hwnd)
		return 0

	case WM_CLOSE:
		if !quitting.Load() {
			if !trayRegistered && trayIcon.HWnd == hwnd {
				tryRegisterTrayIcon(hwnd)
			}
			if trayRegistered {
				procShowWindow.Call(hwnd, SW_HIDE)
			} else {
				procShowWindow.Call(hwnd, SW_MINIMIZE)
			}
			return 0
		}
		procDestroyWindow.Call(hwnd)
		return 0

	case WM_DESTROY:
		stopTrayRetryTimer(hwnd)
		closeLogViewerIfOpen()
		destroyMainFonts()
		if mainHwnd == hwnd {
			mainHwnd = 0
		}
		procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

func handleZoneClick(hwnd uintptr, z hitZone) {
	switch z.id {
	case "toggle":
		if globalEngine != nil {
			go func() { _ = globalEngine.Toggle(context.Background()) }()
		}
	case "mode":
		if globalEngine != nil {
			go func(m string) { _ = globalEngine.SetMode(m) }(z.arg)
		}
	case "node":
		if globalEngine != nil {
			go func(n string) { _ = globalEngine.SelectNode(n) }(z.arg)
		}
	case "delay":
		if globalEngine != nil {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				globalEngine.TestAllDelays(ctx)
			}()
		}
	case "delay_one":
		if globalEngine != nil && z.arg != "" {
			go func(nodeName string) {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				_, _ = globalEngine.TestNodeDelay(ctx, nodeName)
			}(z.arg)
		}
	case "add_node":
		openNodeDialog(hwnd, globalEngine, nil)
	case "update_geo":
		if globalEngine != nil {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
				defer cancel()
				_ = globalEngine.UpdateGeoRules(ctx)
			}()
		}
	case "logs":
		openLogViewerWindow(hwnd, globalEngine)
	case "settings":
		openSettingsWindow(hwnd, globalEngine)
	case "update":
		switch z.arg {
		case "apply":
			snapMu.Lock()
			wasConn := latestSnap.Connected
			snapMu.Unlock()
			go triggerClientUpdateAndRestart(true, wasConn)
		case "retry":
			if globalEngine != nil {
				globalEngine.RetryClientUpdate()
			}
		default:
			if strings.HasPrefix(z.arg, "https://") || strings.HasPrefix(z.arg, "http://") {
				verb, _ := syscall.UTF16PtrFromString("open")
				target, _ := syscall.UTF16PtrFromString(z.arg)
				_ = windows.ShellExecute(windows.Handle(hwnd), verb, target, nil, nil, SW_SHOWNORMAL)
			}
		}
	}
}

func paintMainWindow(hwnd uintptr) {
	var ps PAINTSTRUCT
	hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
	defer procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))

	var rc RECT
	procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
	w, h := rc.Right-rc.Left, rc.Bottom-rc.Top
	if w <= 0 || h <= 0 {
		return
	}

	memDC, _, _ := procCreateCompatibleDC.Call(hdc)
	defer procDeleteDC.Call(memDC)
	memBmp, _, _ := procCreateCompatibleBitmap.Call(hdc, uintptr(w), uintptr(h))
	oldBmp, _, _ := procSelectObject.Call(memDC, memBmp)
	defer func() {
		procSelectObject.Call(memDC, oldBmp)
		procDeleteObject.Call(memBmp)
	}()

	snapMu.Lock()
	snap := latestSnap
	snapMu.Unlock()

	renderMainFrame(memDC, w, h, windowDPI(hwnd), snap)
	procBitBlt.Call(hdc, 0, 0, uintptr(w), uintptr(h), memDC, 0, 0, SRCCOPY)
}

func renderMainFrame(memDC uintptr, w, h int32, dpi uint32, snap clientcore.StatusSnapshot) {
	ensureMainFonts(dpi)
	th := effectiveRenderTheme(snap.Prefs.Theme)

	gp := newGPCanvas(memDC)
	defer gp.Close()

	gp.FillGradientRoundRect(RECT{0, 0, w, h}, 0, th.CanvasTop, th.CanvasBottom, true)

	sc := float32(scaleForDPI(dpi))
	s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
	hitZones = hitZones[:0]

	paintDashboardView(memDC, gp, th, w, h, sc, s, snap)
}

func paintDashboardView(memDC uintptr, gp gpCanvas, th uiTheme, w, h int32, sc float32, s func(int32) int32, snap clientcore.StatusSnapshot) {
	padX := s(24)

	// 1. 顶部工具栏
	topY := s(12)
	brandW := measureTextWidth(memDC, fontBrand, "Mirai")
	drawLabel(memDC, fontBrand, "Mirai", RECT{padX, topY, padX + brandW + s(6), topY + s(34)}, th.TextPrimary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)

	setBtnW := max(s(106), measureTextWidth(memDC, fontSmall, "偏好设置")+s(42))
	btnSettings := RECT{w - padX - setBtnW, topY + s(1), w - padX, topY + s(33)}
	logBtnW := max(s(106), measureTextWidth(memDC, fontSmall, "运行日志")+s(42))
	btnLogs := RECT{btnSettings.Left - s(8) - logBtnW, topY + s(1), btnSettings.Left - s(8), topY + s(33)}

	badgeText := "开源自管 · 本地模式"
	if snap.GeoReady {
		badgeText = "本地自管 · 官方 Geo 已就绪"
	}
	uTextW := measureTextWidth(memDC, fontSmall, badgeText)
	uPillLeft := padX + brandW + s(12)
	maxUPillW := max(s(88), btnLogs.Left-s(16)-uPillLeft)
	uPillW := min(min(s(260), maxUPillW), max(s(88), uTextW+s(36)))
	uPill := RECT{uPillLeft, topY + s(3), uPillLeft + uPillW, topY + s(31)}
	gp.FillStrokeRoundRect(uPill, float32(s(14)), th.CardBg, th.CardBorder, sc)
	accDotCol := argb(255, 148, 163, 184)
	if snap.Connected {
		accDotCol = th.ConnDot
	} else if snap.Connecting {
		accDotCol = argb(255, 245, 158, 11)
	}
	gp.FillCircle(float32(uPill.Left+s(14)), float32(uPill.Top+uPill.Bottom)/2, 3.5*sc, accDotCol)
	drawLabel(memDC, fontSmall, badgeText, RECT{uPill.Left + s(24), uPill.Top, uPill.Right - s(10), uPill.Bottom}, th.TextSecondary, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)

	icoMuted := argb(255, 100, 116, 139)
	if th.IsDark {
		icoMuted = argb(255, 148, 163, 184)
	}
	logFill, logBorder, logTxt, logIco := th.CardBg, th.CardBorder, th.TextSecondary, icoMuted
	if hoverZone == "logs:" {
		logFill, logBorder, logTxt, logIco = th.AccentSoftBg, th.AccentSoftBorder, th.AccentText, th.Accent2
	}
	gp.FillStrokeRoundRect(btnLogs, float32(s(10)), logFill, logBorder, sc)
	gp.DrawTerminalIcon(float32(btnLogs.Left+s(17)), float32(btnLogs.Top+btnLogs.Bottom)/2, 6.2*sc, logIco, max(1.3, 1.3*sc))
	drawLabel(memDC, fontSmall, "运行日志", RECT{btnLogs.Left + s(28), btnLogs.Top, btnLogs.Right - s(8), btnLogs.Bottom}, logTxt, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
	hitZones = append(hitZones, hitZone{id: "logs", rect: btnLogs})

	setFill, setBorder, setTxt, setIco := th.CardBg, th.CardBorder, th.TextSecondary, icoMuted
	if hoverZone == "settings:" {
		setFill, setBorder, setTxt, setIco = th.AccentSoftBg, th.AccentSoftBorder, th.AccentText, th.Accent2
	}
	gp.FillStrokeRoundRect(btnSettings, float32(s(10)), setFill, setBorder, sc)
	gp.DrawSlidersIcon(float32(btnSettings.Left+s(17)), float32(btnSettings.Top+btnSettings.Bottom)/2, 6.5*sc, setIco, max(1.3, 1.3*sc))
	drawLabel(memDC, fontSmall, "偏好设置", RECT{btnSettings.Left + s(28), btnSettings.Top, btnSettings.Right - s(8), btnSettings.Bottom}, setTxt, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
	hitZones = append(hitZones, hitZone{id: "settings", rect: btnSettings})

	// 2. Hero 连接主控卡片
	heroRc := RECT{padX, s(56), w - padX, s(156)}
	heroHovered := hoverZone == "toggle:"
	portNum := snap.ActiveMixedPort
	if portNum <= 0 {
		portNum = snap.Prefs.MixedPort
	}
	if portNum <= 0 {
		portNum = clientcore.DefaultMixedPort
	}

	heroBorder := th.CardBorder
	if heroHovered {
		heroBorder = th.CardHoverBorder
	}
	gp.DrawCard(heroRc, float32(s(18)), th.CardBg, heroBorder, sc)

	medR := int32(s(27))
	medCX := heroRc.Left + s(47)
	medCY := (heroRc.Top + heroRc.Bottom) / 2
	medBox := RECT{medCX - medR, medCY - medR, medCX + medR, medCY + medR}

	if snap.Connected {
		gp.FillCircle(float32(medCX), float32(medCY), float32(medR+s(7)), th.ConnRing)
		gp.FillGradientRoundRect(medBox, float32(medR), th.Conn1, th.Conn2, true)
		gp.DrawPowerIcon(float32(medCX), float32(medCY), float32(s(11)), argb(255, 255, 255, 255), max(2.2, 2.2*sc))
	} else if snap.Connecting {
		gp.FillCircle(float32(medCX), float32(medCY), float32(medR+s(6)), argb(26, 245, 158, 11))
		gp.FillGradientRoundRect(medBox, float32(medR), argb(255, 251, 191, 36), argb(255, 217, 119, 6), true)
		gp.DrawPowerIcon(float32(medCX), float32(medCY), float32(s(11)), argb(255, 255, 255, 255), max(2.2, 2.2*sc))
	} else {
		idleFill, idleRing, icoCol := th.TrackBg, th.CardBorder, icoMuted
		if heroHovered {
			idleFill, idleRing, icoCol = th.AccentSoftBg, th.AccentSoftBorder, th.Accent2
		}
		gp.FillCircle(float32(medCX), float32(medCY), float32(medR), idleFill)
		gp.StrokeCircle(float32(medCX), float32(medCY), float32(medR), idleRing, max(1.2, 1.2*sc))
		gp.DrawPowerIcon(float32(medCX), float32(medCY), float32(s(11)), icoCol, max(2.1, 2.1*sc))
	}

	txtLeft := heroRc.Left + s(92)
	txtRight := heroRc.Right - s(104)
	heroTitle := "代理未开启"
	heroTitleCol := th.TextPrimary
	heroDesc := "点击卡片或右侧开关即可一键启动 TUN 透明隧道"
	heroDescCol := th.TextMuted
	var pillLabel string
	var pillBg, pillBorder uint32
	var pillFg uintptr

	if snap.Connecting {
		heroTitle = "正在建立连接"
		heroTitleCol = th.DelayMidText
		heroDesc = defaultIfEmpty(snap.BusyText, "正在初始化内置 Mihomo + Mirai 内核与 Wintun 隧道...")
		heroDescCol = th.DelayMidText
		pillLabel, pillBg, pillBorder, pillFg = "握手中", th.DelayMidBg, th.DelayMidBorder, th.DelayMidText
	} else if snap.Connected {
		heroTitle = "TUN 隧道已连通"
		if snap.Mode == "global" || snap.GeoDegraded {
			pillLabel, pillBg, pillBorder, pillFg = "全局代理", th.GlobalSoftBg, th.GlobalSoftBorder, th.GlobalText
		} else {
			pillLabel, pillBg, pillBorder, pillFg = "智能分流", th.ConnSoftBg, th.ConnSoftBorder, th.ConnText
		}
		uplinkTxt := "自动物理口"
		if snap.ActiveUplink != "" {
			uplinkTxt = "出口 " + snap.ActiveUplink
		}
		heroDesc = fmt.Sprintf("%s   ·   混合端口 %d   ·   当前线路：%s", uplinkTxt, portNum, defaultIfEmpty(snap.SelectedNode, "默认"))
		if snap.BusyText != "" {
			heroDesc = snap.BusyText
		}
	} else {
		pillLabel, pillBg, pillBorder, pillFg = "待机", th.TrackBg, th.CardBorder, th.TextMuted
		if snap.BusyText != "" {
			heroDesc = snap.BusyText
			heroDescCol = th.AccentText
		} else if len(snap.Nodes) > 0 {
			sel := defaultIfEmpty(snap.SelectedNode, snap.Nodes[0].Name)
			heroDesc = fmt.Sprintf("就绪待命   ·   混合端口 %d   ·   预设线路：%s", portNum, sel)
		} else {
			heroDesc = "尚未添加代理节点，请点击下方「导入/添加」粘贴 mirai:// 链接或手动填写"
		}
	}

	titleW := measureTextWidth(memDC, fontHeroBig, heroTitle) + s(4)
	drawLabel(memDC, fontHeroBig, heroTitle, RECT{txtLeft, heroRc.Top + s(20), txtLeft + titleW, heroRc.Top + s(52)}, heroTitleCol, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	if pillLabel != "" {
		pw := measureTextWidth(memDC, fontTiny, pillLabel) + s(20)
		pRc := RECT{txtLeft + titleW + s(8), heroRc.Top + s(25), txtLeft + titleW + s(8) + pw, heroRc.Top + s(47)}
		gp.FillStrokeRoundRect(pRc, float32(s(11)), pillBg, pillBorder, sc)
		drawLabel(memDC, fontTiny, pillLabel, pRc, pillFg, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
	}
	drawLabel(memDC, fontBody, heroDesc, RECT{txtLeft, heroRc.Top + s(55), txtRight, heroRc.Top + s(81)}, heroDescCol, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)

	swRc := RECT{heroRc.Right - s(82), medCY - s(16), heroRc.Right - s(24), medCY + s(16)}
	swOnCol, swHoverCol := th.ConnSwitch, th.ConnSwitchHov
	if snap.Connecting {
		swOnCol, swHoverCol = argb(255, 245, 158, 11), argb(255, 217, 119, 6)
	}
	gp.DrawColorSwitch(swRc, snap.Connected || snap.Connecting, heroHovered, swOnCol, swHoverCol)
	hitZones = append(hitZones, hitZone{id: "toggle", rect: heroRc})

	// 3. 动态告警/版本提示条
	curY := s(168)
	if snap.ErrorText != "" {
		errBar := RECT{padX, curY, w - padX, curY + s(38)}
		gp.FillStrokeRoundRect(errBar, float32(s(12)), th.DangerBg, th.DangerBorder, sc)
		drawLabel(memDC, fontSmall, snap.ErrorText, RECT{errBar.Left + s(14), errBar.Top, errBar.Right - s(14), errBar.Bottom}, th.DangerText, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)
		curY += s(48)
	} else if snap.ClientUpdateVer != "" && (snap.ClientUpdateState != "" || snap.ClientUpdateURL != "") {
		updBar := RECT{padX, curY, w - padX, curY + s(38)}
		switch snap.ClientUpdateState {
		case "ready":
			gp.FillStrokeRoundRect(updBar, float32(s(12)), th.DelayMidBg, th.DelayMidBorder, sc)
			btnRc := RECT{updBar.Right - s(106), updBar.Top + s(6), updBar.Right - s(8), updBar.Bottom - s(6)}
			btnFill := th.Accent1
			if hoverZone == "update:apply" {
				btnFill = th.Accent2
			}
			gp.FillStrokeRoundRect(btnRc, float32(s(8)), btnFill, btnFill, sc)
			drawLabel(memDC, fontTiny, "立即更新", btnRc, rgb(255, 255, 255), DT_CENTER|DT_VCENTER|DT_SINGLELINE)
			msg := fmt.Sprintf("GitHub 新版本 %s 已就绪（不断开连接，断开/重启自动生效）", snap.ClientUpdateVer)
			drawLabel(memDC, fontSmall, msg, RECT{updBar.Left + s(14), updBar.Top, btnRc.Left - s(10), updBar.Bottom}, th.DelayMidText, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)
			hitZones = append(hitZones, hitZone{id: "update", arg: "apply", rect: updBar})
		case "downloading":
			gp.FillStrokeRoundRect(updBar, float32(s(12)), th.AccentSoftBg, th.AccentSoftBorder, sc)
			msg := fmt.Sprintf("发现新版本 %s，正在后台下载 (%d%%)...", snap.ClientUpdateVer, snap.ClientUpdatePercent)
			drawLabel(memDC, fontSmall, msg, RECT{updBar.Left + s(14), updBar.Top, updBar.Right - s(14), updBar.Bottom}, th.AccentText, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)
		case "applying":
			gp.FillStrokeRoundRect(updBar, float32(s(12)), th.AccentSoftBg, th.AccentSoftBorder, sc)
			msg := fmt.Sprintf("正在原地替换更新至 %s 并自动重启...", snap.ClientUpdateVer)
			drawLabel(memDC, fontSmall, msg, RECT{updBar.Left + s(14), updBar.Top, updBar.Right - s(14), updBar.Bottom}, th.AccentText, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)
		case "error":
			gp.FillStrokeRoundRect(updBar, float32(s(12)), th.DangerBg, th.DangerBorder, sc)
			btnRc := RECT{updBar.Right - s(88), updBar.Top + s(6), updBar.Right - s(8), updBar.Bottom - s(6)}
			rFill := th.CardBg
			if hoverZone == "update:retry" {
				rFill = th.DangerHoverBg
			}
			gp.FillStrokeRoundRect(btnRc, float32(s(8)), rFill, th.DangerBorder, sc)
			drawLabel(memDC, fontTiny, "重试更新", btnRc, th.DangerText, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
			msg := fmt.Sprintf("更新至 %s 失败：%s", snap.ClientUpdateVer, defaultIfEmpty(snap.ClientUpdateError, "请检查网络后重试"))
			drawLabel(memDC, fontSmall, msg, RECT{updBar.Left + s(14), updBar.Top, btnRc.Left - s(10), updBar.Bottom}, th.DangerText, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)
			hitZones = append(hitZones, hitZone{id: "update", arg: "retry", rect: updBar})
		}
		curY += s(48)
	} else if snap.NoticeText != "" {
		notBar := RECT{padX, curY, w - padX, curY + s(36)}
		gp.FillStrokeRoundRect(notBar, float32(s(12)), th.DelayMidBg, th.DelayMidBorder, sc)
		drawLabel(memDC, fontSmall, snap.NoticeText, RECT{notBar.Left + s(14), notBar.Top, notBar.Right - s(14), notBar.Bottom}, th.DelayMidText, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)
		curY += s(46)
	}

	// 4. 三列 Bento 卡片
	bentoGap := s(12)
	bentoH := s(82)
	innerW := w - padX*2
	colW := (innerW - bentoGap*2) / 3
	c1Rc := RECT{padX, curY, padX + colW, curY + bentoH}
	c2Rc := RECT{c1Rc.Right + bentoGap, curY, c1Rc.Right + bentoGap + colW, curY + bentoH}
	c3Rc := RECT{c2Rc.Right + bentoGap, curY, w - padX, curY + bentoH}

	// [Bento 1] 分流策略
	gp.DrawCard(c1Rc, float32(s(15)), th.CardBg, th.CardBorder, sc)
	b1TitleW := measureTextWidth(memDC, fontTiny, "分流策略")
	drawLabel(memDC, fontTiny, "分流策略", RECT{c1Rc.Left + s(14), c1Rc.Top + s(9), c1Rc.Left + s(14) + b1TitleW + s(4), c1Rc.Top + s(27)}, th.TextMuted, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	modeSub := "大陆与内网直连"
	if snap.Mode == "global" {
		modeSub = "公网全量走代理"
	}
	drawLabel(memDC, fontTiny, modeSub, RECT{c1Rc.Left + s(14) + b1TitleW + s(8), c1Rc.Top + s(9), c1Rc.Right - s(14), c1Rc.Top + s(27)}, th.TextFaint, DT_RIGHT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)

	segTrack := RECT{c1Rc.Left + s(12), c1Rc.Top + s(34), c1Rc.Right - s(12), c1Rc.Bottom - s(10)}
	gp.FillStrokeRoundRect(segTrack, float32(s(10)), th.TrackBg, th.CardBorder, sc)
	segMid := (segTrack.Left + segTrack.Right) / 2
	sp := s(3)
	btnRule := RECT{segTrack.Left + sp, segTrack.Top + sp, segMid - s(1), segTrack.Bottom - sp}
	btnGlob := RECT{segMid + s(1), segTrack.Top + sp, segTrack.Right - sp, segTrack.Bottom - sp}
	if snap.Mode != "global" {
		gp.FillGradientRoundRect(btnRule, float32(s(8)), th.Accent1, th.Accent2, true)
		drawLabel(memDC, fontBold, "绕过大陆", btnRule, rgb(255, 255, 255), DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		gCol := th.TextMuted
		if hoverZone == "mode:global" {
			gCol = th.TextPrimary
		}
		drawLabel(memDC, fontSmall, "全局代理", btnGlob, gCol, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
	} else {
		rCol := th.TextMuted
		if hoverZone == "mode:rule" {
			rCol = th.TextPrimary
		}
		drawLabel(memDC, fontSmall, "绕过大陆", btnRule, rCol, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		gp.FillGradientRoundRect(btnGlob, float32(s(8)), th.Global1, th.Global2, true)
		drawLabel(memDC, fontBold, "全局代理", btnGlob, rgb(255, 255, 255), DT_CENTER|DT_VCENTER|DT_SINGLELINE)
	}
	hitZones = append(hitZones, hitZone{id: "mode", arg: "rule", rect: btnRule}, hitZone{id: "mode", arg: "global", rect: btnGlob})

	// [Bento 2] 实时速率
	gp.DrawCard(c2Rc, float32(s(15)), th.CardBg, th.CardBorder, sc)
	drawLabel(memDC, fontTiny, "实时吞吐速率", RECT{c2Rc.Left + s(14), c2Rc.Top + s(9), c2Rc.Right - s(14), c2Rc.Top + s(27)}, th.TextMuted, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	spRowY := c2Rc.Top + s(53)
	downTxt := humanBytes(snap.DownRate) + "/s"
	upTxt := humanBytes(snap.UpRate) + "/s"
	c2InnerW := c2Rc.Right - c2Rc.Left
	upTxtW := min(c2InnerW*42/100, measureTextWidth(memDC, fontBold, upTxt)+s(2))
	upTxtLeft := c2Rc.Right - s(12) - upTxtW
	upBadgeCX := upTxtLeft - s(12)
	gp.FillCircle(float32(upBadgeCX), float32(spRowY), float32(s(9)), th.UpBadgeBg)
	gp.DrawArrowIcon(float32(upBadgeCX), float32(spRowY), 4.5*sc, true, th.UpBadgeIco, max(1.4, 1.4*sc))
	drawLabel(memDC, fontBold, upTxt, RECT{upTxtLeft, c2Rc.Top + s(36), c2Rc.Right - s(12), c2Rc.Bottom - s(10)}, th.TextSecondary, DT_RIGHT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)

	downBadgeCX := c2Rc.Left + s(22)
	gp.FillCircle(float32(downBadgeCX), float32(spRowY), float32(s(9)), th.DownBadgeBg)
	gp.DrawArrowIcon(float32(downBadgeCX), float32(spRowY), 4.5*sc, false, th.DownBadgeIco, max(1.4, 1.4*sc))
	drawLabel(memDC, fontMetric, downTxt, RECT{c2Rc.Left + s(35), c2Rc.Top + s(35), max(c2Rc.Left+s(56), upBadgeCX-s(12)), c2Rc.Bottom - s(10)}, th.TextPrimary, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)

	// [Bento 3] 累计代理流量
	gp.DrawCard(c3Rc, float32(s(15)), th.CardBg, th.CardBorder, sc)
	b3TitleW := measureTextWidth(memDC, fontTiny, "累计代理流量")
	drawLabel(memDC, fontTiny, "累计代理流量", RECT{c3Rc.Left + s(14), c3Rc.Top + s(9), c3Rc.Left + s(14) + b3TitleW + s(4), c3Rc.Top + s(27)}, th.TextMuted, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	drawLabel(memDC, fontTiny, "全部线路汇总", RECT{c3Rc.Left + s(14) + b3TitleW + s(8), c3Rc.Top + s(9), c3Rc.Right - s(14), c3Rc.Top + s(27)}, th.TextFaint, DT_RIGHT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)
	totMain := fmt.Sprintf("↓ %s", humanBytes(snap.DownTotal))
	totSub := fmt.Sprintf("↑ %s", humanBytes(snap.UpTotal))
	c3InnerW := c3Rc.Right - c3Rc.Left
	totSubW := min(c3InnerW*46/100, measureTextWidth(memDC, fontBold, totSub)+s(4))
	totSubLeft := c3Rc.Right - s(12) - totSubW
	drawLabel(memDC, fontMetric, totMain, RECT{c3Rc.Left + s(14), c3Rc.Top + s(35), max(c3Rc.Left+s(48), totSubLeft-s(6)), c3Rc.Bottom - s(10)}, th.TextPrimary, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)
	drawLabel(memDC, fontBold, totSub, RECT{totSubLeft, c3Rc.Top + s(36), c3Rc.Right - s(12), c3Rc.Bottom - s(10)}, th.TextMuted, DT_RIGHT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)

	curY += bentoH + s(14)

	// 5. 线路节点主卡片
	nodesCard := RECT{padX, curY, w - padX, h - s(34)}
	gp.DrawCard(nodesCard, float32(s(18)), th.CardBg, th.CardBorder, sc)

	headLeft := nodesCard.Left + s(18)
	headTop := nodesCard.Top + s(13)
	gp.DrawNodesStackIconColors(RECT{headLeft, headTop + s(5), headLeft + s(18), headTop + s(23)}, th.StackBar1, th.StackBar2, th.StackBar3)

	secTitleW := measureTextWidth(memDC, fontSecH2, "线路节点")
	drawLabel(memDC, fontSecH2, "线路节点", RECT{headLeft + s(26), headTop, headLeft + s(26) + secTitleW + s(4), headTop + s(28)}, th.TextPrimary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)

	cntStr := fmt.Sprintf("%d", len(snap.Nodes))
	cntW := max(s(26), measureTextWidth(memDC, fontTiny, cntStr)+s(16))
	cntRc := RECT{headLeft + s(26) + secTitleW + s(8), headTop + s(4), headLeft + s(26) + secTitleW + s(8) + cntW, headTop + s(24)}
	gp.FillStrokeRoundRect(cntRc, float32(s(10)), th.AccentSoftBg, 0, 0)
	drawLabel(memDC, fontTiny, cntStr, cntRc, th.AccentText, DT_CENTER|DT_VCENTER|DT_SINGLELINE)

	delayBtnTxt := "全部测速"
	if snap.TestingDelays {
		delayBtnTxt = "测速中.."
	}
	addBtnW := max(s(102), measureTextWidth(memDC, fontSmall, "导入/添加")+s(38))
	delayBtnW := max(s(96), measureTextWidth(memDC, fontSmall, delayBtnTxt)+s(38))
	btnAdd := RECT{nodesCard.Right - s(16) - addBtnW, headTop - s(1), nodesCard.Right - s(16), headTop + s(29)}
	btnDelay := RECT{btnAdd.Left - s(8) - delayBtnW, headTop - s(1), btnAdd.Left - s(8), headTop + s(29)}

	if btnDelay.Left-s(12) > cntRc.Right+s(36) {
		drawLabel(memDC, fontSmall, "双击切换线路 · 右键节点可编辑/复制链接/删除 · 点击延迟胶囊可单测", RECT{cntRc.Right + s(10), headTop, btnDelay.Left - s(12), headTop + s(28)}, th.TextFaint, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)
	}
	paintGhostActionBtn(memDC, gp, th, btnDelay, delayBtnTxt, hoverZone == "delay:", sc, s, func(cx, cy float32, col uint32) {
		gp.DrawBoltIcon(cx, cy, 6.2*sc, col, max(1.3, 1.3*sc))
	})
	paintGhostActionBtn(memDC, gp, th, btnAdd, "导入/添加", hoverZone == "add_node:", sc, s, func(cx, cy float32, col uint32) {
		gp.DrawPlusIcon(cx, cy, 5.5*sc, col, max(1.5, 1.5*sc))
	})
	hitZones = append(hitZones, hitZone{id: "delay", rect: btnDelay}, hitZone{id: "add_node", rect: btnAdd})

	divY := headTop + s(38)
	gp.FillStrokeRoundRect(RECT{nodesCard.Left + s(16), divY, nodesCard.Right - s(16), divY + max(1, s(1))}, 0, th.Divider, 0, 0)

	listTop := divY + s(10)
	listBottom := nodesCard.Bottom - s(12)
	rowH := s(56)
	gap := s(8)
	totalH := int32(len(snap.Nodes))*(rowH+gap) - gap
	if totalH < 0 {
		totalH = 0
	}
	viewH := listBottom - listTop
	maxScroll := max(int32(0), totalH-viewH)
	if scrollY > maxScroll {
		scrollY = maxScroll
	}

	if len(snap.Nodes) == 0 {
		midY := (listTop + listBottom) / 2
		drawLabel(memDC, fontNodeSel, "尚未添加任何 Mirai 代理节点", RECT{nodesCard.Left + s(24), midY - s(36), nodesCard.Right - s(24), midY - s(10)}, th.TextSecondary, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		drawLabel(memDC, fontSmall, "点击下方按钮粘贴服务端生成的 mirai:// 分享链接，或手动填写服务器参数", RECT{nodesCard.Left + s(24), midY - s(10), nodesCard.Right - s(24), midY + s(14)}, th.TextFaint, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		emptyAddBtn := RECT{w/2 - s(82), midY + s(22), w/2 + s(82), midY + s(54)}
		esC1, esC2 := th.Accent1, th.Accent2
		if hoverZone == "add_node:empty" {
			esC1, esC2 = th.AccentHover1, th.AccentHover2
		}
		gp.FillGradientRoundRect(emptyAddBtn, float32(s(10)), esC1, esC2, true)
		drawLabel(memDC, fontBold, "导入 / 添加节点", emptyAddBtn, rgb(255, 255, 255), DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		hitZones = append(hitZones, hitZone{id: "add_node", arg: "empty", rect: emptyAddBtn})
	} else {
		tagColW := max(s(74), max(measureTextWidth(memDC, fontTiny, "已选线路"), measureTextWidth(memDC, fontTiny, "双击切换"))+s(20))
		delayColW := max(s(66), measureTextWidth(memDC, fontTiny, "9999 ms")+s(18))

		savedDC, _, _ := procSaveDC.Call(memDC)
		procIntersectClipRect.Call(memDC, uintptr(nodesCard.Left+s(4)), uintptr(listTop-s(2)), uintptr(nodesCard.Right-s(4)), uintptr(listBottom))
		for idx, n := range snap.Nodes {
			ry := listTop + int32(idx)*(rowH+gap) - scrollY
			if ry+rowH <= listTop || ry >= listBottom {
				continue
			}
			itemRc := RECT{nodesCard.Left + s(16), ry, nodesCard.Right - s(18), ry + rowH}
			isRowHover := hoverZone == "node:"+n.Name
			isDelayHover := hoverZone == "delay_one:"+n.Name
			isHover := isRowHover || isDelayHover

			nameCol := th.TextPrimary
			nameFont := fontNode
			cy := float32(ry) + float32(rowH)/2

			if n.Selected {
				gp.FillStrokeRoundRect(itemRc, float32(s(12)), th.RowSelBg, th.RowSelBorder, sc)
				barRc := RECT{itemRc.Left + s(6), ry + s(13), itemRc.Left + s(10), ry + rowH - s(13)}
				gp.FillStrokeRoundRect(barRc, float32(s(2)), th.Accent2, 0, 0)
				ringCol := th.Accent2
				if snap.Connected {
					ringCol = th.ConnDot
				}
				gp.FillCircle(float32(itemRc.Left+s(25)), cy, 4.5*sc, ringCol)
				nameFont = fontNodeSel
			} else if isHover {
				gp.FillStrokeRoundRect(itemRc, float32(s(12)), th.RowHoverBg, th.RowHoverBorder, sc)
				gp.StrokeCircle(float32(itemRc.Left+s(25)), cy, 4.5*sc, th.Accent1, max(1.3, 1.3*sc))
			} else {
				gp.FillStrokeRoundRect(itemRc, float32(s(12)), th.RowIdleBg, th.RowIdleBorder, sc)
				gp.StrokeCircle(float32(itemRc.Left+s(25)), cy, 4.5*sc, th.SwitchOff, max(1.2, 1.2*sc))
			}

			pillTop := ry + (rowH-s(24))/2
			pillBot := pillTop + s(24)
			tagRc := RECT{itemRc.Right - s(12) - tagColW, pillTop, itemRc.Right - s(12), pillBot}
			dPill := RECT{tagRc.Left - s(8) - delayColW, pillTop, tagRc.Left - s(8), pillBot}

			txtRightBound := dPill.Left - s(14)
			drawLabel(memDC, nameFont, n.Name, RECT{itemRc.Left + s(42), ry + s(7), txtRightBound, ry + s(30)}, nameCol, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)

			nodeTot := n.UpBytes + n.DownBytes
			usageLine := fmt.Sprintf("%s   ·   已用 %s (↓ %s ↑ %s)", n.EndpointSummary, humanBytes(nodeTot), humanBytes(n.DownBytes), humanBytes(n.UpBytes))
			usageCol := th.TextFaint
			if n.Selected {
				usageCol = th.TextSecondary
			} else if nodeTot > 0 {
				usageCol = th.TextMuted
			}
			drawLabel(memDC, fontSmall, usageLine, RECT{itemRc.Left + s(42), ry + s(30), txtRightBound, ry + s(50)}, usageCol, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)

			if n.Selected {
				if snap.Connected {
					gp.FillStrokeRoundRect(tagRc, float32(s(12)), th.ConnSoftBg, th.ConnSoftBorder, sc)
					drawLabel(memDC, fontTiny, "使用中", tagRc, th.ConnText, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
				} else {
					gp.FillStrokeRoundRect(tagRc, float32(s(12)), th.AccentSoftBg, th.AccentSoftBorder, sc)
					drawLabel(memDC, fontTiny, "已选线路", tagRc, th.AccentText, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
				}
			} else if isRowHover {
				gp.FillStrokeRoundRect(tagRc, float32(s(12)), th.CardBg, th.AccentSoftBorder, sc)
				drawLabel(memDC, fontTiny, "双击切换", tagRc, th.AccentText, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
			} else {
				gp.FillStrokeRoundRect(tagRc, float32(s(12)), th.TrackBg, 0, 0)
				drawLabel(memDC, fontTiny, "待选", tagRc, th.TextFaint, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
			}

			var dBg, dBorder uint32
			var dCol uintptr
			var dTxt string
			switch {
			case n.Testing:
				dBg, dBorder, dCol, dTxt = th.AccentSoftBg, th.AccentSoftBorder, th.AccentText, "测速中.."
			case isDelayHover:
				dBg, dBorder, dCol = th.AccentSoftBg, th.AccentSoftBorder, th.AccentText
				if n.DelayMS != 0 {
					dTxt = "重测"
				} else {
					dTxt = "测速"
				}
			case n.DelayMS > 0:
				if n.DelayMS >= 380 {
					dBg, dBorder, dCol = th.DelayBadBg, th.DelayBadBorder, th.DelayBadText
				} else if n.DelayMS >= 160 {
					dBg, dBorder, dCol = th.DelayMidBg, th.DelayMidBorder, th.DelayMidText
				} else {
					dBg, dBorder, dCol = th.DelayGoodBg, th.DelayGoodBorder, th.DelayGoodText
				}
				dTxt = fmt.Sprintf("%d ms", n.DelayMS)
			case n.DelayMS < 0:
				dBg, dBorder, dCol, dTxt = th.DelayBadBg, th.DelayBadBorder, th.DelayBadText, "超时"
			default:
				dBg, dBorder, dCol, dTxt = th.CardBg, th.CardBorder, th.TextMuted, "测速"
			}
			gp.FillStrokeRoundRect(dPill, float32(s(11)), dBg, dBorder, sc)
			drawLabel(memDC, fontTiny, dTxt, dPill, dCol, DT_CENTER|DT_VCENTER|DT_SINGLELINE)

			clippedDelayHit := RECT{Left: dPill.Left, Top: max(dPill.Top, listTop), Right: dPill.Right, Bottom: min(dPill.Bottom, listBottom)}
			if clippedDelayHit.Bottom > clippedDelayHit.Top {
				hitZones = append(hitZones, hitZone{id: "delay_one", arg: n.Name, rect: clippedDelayHit})
			}
			clippedHit := RECT{Left: itemRc.Left, Top: max(itemRc.Top, listTop), Right: itemRc.Right, Bottom: min(itemRc.Bottom, listBottom)}
			if clippedHit.Bottom > clippedHit.Top {
				hitZones = append(hitZones, hitZone{id: "node", arg: n.Name, rect: clippedHit})
			}
		}
		procRestoreDC.Call(memDC, savedDC)

		if maxScroll > 0 && viewH > s(24) {
			barW := max(int32(4), s(4))
			trackX := nodesCard.Right - s(10)
			gp.FillStrokeRoundRect(RECT{trackX, listTop + s(2), trackX + barW, listBottom - s(2)}, float32(barW)/2, argb(90, 148, 163, 184), 0, 0)
			thumbH := max(s(28), int32(float64(viewH)*float64(viewH)/float64(totalH)))
			thumbY := listTop + int32(float64(scrollY)/float64(maxScroll)*float64(viewH-thumbH))
			gp.FillStrokeRoundRect(RECT{trackX, thumbY, trackX + barW, thumbY + thumbH}, float32(barW)/2, argb(180, 148, 163, 184), 0, 0)
		} else if viewH-totalH >= s(54) {
			noteRc := RECT{nodesCard.Left + s(20), nodesCard.Bottom - s(32), nodesCard.Right - s(20), nodesCard.Bottom - s(10)}
			drawLabel(memDC, fontSmall, "局域网与回环地址已启用内核路由级直连保护  ·  右键节点行可编辑、复制 mirai:// 链接或删除", noteRc, th.TextFaint, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		}
	}

	// 6. 页脚
	footRc := RECT{padX + s(4), h - s(28), w - padX - s(4), h - s(6)}
	bindTag := fmt.Sprintf("127.0.0.1:%d", portNum)
	if snap.Prefs.AllowLan {
		bindTag = fmt.Sprintf("0.0.0.0:%d (局域网共享)", portNum)
	}
	geoTag := "Geo 规则待同步"
	if snap.GeoReady {
		geoTag = "官方 Geo 规则已就绪"
	}
	leftFoot := fmt.Sprintf("监听 %s   ·   %s", bindTag, geoTag)

	coreInfo := "Mihomo v1.19.36-mirai"
	if strings.TrimSpace(snap.CoreVersion) != "" {
		coreInfo = "Mihomo " + strings.TrimSpace(snap.CoreVersion)
	}
	verLine := fmt.Sprintf("Mirai v%s  ·  %s", clientcore.ClientVersion, coreInfo)
	verW := measureTextWidth(memDC, fontSmall, verLine) + s(8)
	verLeft := max(footRc.Left+s(160), footRc.Right-verW)

	drawLabel(memDC, fontSmall, leftFoot, RECT{footRc.Left, footRc.Top, max(footRc.Left+s(60), verLeft-s(16)), footRc.Bottom}, th.TextFaint, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)
	drawLabel(memDC, fontSmall, verLine, RECT{verLeft, footRc.Top, footRc.Right, footRc.Bottom}, th.TextFaint, DT_RIGHT|DT_VCENTER|DT_SINGLELINE)
}

func paintGhostActionBtn(memDC uintptr, gp gpCanvas, th uiTheme, rc RECT, label string, hovered bool, sc float32, s func(int32) int32, drawIco func(cx, cy float32, col uint32)) {
	fill, border, txtCol := th.SubtleBg, th.CardBorder, th.TextSecondary
	icoCol := argb(255, 100, 116, 139)
	if th.IsDark {
		icoCol = argb(255, 148, 163, 184)
	}
	if hovered {
		fill, border, txtCol, icoCol = th.AccentSoftBg, th.AccentSoftBorder, th.AccentText, th.Accent2
	}
	gp.FillStrokeRoundRect(rc, float32(s(10)), fill, border, sc)
	drawIco(float32(rc.Left+s(16)), float32(rc.Top+rc.Bottom)/2, icoCol)
	drawLabel(memDC, fontSmall, label, RECT{rc.Left + s(24), rc.Top, rc.Right - s(6), rc.Bottom}, txtCol, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
}

func humanBytes(n int64) string {
	if n <= 0 {
		return "0 B"
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	v := float64(n)
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}

func defaultIfEmpty(s, fb string) string {
	if strings.TrimSpace(s) == "" {
		return fb
	}
	return s
}
