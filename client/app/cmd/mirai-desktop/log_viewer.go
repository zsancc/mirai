//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"github.com/zsancc/mirai/client/internal/clientcore"
)

const (
	logViewerTimerID = 1
	idEditLogSearch  = 2101
	idEditLogView    = 2102
)

type logViewerDialog struct {
	hwnd    uintptr
	engine  *clientcore.Engine
	logPath string
	logDir  string
	icon    uintptr

	fontBold   uintptr
	fontBody   uintptr
	fontSmall  uintptr
	fontTiny   uintptr
	fontMono   uintptr
	fontDPI    uint32
	pendingDPI uint32

	brushTermBg uintptr

	edSearch uintptr
	edLog    uintptr

	levelFilter string // "" | "info" | "warn" | "error"
	keyword     string
	autoFollow  bool

	lastSize      int64
	lastModNano   int64
	lastRendered  string
	totalBytes    int64
	totalLines    int
	matchLines    int
	truncated     bool
	statusHint    string
	statusHintEnd time.Time

	zones     []hitZone
	hoverZone string
}

type logViewerLayout struct {
	padX      int32
	topCard   RECT
	searchBox RECT
	clearBox  RECT
	termCard  RECT
	footRc    RECT
}

var (
	activeLogViewer        *logViewerDialog
	logViewerClassReg      bool
	logViewerTestPathReady string // 仅测试注入自定义日志路径时使用
)

func computeLogViewerLayout(w, h int32, s func(int32) int32) logViewerLayout {
	padX := s(18)
	topCard := RECT{padX, s(14), w - padX, s(112)}
	searchBox := RECT{topCard.Left + s(14), topCard.Top + s(54), topCard.Right - s(14), topCard.Top + s(88)}
	clearBox := RECT{searchBox.Right - s(56), searchBox.Top + s(4), searchBox.Right - s(6), searchBox.Bottom - s(4)}
	termCard := RECT{padX, topCard.Bottom + s(12), w - padX, max(topCard.Bottom+s(140), h-s(36))}
	footRc := RECT{padX + s(4), h - s(30), w - padX - s(4), h - s(6)}
	return logViewerLayout{
		padX:      padX,
		topCard:   topCard,
		searchBox: searchBox,
		clearBox:  clearBox,
		termCard:  termCard,
		footRc:    footRc,
	}
}

func (d *logViewerDialog) ensureFonts(dpi uint32) {
	if d == nil {
		return
	}
	if dpi < 96 {
		dpi = 96
	}
	if d.fontDPI == dpi && d.fontMono != 0 {
		return
	}
	oldFonts := []uintptr{d.fontBold, d.fontBody, d.fontSmall, d.fontTiny, d.fontMono}
	s := func(v int32) int32 { return scalePxForDPI(dpi, v) }

	d.fontBold = createUIFont(s(13), 600, "Microsoft YaHei UI")
	d.fontBody = createUIFont(s(13), 400, "Microsoft YaHei UI")
	d.fontSmall = createUIFont(s(12), 400, "Microsoft YaHei UI")
	d.fontTiny = createUIFont(s(11), 600, "Microsoft YaHei UI")
	d.fontMono = createUIFont(s(12), 400, "Consolas")
	d.fontDPI = dpi

	if d.edSearch != 0 && d.fontBody != 0 {
		procSendMessageW.Call(d.edSearch, WM_SETFONT, d.fontBody, 0)
	}
	if d.edLog != 0 && d.fontMono != 0 {
		procSendMessageW.Call(d.edLog, WM_SETFONT, d.fontMono, 0)
	}
	for _, f := range oldFonts {
		if f != 0 {
			procDeleteObject.Call(f)
		}
	}
}

func openLogViewerWindow(parentHwnd uintptr, engine *clientcore.Engine) {
	if activeLogViewer != nil && activeLogViewer.hwnd != 0 {
		procShowWindow.Call(activeLogViewer.hwnd, SW_RESTORE)
		dpi := windowDPI(activeLogViewer.hwnd)
		activeLogViewer.ensureFonts(dpi)
		s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
		ensureWindowOnScreen(activeLogViewer.hwnd, s(680), s(440))
		layoutLogViewerControls(activeLogViewer)
		activeLogViewer.reloadLog(true)
		procSetForegroundWindow.Call(activeLogViewer.hwnd)
		procInvalidateRect.Call(activeLogViewer.hwnd, 0, 0)
		return
	}

	initSharedBrushes()
	hInst, _, _ := procGetModuleHandleW.Call(0)
	clsName := utf16Ptr("MiraiLogViewerWnd")
	icon := createBrandAppIcon()
	if !logViewerClassReg {
		cursor, _, _ := procLoadCursorW.Call(0, IDC_ARROW)
		wcx := WNDCLASSEXW{
			Size:       uint32(unsafe.Sizeof(WNDCLASSEXW{})),
			WndProc:    syscall.NewCallback(logViewerWndProc),
			Instance:   hInst,
			Icon:       icon,
			Cursor:     cursor,
			Background: brushCanvas,
			ClassName:  clsName,
			IconSm:     icon,
		}
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wcx)))
		logViewerClassReg = true
	}

	initDPI := windowDPI(parentHwnd)
	sInit := func(v int32) int32 { return scalePxForDPI(initDPI, v) }
	winW, winH := sInit(920), sInit(620)
	wx, wy := centerWindowRect(parentHwnd, winW, winH)

	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(utf16Ptr("Mirai · 内核运行日志"))),
		WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,
		uintptr(wx), uintptr(wy), uintptr(winW), uintptr(winH),
		parentHwnd, 0, hInst, 0,
	)
	if hwnd == 0 {
		if icon != 0 {
			procDestroyIcon.Call(icon)
		}
		return
	}
	th := currentTheme()
	applyWin11WindowTheme(hwnd, th.CaptionRGB, th.CaptionTextRGB, th.IsDark)
	if icon != 0 {
		procSendMessageW.Call(hwnd, WM_SETICON, ICON_SMALL, icon)
		procSendMessageW.Call(hwnd, WM_SETICON, ICON_BIG, icon)
	}

	actualDPI := windowDPI(hwnd)
	if actualDPI != initDPI {
		winW, winH = scalePxForDPI(actualDPI, 920), scalePxForDPI(actualDPI, 620)
		wx, wy = centerWindowRect(parentHwnd, winW, winH)
		procMoveWindow.Call(hwnd, uintptr(wx), uintptr(wy), uintptr(winW), uintptr(winH), 1)
	}

	logPath := logViewerTestPathReady
	if logPath == "" {
		if engine != nil {
			logPath = engine.Paths().CoreLogFile
		} else {
			logPath = clientcore.ResolvePaths("").CoreLogFile
		}
	}

	termBrush, _, _ := procCreateSolidBrush.Call(rgb(15, 23, 42))
	dlg := &logViewerDialog{
		hwnd:        hwnd,
		engine:      engine,
		logPath:     logPath,
		logDir:      filepath.Dir(logPath),
		icon:        icon,
		brushTermBg: termBrush,
		autoFollow:  true,
		lastSize:    -1,
		lastModNano: -1,
	}
	dlg.ensureFonts(actualDPI)
	activeLogViewer = dlg

	dlg.edSearch, _, _ = procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(utf16Ptr("EDIT"))),
		uintptr(unsafe.Pointer(utf16Ptr(""))),
		WS_CHILD|WS_VISIBLE|WS_TABSTOP|ES_AUTOHSCROLL,
		0, 0, 200, 22,
		hwnd, idEditLogSearch, hInst, 0,
	)
	procSendMessageW.Call(dlg.edSearch, WM_SETFONT, dlg.fontBody, 1)
	setEditCueBanner(dlg.edSearch, "按关键字实时筛选（支持空格多词，如 cloudflare udp / mieru / error）")

	dlg.edLog, _, _ = procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(utf16Ptr("EDIT"))),
		uintptr(unsafe.Pointer(utf16Ptr(""))),
		WS_CHILD|WS_VISIBLE|WS_VSCROLL|ES_MULTILINE|ES_READONLY|ES_AUTOVSCROLL,
		0, 0, 400, 300,
		hwnd, idEditLogView, hInst, 0,
	)
	procSendMessageW.Call(dlg.edLog, WM_SETFONT, dlg.fontMono, 1)
	// 将只读多行 EDIT 默认 30KB 文本上限扩展至 2MB，防止日志截断
	procSendMessageW.Call(dlg.edLog, EM_SETLIMITTEXT, 2*1024*1024, 0)
	if procSetWindowTheme.Find() == nil {
		_, _, _ = procSetWindowTheme.Call(dlg.edLog, uintptr(unsafe.Pointer(utf16Ptr("DarkMode_Explorer"))), 0)
	}

	layoutLogViewerControls(dlg)
	dlg.reloadLog(true)
	procSetTimer.Call(hwnd, logViewerTimerID, 800, 0)

	procShowWindow.Call(hwnd, SW_SHOWNORMAL)
	procUpdateWindow.Call(hwnd)
}

func closeLogViewerIfOpen() {
	if activeLogViewer != nil && activeLogViewer.hwnd != 0 {
		procDestroyWindow.Call(activeLogViewer.hwnd)
	}
}

func layoutLogViewerControls(d *logViewerDialog) {
	if d == nil || d.hwnd == 0 {
		return
	}
	dpi := windowDPI(d.hwnd)
	d.ensureFonts(dpi)
	var rc RECT
	procGetClientRect.Call(d.hwnd, uintptr(unsafe.Pointer(&rc)))
	w := rc.Right - rc.Left
	h := rc.Bottom - rc.Top
	if w <= 0 || h <= 0 {
		return
	}
	s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
	L := computeLogViewerLayout(w, h, s)

	if d.edSearch != 0 {
		bh := L.searchBox.Bottom - L.searchBox.Top
		eh := s(19)
		top := L.searchBox.Top + max(s(4), (bh-eh)/2)
		rightPad := s(12)
		if strings.TrimSpace(d.keyword) != "" {
			rightPad = s(64)
		}
		procMoveWindow.Call(
			d.edSearch,
			uintptr(L.searchBox.Left+s(12)),
			uintptr(top),
			uintptr(max(s(40), L.searchBox.Right-L.searchBox.Left-s(12)-rightPad)),
			uintptr(eh),
			1,
		)
	}
	if d.edLog != 0 {
		pad := s(10)
		procMoveWindow.Call(
			d.edLog,
			uintptr(L.termCard.Left+pad),
			uintptr(L.termCard.Top+pad),
			uintptr(max(s(40), L.termCard.Right-L.termCard.Left-pad*2)),
			uintptr(max(s(40), L.termCard.Bottom-L.termCard.Top-pad*2)),
			1,
		)
	}
}

func (d *logViewerDialog) setHint(msg string, dur time.Duration) {
	d.statusHint = msg
	d.statusHintEnd = time.Now().Add(dur)
	if d.hwnd != 0 {
		procInvalidateRect.Call(d.hwnd, 0, 0)
	}
}

func (d *logViewerDialog) reloadLog(force bool) {
	if d == nil || d.edLog == 0 {
		return
	}
	if !force {
		st, err := os.Stat(d.logPath)
		var curSize, curMod int64
		if err == nil {
			curSize = st.Size()
			curMod = st.ModTime().UnixNano()
		}
		if curSize == d.lastSize && curMod == d.lastModNano {
			if d.statusHint != "" && time.Now().After(d.statusHintEnd) {
				d.statusHint = ""
				procInvalidateRect.Call(d.hwnd, 0, 0)
			}
			return
		}
	}

	snap, err := clientcore.ReadCoreLog(d.logPath, clientcore.DefaultLogTailBytes, d.levelFilter, d.keyword)
	if err != nil {
		d.totalBytes = 0
		d.totalLines = 0
		d.matchLines = 0
		d.truncated = false
		msg := fmt.Sprintf("读取内核日志失败: %v", err)
		if msg != d.lastRendered {
			d.lastRendered = msg
			setControlText(d.edLog, msg)
		}
		procInvalidateRect.Call(d.hwnd, 0, 0)
		return
	}

	d.lastSize = snap.TotalBytes
	d.lastModNano = snap.ModTime.UnixNano()
	d.totalBytes = snap.TotalBytes
	d.totalLines = snap.TotalLines
	d.matchLines = snap.MatchLines
	d.truncated = snap.Truncated

	var display string
	switch {
	case snap.TotalBytes == 0:
		display = "暂无运行日志。\r\n\r\n开启代理连接或执行节点测速后，Mihomo 内核的实时连接、分流与报错日志会同步显示在此处。"
	case snap.Content == "":
		display = "当前筛选条件下没有匹配的日志记录（可切换上方级别标签或清空搜索关键字）。"
	default:
		display = strings.ReplaceAll(snap.Content, "\n", "\r\n")
	}

	if display != d.lastRendered {
		d.lastRendered = display
		setControlText(d.edLog, display)
		if d.autoFollow && snap.Content != "" {
			endPos := uintptr(len([]rune(display)))
			if u16, err := syscall.UTF16FromString(display); err == nil && len(u16) > 0 {
				endPos = uintptr(len(u16) - 1)
			}
			procSendMessageW.Call(d.edLog, EM_SETSEL, endPos, endPos)
			procSendMessageW.Call(d.edLog, EM_SCROLLCARET, 0, 0)
		}
	}
	procInvalidateRect.Call(d.hwnd, 0, 0)
}

func logViewerWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	d := activeLogViewer
	switch msg {
	case WM_ERASEBKGND:
		return 1

	case WM_GETMINMAXINFO:
		if lParam != 0 {
			var dpi uint32
			if d != nil && d.hwnd == hwnd && d.pendingDPI >= 96 {
				dpi = d.pendingDPI
			} else {
				dpi = windowDPI(hwnd)
			}
			s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
			setMinTrackSize(lParam, s(680), s(440))
			return 0
		}

	case WM_DPICHANGED:
		newDPI := uint32(wParam & 0xffff)
		if newDPI < 96 {
			newDPI = windowDPI(hwnd)
		}
		if d != nil && d.hwnd == hwnd {
			d.ensureFonts(newDPI)
		}
		s := func(v int32) int32 { return scalePxForDPI(newDPI, v) }
		if lParam != 0 {
			if d != nil && d.hwnd == hwnd {
				d.pendingDPI = newDPI
			}
			applySuggestedDPIRect(hwnd, lParam, s(680), s(440))
			if d != nil && d.hwnd == hwnd {
				d.pendingDPI = 0
			}
		}
		if d != nil && d.hwnd == hwnd {
			layoutLogViewerControls(d)
			procInvalidateRect.Call(hwnd, 0, 0)
		}
		return 0

	case WM_DISPLAYCHANGE:
		dpi := windowDPI(hwnd)
		if d != nil && d.hwnd == hwnd {
			d.ensureFonts(dpi)
		}
		s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
		ensureWindowOnScreen(hwnd, s(680), s(440))
		if d != nil && d.hwnd == hwnd {
			layoutLogViewerControls(d)
			procInvalidateRect.Call(hwnd, 0, 0)
		}
		return 0

	case WM_SIZE:
		if d != nil && d.hwnd == hwnd {
			layoutLogViewerControls(d)
			procInvalidateRect.Call(hwnd, 0, 0)
		}
		return 0

	case WM_TIMER:
		if d != nil && d.hwnd == hwnd && wParam == logViewerTimerID {
			if d.autoFollow {
				d.reloadLog(false)
			} else if d.statusHint != "" && time.Now().After(d.statusHintEnd) {
				d.statusHint = ""
				procInvalidateRect.Call(hwnd, 0, 0)
			}
		}
		return 0

	case WM_CTLCOLOREDIT:
		initSharedBrushes()
		th := currentTheme()
		procSetTextColor.Call(wParam, th.InputTextRGB)
		focus, _, _ := procGetFocus.Call()
		if focus != 0 && focus == lParam {
			procSetBkColor.Call(wParam, th.InputFocusRGB)
			return brushInputFocus
		}
		procSetBkColor.Call(wParam, th.InputIdleRGB)
		return brushInputIdle

	case WM_CTLCOLORSTATIC:
		// 只读多行 EDIT 控件通过 WM_CTLCOLORSTATIC 渲染深邃暗色控制台背景
		if d != nil && lParam == d.edLog && d.brushTermBg != 0 {
			procSetTextColor.Call(wParam, rgb(226, 232, 240))
			procSetBkColor.Call(wParam, rgb(15, 23, 42))
			return d.brushTermBg
		}

	case WM_SETCURSOR:
		if d != nil && wParam == hwnd && (lParam&0xffff) == HTCLIENT && d.hoverZone != "" {
			curID := uintptr(IDC_HAND)
			if d.hoverZone == "focus_search:" {
				curID = IDC_IBEAM
			}
			cur, _, _ := procLoadCursorW.Call(0, curID)
			procSetCursor.Call(cur)
			return 1
		}

	case WM_MOUSEMOVE:
		if d != nil && d.hwnd == hwnd {
			x := int32(int16(lParam & 0xffff))
			y := int32(int16((lParam >> 16) & 0xffff))
			found := ""
			for _, z := range d.zones {
				if z.rect.Contains(x, y) {
					found = z.id + ":" + z.arg
					break
				}
			}
			if found != d.hoverZone {
				d.hoverZone = found
				procInvalidateRect.Call(hwnd, 0, 0)
			}
		}
		return 0

	case WM_LBUTTONUP:
		if d != nil && d.hwnd == hwnd {
			x := int32(int16(lParam & 0xffff))
			y := int32(int16((lParam >> 16) & 0xffff))
			for _, z := range d.zones {
				if z.rect.Contains(x, y) {
					handleLogViewerClick(d, z)
					return 0
				}
			}
		}
		return 0

	case WM_COMMAND:
		if d != nil && d.hwnd == hwnd {
			ctrlID := int(wParam & 0xffff)
			notifyCode := int((wParam >> 16) & 0xffff)
			if ctrlID == idEditLogSearch {
				if notifyCode == EN_CHANGE {
					nextKw := getControlText(d.edSearch)
					if nextKw != d.keyword {
						hadKw := strings.TrimSpace(d.keyword) != ""
						hasKw := strings.TrimSpace(nextKw) != ""
						d.keyword = nextKw
						if hadKw != hasKw {
							layoutLogViewerControls(d)
						}
						d.reloadLog(true)
					}
					return 0
				}
				if notifyCode == EN_SETFOCUS || notifyCode == EN_KILLFOCUS {
					procInvalidateRect.Call(d.edSearch, 0, 1)
					procInvalidateRect.Call(hwnd, 0, 0)
					return 0
				}
			}
		}
		return 0

	case WM_PAINT:
		if d != nil && d.hwnd == hwnd {
			paintLogViewerWindow(d)
			return 0
		}

	case WM_DESTROY:
		procKillTimer.Call(hwnd, logViewerTimerID)
		if d != nil && d.hwnd == hwnd {
			for _, f := range []uintptr{d.fontBold, d.fontBody, d.fontSmall, d.fontTiny, d.fontMono} {
				if f != 0 {
					procDeleteObject.Call(f)
				}
			}
			if d.brushTermBg != 0 {
				procDeleteObject.Call(d.brushTermBg)
				d.brushTermBg = 0
			}
			if d.icon != 0 {
				procDestroyIcon.Call(d.icon)
				d.icon = 0
			}
			activeLogViewer = nil
		}
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

func handleLogViewerClick(d *logViewerDialog, z hitZone) {
	switch z.id {
	case "level":
		if d.levelFilter != z.arg {
			d.levelFilter = z.arg
			d.reloadLog(true)
		}
	case "follow":
		d.autoFollow = !d.autoFollow
		if d.autoFollow {
			d.reloadLog(true)
			d.setHint("已开启实时追踪", 2*time.Second)
		} else {
			d.setHint("已暂停自动滚屏（方便翻查历史）", 2500*time.Millisecond)
		}
	case "refresh":
		d.reloadLog(true)
		d.setHint("已刷新最新日志", 2*time.Second)
	case "copy":
		txt := d.lastRendered
		if copyTextToClipboard(d.hwnd, txt) {
			if d.matchLines > 0 {
				d.setHint(fmt.Sprintf("已复制 %d 行日志到剪贴板", d.matchLines), 2500*time.Millisecond)
			} else {
				d.setHint("已复制当前显示内容到剪贴板", 2500*time.Millisecond)
			}
		} else {
			d.setHint("写入剪贴板失败", 2500*time.Millisecond)
		}
	case "clear":
		ans, _, _ := procMessageBoxW.Call(
			d.hwnd,
			uintptr(unsafe.Pointer(utf16Ptr("确定要清空当前 Mihomo 运行日志 (mihomo.log) 吗？"))),
			uintptr(unsafe.Pointer(utf16Ptr("清空运行日志"))),
			MB_YESNO|MB_ICONWARNING,
		)
		if ans == IDYES {
			if err := clientcore.ClearCoreLog(d.logPath); err != nil {
				d.setHint(fmt.Sprintf("清空失败: %v", err), 3*time.Second)
			} else {
				d.lastSize = -1
				d.lastModNano = -1
				d.reloadLog(true)
				d.setHint("日志文件已清空", 2500*time.Millisecond)
			}
		}
	case "open_dir":
		if d.logDir != "" {
			verb, _ := syscall.UTF16PtrFromString("open")
			dir, _ := syscall.UTF16PtrFromString(d.logDir)
			_ = windows.ShellExecute(windows.Handle(d.hwnd), verb, dir, nil, nil, SW_SHOWNORMAL)
		}
	case "clear_search":
		setControlText(d.edSearch, "")
		d.keyword = ""
		layoutLogViewerControls(d)
		d.reloadLog(true)
	case "focus_search":
		if d.edSearch != 0 {
			procSetFocus.Call(d.edSearch)
		}
	}
}

func paintLogViewerWindow(d *logViewerDialog) {
	var ps PAINTSTRUCT
	hdc, _, _ := procBeginPaint.Call(d.hwnd, uintptr(unsafe.Pointer(&ps)))
	defer procEndPaint.Call(d.hwnd, uintptr(unsafe.Pointer(&ps)))

	var rc RECT
	procGetClientRect.Call(d.hwnd, uintptr(unsafe.Pointer(&rc)))
	w := rc.Right - rc.Left
	h := rc.Bottom - rc.Top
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

	gp := newGPCanvas(memDC)
	defer gp.Close()

	dpi := windowDPI(d.hwnd)
	d.ensureFonts(dpi)
	sc := float32(scaleForDPI(dpi))
	s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
	L := computeLogViewerLayout(w, h, s)
	focus, _, _ := procGetFocus.Call()
	d.zones = d.zones[:0]

	th := currentTheme()

	// 1. 随当前主题渲染画布渐变
	gp.FillGradientRoundRect(RECT{0, 0, w, h}, 0, th.CanvasTop, th.CanvasBottom, true)

	// 2. 顶部工具栏卡片
	gp.DrawCard(L.topCard, float32(s(14)), th.CardBg, th.CardBorder, sc)

	row1Top := L.topCard.Top + s(12)
	row1Bot := row1Top + s(32)

	curR := L.topCard.Right - s(14)
	btnGap := s(7)
	addActionBtn := func(id, label string, active, danger bool) RECT {
		bw := max(s(54), measureTextWidth(memDC, d.fontSmall, label)+s(22))
		bRc := RECT{curR - bw, row1Top, curR, row1Bot}
		curR = bRc.Left - btnGap

		fill := th.SubtleBg
		border := th.CardBorder
		txtCol := th.TextSecondary
		if active {
			fill = th.ConnSoftBg
			border = th.ConnSoftBorder
			txtCol = th.ConnText
		} else if danger {
			fill = th.DangerBg
			border = th.DangerBorder
			txtCol = th.DangerText
		}
		if d.hoverZone == id+":" {
			if active {
				fill = th.AccentSoftBg
				border = th.AccentSoftBorder
			} else if danger {
				fill = th.DangerHoverBg
			} else {
				fill = th.AccentSoftBg
				border = th.AccentSoftBorder
				txtCol = th.AccentText
			}
		}
		gp.FillStrokeRoundRect(bRc, float32(s(9)), fill, border, sc)
		drawLabel(memDC, d.fontSmall, label, bRc, txtCol, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		d.zones = append(d.zones, hitZone{id: id, rect: bRc})
		return bRc
	}

	addActionBtn("open_dir", "打开目录", false, false)
	addActionBtn("clear", "清空", false, true)
	addActionBtn("copy", "复制", false, false)
	addActionBtn("refresh", "刷新", false, false)
	followLabel := "实时追踪"
	if d.autoFollow {
		followLabel = "● 实时追踪"
	}
	addActionBtn("follow", followLabel, d.autoFollow, false)

	levels := []segOption{
		{val: "", label: "全部"},
		{val: "info", label: "INFO"},
		{val: "warn", label: "WARN"},
		{val: "error", label: "ERROR"},
	}
	segTrackRight := min(L.topCard.Left+s(14)+s(276), curR-s(8))
	if segTrackRight > L.topCard.Left+s(170) {
		track := RECT{L.topCard.Left + s(14), row1Top, segTrackRight, row1Bot}
		gp.FillStrokeRoundRect(track, float32(s(9)), th.TrackBg, th.CardBorder, sc)
		pad := s(3)
		innerW := (track.Right - track.Left) - pad*2
		segW := innerW / int32(len(levels))
		for i, opt := range levels {
			left := track.Left + pad + int32(i)*segW
			right := left + segW
			if i == len(levels)-1 {
				right = track.Right - pad
			}
			segRc := RECT{left, track.Top + pad, right, track.Bottom - pad}
			if opt.val == d.levelFilter {
				c1, c2 := th.Accent1, th.Accent2
				if opt.val == "warn" {
					c1, c2 = argb(255, 245, 158, 11), argb(255, 217, 119, 6)
				} else if opt.val == "error" {
					c1, c2 = argb(255, 239, 68, 68), argb(255, 220, 38, 38)
				}
				gp.FillGradientRoundRect(segRc, float32(s(7)), c1, c2, true)
				drawLabel(memDC, d.fontTiny, opt.label, segRc, rgb(255, 255, 255), DT_CENTER|DT_VCENTER|DT_SINGLELINE)
			} else {
				col := th.TextMuted
				if d.hoverZone == "level:"+opt.val {
					col = th.TextPrimary
				}
				drawLabel(memDC, d.fontTiny, opt.label, segRc, col, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
			}
			d.zones = append(d.zones, hitZone{id: "level", arg: opt.val, rect: segRc})
		}
	}

	gp.DrawInputBox(L.searchBox, float32(s(10)), focus != 0 && focus == d.edSearch, sc)
	if strings.TrimSpace(d.keyword) != "" {
		clrFill := th.TrackBg
		clrCol := th.TextMuted
		if d.hoverZone == "clear_search:" {
			clrFill = th.SubtleHoverBg
			clrCol = th.TextPrimary
		}
		gp.FillStrokeRoundRect(L.clearBox, float32(s(7)), clrFill, 0, 0)
		drawLabel(memDC, d.fontTiny, "清除", L.clearBox, clrCol, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		d.zones = append(d.zones, hitZone{id: "clear_search", rect: L.clearBox})
	}
	d.zones = append(d.zones, hitZone{id: "focus_search", rect: L.searchBox})

	// 3. 深邃暗蓝终端日志卡片外框
	gp.DrawCard(L.termCard, float32(s(14)), argb(255, 15, 23, 42), th.CardBorder, sc)

	// 4. 底部对称状态栏
	leftStat := fmt.Sprintf("%s  ·  %s  ·  显示 %d / %d 行", filepath.Base(d.logPath), humanBytes(d.totalBytes), d.matchLines, d.totalLines)
	if d.truncated {
		leftStat += "（尾部最新 256 KB）"
	}
	rightStat := "实时追踪暂停 · 点击「刷新」或开启追踪"
	rightCol := th.TextFaint
	if d.statusHint != "" && time.Now().Before(d.statusHintEnd) {
		rightStat = d.statusHint
		rightCol = th.AccentText
	} else if d.autoFollow {
		rightStat = "实时追踪中（每 0.8 秒自动更新）"
		rightCol = th.ConnText
	}
	rightW := measureTextWidth(memDC, d.fontSmall, rightStat) + s(8)
	rightLeft := max(L.footRc.Left+s(180), L.footRc.Right-rightW)
	drawLabel(memDC, d.fontSmall, leftStat, RECT{L.footRc.Left, L.footRc.Top, max(L.footRc.Left+s(80), rightLeft-s(16)), L.footRc.Bottom}, th.TextMuted, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)
	drawLabel(memDC, d.fontSmall, rightStat, RECT{rightLeft, L.footRc.Top, L.footRc.Right, L.footRc.Bottom}, rightCol, DT_RIGHT|DT_VCENTER|DT_SINGLELINE)

	procBitBlt.Call(hdc, 0, 0, uintptr(w), uintptr(h), memDC, 0, 0, SRCCOPY)
}
