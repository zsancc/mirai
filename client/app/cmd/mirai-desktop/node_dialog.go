//go:build windows

package main

import (
	"fmt"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/zsancc/mirai/client/internal/clientcore"
	"github.com/zsancc/mirai/client/internal/sharelink"
)

// nodeDialog 提供 Win32 原生节点管理弹窗：
//   - Tab 0：粘贴导入（支持单条/多行 mirai:// 分享链接、Base64 或标准 Mihomo 节点 YAML）
//   - Tab 1：添加 / 编辑 Mirai 节点表单（完整参数 + 导出分享链接 + 删除）
type nodeDialog struct {
	hwnd      uintptr
	engine    *clientcore.Engine
	icon      uintptr
	editID    string // 非空表示编辑已有节点
	activeTab int    // 0=链接/YAML导入, 1=表单填写/编辑

	fontH2    uintptr
	fontBold  uintptr
	fontBody  uintptr
	fontSmall uintptr
	fontTiny  uintptr
	fontMono  uintptr
	fontDPI   uint32

	// Tab 0
	edImport uintptr

	// Tab 1
	edName     uintptr
	edServer   uintptr
	edPort     uintptr
	edUDPPort  uintptr
	edUDPPorts uintptr
	edPubKey   uintptr
	edUserID   uintptr
	edPSK      uintptr
	edSeed     uintptr
	edMTU      uintptr

	transport string // "auto" | "udp" | "tcp"
	cipher    string // "aes-256-gcm" | "chacha20-poly1305"
	udpCC     string // "mirai" | "brutal"

	zones     []hitZone
	hoverZone string
}

type nodeDialogLayout struct {
	padX      int32
	footTop   int32
	tabBar    RECT
	// Tab 0
	importBox RECT
	btnPaste  RECT
	// Tab 1
	nameBox    RECT
	serverBox  RECT
	portBox    RECT
	udpPortBox RECT
	hopsBox    RECT
	transTrack RECT
	pubKeyBox  RECT
	userIDBox  RECT
	pskBox     RECT
	seedBox    RECT
	mtuBox     RECT
	ccTrack    RECT
	cipherTrk  RECT
	// Footer
	btnCopyLink RECT
	btnDelete   RECT
	btnCancel   RECT
	btnSubmit   RECT
}

var (
	activeNodeDlg      *nodeDialog
	nodeDlgClassReg    bool
)

func computeNodeDialogLayout(w, h int32, s func(int32) int32) nodeDialogLayout {
	var L nodeDialogLayout
	L.padX = s(22)
	L.footTop = h - s(58)
	cL := L.padX
	cR := w - L.padX
	L.tabBar = RECT{cL, s(58), cR, s(92)}

	// Tab 0: 链接/YAML 批量导入
	L.btnPaste = RECT{cR - s(130), s(104), cR, s(132)}
	L.importBox = RECT{cL, s(140), cR, max(s(240), L.footTop-s(18))}

	// Tab 1: 表单
	lblW := s(96)
	rowH := s(32)
	gapY := s(10)
	y := s(106)
	halfMid := (cL + cR) / 2

	L.nameBox = RECT{cL + lblW, y, cR, y + rowH}
	y += rowH + gapY
	L.serverBox = RECT{cL + lblW, y, halfMid + s(30), y + rowH}
	L.portBox = RECT{halfMid + s(92), y, cR, y + rowH}
	y += rowH + gapY
	L.transTrack = RECT{cL + lblW, y, cR, y + rowH}
	y += rowH + gapY
	L.pubKeyBox = RECT{cL + lblW, y, cR, y + rowH}
	y += rowH + gapY
	L.userIDBox = RECT{cL + lblW, y, halfMid - s(8), y + rowH}
	L.udpPortBox = RECT{halfMid + s(92), y, cR, y + rowH}
	y += rowH + gapY
	L.pskBox = RECT{cL + lblW, y, cR, y + rowH}
	y += rowH + gapY
	L.hopsBox = RECT{cL + lblW, y, halfMid + s(16), y + rowH}
	L.mtuBox = RECT{halfMid + s(92), y, cR, y + rowH}
	y += rowH + gapY
	L.seedBox = RECT{cL + lblW, y, cR, y + rowH}
	y += rowH + gapY
	L.ccTrack = RECT{cL + lblW, y, halfMid - s(8), y + rowH}
	L.cipherTrk = RECT{halfMid + s(58), y, cR, y + rowH}

	// Footer
	L.btnCopyLink = RECT{cL, L.footTop + s(11), cL + s(132), L.footTop + s(47)}
	L.btnDelete = RECT{L.btnCopyLink.Right + s(8), L.footTop + s(11), L.btnCopyLink.Right + s(88), L.footTop + s(47)}
	L.btnCancel = RECT{cR - s(212), L.footTop + s(11), cR - s(126), L.footTop + s(47)}
	L.btnSubmit = RECT{cR - s(118), L.footTop + s(11), cR, L.footTop + s(47)}
	return L
}

func (d *nodeDialog) ensureFonts(dpi uint32) {
	if d == nil {
		return
	}
	if dpi < 96 {
		dpi = 96
	}
	if d.fontDPI == dpi && d.fontH2 != 0 {
		return
	}
	old := []uintptr{d.fontH2, d.fontBold, d.fontBody, d.fontSmall, d.fontTiny, d.fontMono}
	s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
	d.fontH2 = createUIFont(s(18), 700, "Microsoft YaHei UI")
	d.fontBold = createUIFont(s(13), 600, "Microsoft YaHei UI")
	d.fontBody = createUIFont(s(13), 400, "Microsoft YaHei UI")
	d.fontSmall = createUIFont(s(12), 400, "Microsoft YaHei UI")
	d.fontTiny = createUIFont(s(11), 600, "Microsoft YaHei UI")
	d.fontMono = createUIFont(s(12), 400, "Consolas")
	d.fontDPI = dpi

	for _, ed := range []uintptr{d.edName, d.edServer, d.edPort, d.edUDPPort, d.edUDPPorts, d.edUserID, d.edSeed, d.edMTU} {
		if ed != 0 {
			procSendMessageW.Call(ed, WM_SETFONT, d.fontBody, 0)
		}
	}
	for _, ed := range []uintptr{d.edImport, d.edPubKey, d.edPSK} {
		if ed != 0 {
			procSendMessageW.Call(ed, WM_SETFONT, d.fontMono, 0)
		}
	}
	for _, f := range old {
		if f != 0 {
			procDeleteObject.Call(f)
		}
	}
}

// openNodeDialog 打开节点导入/添加/编辑窗口。editNode 为 nil 时默认停在「链接导入」页签；非 nil 时直接进入表单编辑。
func openNodeDialog(parentHwnd uintptr, engine *clientcore.Engine, editNode *sharelink.NodeProfile) {
	if activeNodeDlg != nil && activeNodeDlg.hwnd != 0 {
		procDestroyWindow.Call(activeNodeDlg.hwnd)
	}

	initSharedBrushes()
	hInst, _, _ := procGetModuleHandleW.Call(0)
	clsName := utf16Ptr("MiraiNodeDialogWnd")
	icon := createBrandAppIcon()
	if !nodeDlgClassReg {
		cursor, _, _ := procLoadCursorW.Call(0, IDC_ARROW)
		wcx := WNDCLASSEXW{
			Size:       uint32(unsafe.Sizeof(WNDCLASSEXW{})),
			WndProc:    syscall.NewCallback(nodeDialogWndProc),
			Instance:   hInst,
			Icon:       icon,
			Cursor:     cursor,
			Background: brushCanvas,
			ClassName:  clsName,
			IconSm:     icon,
		}
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wcx)))
		nodeDlgClassReg = true
	}

	initDPI := windowDPI(parentHwnd)
	sInit := func(v int32) int32 { return scalePxForDPI(initDPI, v) }
	winW, winH := sInit(650), sInit(590)
	wx, wy := centerWindowRect(parentHwnd, winW, winH)

	title := "Mirai · 添加或导入节点"
	if editNode != nil {
		title = "Mirai · 编辑节点 - " + editNode.Name
	}
	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(utf16Ptr(title))),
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

	dlg := &nodeDialog{
		hwnd:      hwnd,
		engine:    engine,
		icon:      icon,
		transport: "auto",
		cipher:    "aes-256-gcm",
		udpCC:     "mirai",
	}
	if editNode != nil {
		dlg.editID = editNode.ID
		dlg.activeTab = 1
		if editNode.Transport != "" {
			dlg.transport = editNode.Transport
		}
		if editNode.Cipher != "" {
			dlg.cipher = editNode.Cipher
		}
		if editNode.UDPCC != "" {
			dlg.udpCC = editNode.UDPCC
		}
	}
	dlg.ensureFonts(windowDPI(hwnd))
	activeNodeDlg = dlg

	mkEdit := func(val, placeholder string, multi, mono bool) uintptr {
		style := uintptr(WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL)
		if multi {
			style = uintptr(WS_CHILD | WS_TABSTOP | ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN | WS_VSCROLL)
		}
		c, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(utf16Ptr("EDIT"))),
			uintptr(unsafe.Pointer(utf16Ptr(val))), style, 0, 0, 80, 20, hwnd, 0, hInst, 0)
		f := dlg.fontBody
		if mono {
			f = dlg.fontMono
		}
		procSendMessageW.Call(c, WM_SETFONT, f, 1)
		if !multi && placeholder != "" {
			setEditCueBanner(c, placeholder)
		}
		return c
	}

	dlg.edImport = mkEdit("", "", true, true)
	var nameVal, srvVal, portVal, udpPortVal, hopsVal, pkVal, uidVal, pskVal, seedVal, mtuVal string
	if editNode != nil {
		nameVal = editNode.Name
		srvVal = editNode.Server
		if editNode.Port > 0 {
			portVal = strconv.Itoa(editNode.Port)
		}
		if editNode.UDPPort > 0 {
			udpPortVal = strconv.Itoa(editNode.UDPPort)
		}
		hopsVal = editNode.UDPPorts
		pkVal = editNode.PublicKey
		uidVal = editNode.UserID
		pskVal = editNode.PSK
		seedVal = editNode.ObfsSeed
		if editNode.UDPMTU > 0 {
			mtuVal = strconv.Itoa(editNode.UDPMTU)
		}
	} else {
		portVal = "2012"
	}

	dlg.edName = mkEdit(nameVal, "例如：东京节点-01（留空自动命名）", false, false)
	dlg.edServer = mkEdit(srvVal, "IP 或域名（如 example.com）", false, false)
	dlg.edPort = mkEdit(portVal, "2012", false, false)
	dlg.edUDPPort = mkEdit(udpPortVal, "同 TCP 留空", false, false)
	dlg.edUDPPorts = mkEdit(hopsVal, "可选，如 55524-55526", false, false)
	dlg.edPubKey = mkEdit(pkVal, "64 位十六进制服务端公钥", false, true)
	dlg.edUserID = mkEdit(uidVal, "例如：default", false, false)
	dlg.edPSK = mkEdit(pskVal, "64 位十六进制用户 PSK", false, true)
	dlg.edSeed = mkEdit(seedVal, "可选，须与服务端 obfs_seed 一致", false, false)
	dlg.edMTU = mkEdit(mtuVal, "0=默认1350", false, false)

	layoutNodeDialogControls(dlg)
	syncNodeDialogControls(dlg)
	procShowWindow.Call(hwnd, SW_SHOWNORMAL)
	procUpdateWindow.Call(hwnd)
	if dlg.activeTab == 0 {
		procSetFocus.Call(dlg.edImport)
	} else {
		procSetFocus.Call(dlg.edName)
	}
}

func layoutNodeDialogControls(d *nodeDialog) {
	if d == nil || d.hwnd == 0 {
		return
	}
	dpi := windowDPI(d.hwnd)
	d.ensureFonts(dpi)
	var rc RECT
	procGetClientRect.Call(d.hwnd, uintptr(unsafe.Pointer(&rc)))
	w, h := rc.Right-rc.Left, rc.Bottom-rc.Top
	if w <= 0 || h <= 0 {
		return
	}
	s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
	L := computeNodeDialogLayout(w, h, s)

	placeSingle := func(ed uintptr, box RECT) {
		if ed == 0 {
			return
		}
		eh := s(19)
		top := box.Top + max(s(4), (box.Bottom-box.Top-eh)/2)
		procMoveWindow.Call(ed, uintptr(box.Left+s(10)), uintptr(top), uintptr(max(s(20), box.Right-box.Left-s(20))), uintptr(eh), 1)
	}
	procMoveWindow.Call(d.edImport, uintptr(L.importBox.Left+s(10)), uintptr(L.importBox.Top+s(10)),
		uintptr(max(s(40), L.importBox.Right-L.importBox.Left-s(20))),
		uintptr(max(s(40), L.importBox.Bottom-L.importBox.Top-s(20))), 1)

	placeSingle(d.edName, L.nameBox)
	placeSingle(d.edServer, L.serverBox)
	placeSingle(d.edPort, L.portBox)
	placeSingle(d.edUDPPort, L.udpPortBox)
	placeSingle(d.edUDPPorts, L.hopsBox)
	placeSingle(d.edPubKey, L.pubKeyBox)
	placeSingle(d.edUserID, L.userIDBox)
	placeSingle(d.edPSK, L.pskBox)
	placeSingle(d.edSeed, L.seedBox)
	placeSingle(d.edMTU, L.mtuBox)
}

func syncNodeDialogControls(d *nodeDialog) {
	if d == nil {
		return
	}
	setVis := func(ed uintptr, show bool) {
		if ed == 0 {
			return
		}
		if show {
			procShowWindow.Call(ed, SW_SHOW)
		} else {
			procShowWindow.Call(ed, SW_HIDE)
		}
	}
	setVis(d.edImport, d.activeTab == 0)
	isForm := d.activeTab == 1
	for _, ed := range []uintptr{d.edName, d.edServer, d.edPort, d.edUDPPort, d.edUDPPorts, d.edPubKey, d.edUserID, d.edPSK, d.edSeed, d.edMTU} {
		setVis(ed, isForm)
	}
}

func nodeDialogWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	d := activeNodeDlg
	switch msg {
	case WM_ERASEBKGND:
		return 1
	case WM_GETMINMAXINFO:
		if lParam != 0 {
			dpi := windowDPI(hwnd)
			s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
			setMinTrackSize(lParam, s(600), s(560))
			return 0
		}
	case WM_DPICHANGED, WM_SIZE:
		if d != nil && d.hwnd == hwnd {
			layoutNodeDialogControls(d)
			procInvalidateRect.Call(hwnd, 0, 0)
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
	case WM_SETCURSOR:
		if d != nil && wParam == hwnd && (lParam&0xffff) == HTCLIENT && d.hoverZone != "" {
			curID := uintptr(IDC_HAND)
			if strings.HasPrefix(d.hoverZone, "focus:") {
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
					handleNodeDialogClick(d, z)
					return 0
				}
			}
		}
		return 0
	case WM_COMMAND:
		notifyCode := int((wParam >> 16) & 0xffff)
		if lParam != 0 && (notifyCode == EN_SETFOCUS || notifyCode == EN_KILLFOCUS) {
			procInvalidateRect.Call(lParam, 0, 1)
			procInvalidateRect.Call(hwnd, 0, 0)
			return 0
		}
		return 0
	case WM_PAINT:
		if d != nil && d.hwnd == hwnd {
			paintNodeDialog(d)
			return 0
		}
	case WM_DESTROY:
		if d != nil && d.hwnd == hwnd {
			for _, f := range []uintptr{d.fontH2, d.fontBold, d.fontBody, d.fontSmall, d.fontTiny, d.fontMono} {
				if f != 0 {
					procDeleteObject.Call(f)
				}
			}
			if d.icon != 0 {
				procDestroyIcon.Call(d.icon)
			}
			activeNodeDlg = nil
		}
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

func handleNodeDialogClick(d *nodeDialog, z hitZone) {
	eng := d.engine
	if eng == nil {
		eng = globalEngine
	}
	switch z.id {
	case "tab":
		idx, _ := strconv.Atoi(z.arg)
		if (idx == 0 || idx == 1) && d.activeTab != idx {
			d.activeTab = idx
			syncNodeDialogControls(d)
			procInvalidateRect.Call(d.hwnd, 0, 0)
		}
	case "paste":
		txt := strings.TrimSpace(readTextFromClipboard(d.hwnd))
		if txt == "" {
			msgBox(d.hwnd, "剪贴板为空", "未在剪贴板中检测到文本，请先复制 mirai:// 链接或 Mihomo YAML 节点。", MB_ICONINFORMATION)
			return
		}
		setControlText(d.edImport, strings.ReplaceAll(txt, "\n", "\r\n"))
		procSetFocus.Call(d.edImport)
	case "transport":
		d.transport = z.arg
		procInvalidateRect.Call(d.hwnd, 0, 0)
	case "cc":
		d.udpCC = z.arg
		procInvalidateRect.Call(d.hwnd, 0, 0)
	case "cipher":
		d.cipher = z.arg
		procInvalidateRect.Call(d.hwnd, 0, 0)
	case "focus":
		target := map[string]uintptr{
			"import":  d.edImport,
			"name":    d.edName,
			"server":  d.edServer,
			"port":    d.edPort,
			"udpport": d.edUDPPort,
			"hops":    d.edUDPPorts,
			"pk":      d.edPubKey,
			"uid":     d.edUserID,
			"psk":     d.edPSK,
			"seed":    d.edSeed,
			"mtu":     d.edMTU,
		}[z.arg]
		if target != 0 {
			procSetFocus.Call(target)
		}
	case "copy_link":
		if eng != nil && d.editID != "" {
			link, err := eng.ExportNodeLink(d.editID)
			if err != nil {
				msgBox(d.hwnd, "导出失败", err.Error(), MB_ICONERROR)
				return
			}
			copyTextToClipboard(d.hwnd, link)
			msgBox(d.hwnd, "已复制分享链接", "已将 mirai:// 分享链接复制到剪贴板。", MB_ICONINFORMATION)
		}
	case "delete":
		if eng != nil && d.editID != "" {
			ans, _, _ := procMessageBoxW.Call(
				d.hwnd,
				uintptr(unsafe.Pointer(utf16Ptr("确定要删除该节点配置吗？"))),
				uintptr(unsafe.Pointer(utf16Ptr("删除节点"))),
				MB_YESNO|MB_ICONWARNING,
			)
			if ans == IDYES {
				_ = eng.DeleteNode(d.editID)
				procDestroyWindow.Call(d.hwnd)
			}
		}
	case "cancel":
		procDestroyWindow.Call(d.hwnd)
	case "submit":
		if eng == nil {
			procDestroyWindow.Call(d.hwnd)
			return
		}
		if d.activeTab == 0 {
			raw := getControlText(d.edImport)
			added, err := eng.ImportNodesText(raw)
			if err != nil {
				msgBox(d.hwnd, "导入失败", err.Error(), MB_ICONERROR)
				return
			}
			msgBox(d.hwnd, "导入成功", fmt.Sprintf("已成功导入 %d 个节点。", len(added)), MB_ICONINFORMATION)
			procDestroyWindow.Call(d.hwnd)
			return
		}

		port, _ := strconv.Atoi(strings.TrimSpace(getControlText(d.edPort)))
		udpPort, _ := strconv.Atoi(strings.TrimSpace(getControlText(d.edUDPPort)))
		mtu, _ := strconv.Atoi(strings.TrimSpace(getControlText(d.edMTU)))
		node := sharelink.NodeProfile{
			ID:        d.editID,
			Name:      strings.TrimSpace(getControlText(d.edName)),
			Type:      "mirai",
			Server:    strings.TrimSpace(getControlText(d.edServer)),
			Port:      port,
			UDPPort:   udpPort,
			UDPPorts:  strings.TrimSpace(getControlText(d.edUDPPorts)),
			Transport: d.transport,
			PublicKey: strings.TrimSpace(getControlText(d.edPubKey)),
			UserID:    strings.TrimSpace(getControlText(d.edUserID)),
			PSK:       strings.TrimSpace(getControlText(d.edPSK)),
			Cipher:    d.cipher,
			ObfsSeed:  strings.TrimSpace(getControlText(d.edSeed)),
			UDPCC:     d.udpCC,
			UDPMTU:    mtu,
		}
		if _, err := eng.AddOrUpdateNode(node); err != nil {
			msgBox(d.hwnd, "节点参数有误", err.Error(), MB_ICONERROR)
			return
		}
		procDestroyWindow.Call(d.hwnd)
	}
}

func paintNodeDialog(d *nodeDialog) {
	var ps PAINTSTRUCT
	hdc, _, _ := procBeginPaint.Call(d.hwnd, uintptr(unsafe.Pointer(&ps)))
	defer procEndPaint.Call(d.hwnd, uintptr(unsafe.Pointer(&ps)))

	var rc RECT
	procGetClientRect.Call(d.hwnd, uintptr(unsafe.Pointer(&rc)))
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

	gp := newGPCanvas(memDC)
	defer gp.Close()

	dpi := windowDPI(d.hwnd)
	d.ensureFonts(dpi)
	sc := float32(scaleForDPI(dpi))
	s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
	L := computeNodeDialogLayout(w, h, s)
	focus, _, _ := procGetFocus.Call()
	d.zones = d.zones[:0]
	th := currentTheme()

	gp.FillStrokeRoundRect(RECT{0, 0, w, L.footTop}, 0, th.ContentBg, 0, 0)
	title := "添加或导入代理节点"
	if d.editID != "" {
		title = "编辑 Mirai 节点配置"
	}
	drawLabel(memDC, d.fontH2, title, RECT{L.padX, s(14), w - L.padX, s(48)}, th.TextPrimary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)

	paintNodeSegmented(memDC, gp, th, d, L.tabBar, "tab", strconv.Itoa(d.activeTab), []segOption{
		{val: "0", label: "链接 / YAML 批量导入"},
		{val: "1", label: "Mirai 表单填写 / 编辑"},
	}, sc, s)

	if d.activeTab == 0 {
		drawLabel(memDC, d.fontSmall, "支持粘贴 mirai:// 分享链接（单条或多行）、Base64 订阅或标准 Mihomo 节点 YAML：",
			RECT{L.padX, s(106), L.btnPaste.Left - s(8), s(132)}, th.TextMuted, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)
		pFill := th.CardBg
		pBorder := th.CardBorder
		pCol := th.TextSecondary
		if d.hoverZone == "paste:" {
			pFill = th.AccentSoftBg
			pBorder = th.AccentSoftBorder
			pCol = th.AccentText
		}
		gp.FillStrokeRoundRect(L.btnPaste, float32(s(8)), pFill, pBorder, sc)
		drawLabel(memDC, d.fontSmall, "从剪贴板粘贴", L.btnPaste, pCol, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		d.zones = append(d.zones, hitZone{id: "paste", rect: L.btnPaste})

		gp.DrawInputBox(L.importBox, float32(s(10)), focus != 0 && focus == d.edImport, sc)
		d.zones = append(d.zones, hitZone{id: "focus", arg: "import", rect: L.importBox})
	} else {
		drawField := func(lbl string, box RECT, ed uintptr, key string, lblLeft int32) {
			drawLabel(memDC, d.fontSmall, lbl, RECT{lblLeft, box.Top, box.Left - s(6), box.Bottom}, th.TextSecondary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
			gp.DrawInputBox(box, float32(s(8)), focus != 0 && focus == ed, sc)
			d.zones = append(d.zones, hitZone{id: "focus", arg: key, rect: box})
		}
		halfMid := (L.padX + (w - L.padX)) / 2
		drawField("节点备注", L.nameBox, d.edName, "name", L.padX)
		drawField("服务器地址", L.serverBox, d.edServer, "server", L.padX)
		drawField("端口", L.portBox, d.edPort, "port", halfMid+s(40))

		drawLabel(memDC, d.fontSmall, "传输模式", RECT{L.padX, L.transTrack.Top, L.transTrack.Left - s(6), L.transTrack.Bottom}, th.TextSecondary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
		paintNodeSegmented(memDC, gp, th, d, L.transTrack, "transport", d.transport, []segOption{
			{val: "auto", label: "Auto (UDP优先)"},
			{val: "udp", label: "仅 UDP"},
			{val: "tcp", label: "仅 TCP"},
		}, sc, s)

		drawField("服务端公钥", L.pubKeyBox, d.edPubKey, "pk", L.padX)
		drawField("用户 ID", L.userIDBox, d.edUserID, "uid", L.padX)
		drawField("UDP 端口", L.udpPortBox, d.edUDPPort, "udpport", halfMid+s(16))
		drawField("用户 PSK", L.pskBox, d.edPSK, "psk", L.padX)
		drawField("多口跳跃", L.hopsBox, d.edUDPPorts, "hops", L.padX)
		drawField("UDP MTU", L.mtuBox, d.edMTU, "mtu", halfMid+s(26))
		drawField("混淆种子", L.seedBox, d.edSeed, "seed", L.padX)

		drawLabel(memDC, d.fontSmall, "UDP 流控", RECT{L.padX, L.ccTrack.Top, L.ccTrack.Left - s(6), L.ccTrack.Bottom}, th.TextSecondary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
		paintNodeSegmented(memDC, gp, th, d, L.ccTrack, "cc", d.udpCC, []segOption{
			{val: "mirai", label: "Mirai-CC"},
			{val: "brutal", label: "Brutal"},
		}, sc, s)

		drawLabel(memDC, d.fontSmall, "加密", RECT{halfMid + s(8), L.cipherTrk.Top, L.cipherTrk.Left - s(4), L.cipherTrk.Bottom}, th.TextSecondary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
		paintNodeSegmented(memDC, gp, th, d, L.cipherTrk, "cipher", d.cipher, []segOption{
			{val: "aes-256-gcm", label: "AES-GCM"},
			{val: "chacha20-poly1305", label: "ChaCha20"},
		}, sc, s)
	}

	// Footer
	gp.FillStrokeRoundRect(RECT{0, L.footTop, w, h}, 0, th.FooterBg, 0, 0)
	gp.FillStrokeRoundRect(RECT{0, L.footTop, w, L.footTop + max(1, s(1))}, 0, th.CardBorder, 0, 0)

	if d.editID != "" {
		cpFill, cpBorder, cpCol := th.CardBg, th.CardBorder, th.TextSecondary
		if d.hoverZone == "copy_link:" {
			cpFill, cpBorder, cpCol = th.AccentSoftBg, th.AccentSoftBorder, th.AccentText
		}
		gp.FillStrokeRoundRect(L.btnCopyLink, float32(s(10)), cpFill, cpBorder, sc)
		drawLabel(memDC, d.fontSmall, "复制 mirai:// 链接", L.btnCopyLink, cpCol, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		d.zones = append(d.zones, hitZone{id: "copy_link", rect: L.btnCopyLink})

		delFill := th.DangerBg
		if d.hoverZone == "delete:" {
			delFill = th.DangerHoverBg
		}
		gp.FillStrokeRoundRect(L.btnDelete, float32(s(10)), delFill, th.DangerBorder, sc)
		drawLabel(memDC, d.fontSmall, "删除", L.btnDelete, th.DangerText, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		d.zones = append(d.zones, hitZone{id: "delete", rect: L.btnDelete})
	}

	canFill := th.CardBg
	if d.hoverZone == "cancel:" {
		canFill = th.SubtleHoverBg
	}
	gp.FillStrokeRoundRect(L.btnCancel, float32(s(10)), canFill, th.CardBorder, sc)
	drawLabel(memDC, d.fontBody, "取消", L.btnCancel, th.TextSecondary, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
	d.zones = append(d.zones, hitZone{id: "cancel", rect: L.btnCancel})

	sc1, sc2 := th.Accent1, th.Accent2
	if d.hoverZone == "submit:" {
		sc1, sc2 = th.AccentHover1, th.AccentHover2
	}
	gp.FillGradientRoundRect(L.btnSubmit, float32(s(10)), sc1, sc2, true)
	subLabel := "立即导入"
	if d.activeTab == 1 {
		if d.editID != "" {
			subLabel = "保存修改"
		} else {
			subLabel = "添加节点"
		}
	}
	drawLabel(memDC, d.fontBold, subLabel, L.btnSubmit, rgb(255, 255, 255), DT_CENTER|DT_VCENTER|DT_SINGLELINE)
	d.zones = append(d.zones, hitZone{id: "submit", rect: L.btnSubmit})

	procBitBlt.Call(hdc, 0, 0, uintptr(w), uintptr(h), memDC, 0, 0, SRCCOPY)
}

func paintNodeSegmented(memDC uintptr, gp gpCanvas, th uiTheme, d *nodeDialog, track RECT, zoneID, current string, opts []segOption, sc float32, s func(int32) int32) {
	if len(opts) == 0 {
		return
	}
	gp.FillStrokeRoundRect(track, float32(s(9)), th.TrackBg, th.CardBorder, sc)
	pad := s(3)
	innerW := (track.Right - track.Left) - pad*2
	segW := innerW / int32(len(opts))
	for i, opt := range opts {
		left := track.Left + pad + int32(i)*segW
		right := left + segW
		if i == len(opts)-1 {
			right = track.Right - pad
		}
		segRc := RECT{left, track.Top + pad, right, track.Bottom - pad}
		if opt.val == current {
			gp.FillGradientRoundRect(segRc, float32(s(6)), th.Accent1, th.Accent2, true)
			drawLabel(memDC, d.fontBold, opt.label, segRc, rgb(255, 255, 255), DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		} else {
			col := th.TextMuted
			if d.hoverZone == zoneID+":"+opt.val {
				col = th.TextPrimary
			}
			drawLabel(memDC, d.fontSmall, opt.label, segRc, col, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		}
		d.zones = append(d.zones, hitZone{id: zoneID, arg: opt.val, rect: segRc})
	}
}
