//go:build windows

package main

import (
	"math"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	gdiplus  = windows.NewLazySystemDLL("gdiplus.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	dwmapi   = windows.NewLazySystemDLL("dwmapi.dll")
	uxtheme  = windows.NewLazySystemDLL("uxtheme.dll")

	procSetProcessDpiAwarenessContext = user32.NewProc("SetProcessDpiAwarenessContext")
	procGetDpiForWindow               = user32.NewProc("GetDpiForWindow")
	procGetDpiForSystem               = user32.NewProc("GetDpiForSystem")
	procSetWindowPos                  = user32.NewProc("SetWindowPos")
	procMonitorFromWindow             = user32.NewProc("MonitorFromWindow")
	procGetMonitorInfoW               = user32.NewProc("GetMonitorInfoW")
	procRegisterWindowMessageW        = user32.NewProc("RegisterWindowMessageW")
	procChangeWindowMessageFilterEx   = user32.NewProc("ChangeWindowMessageFilterEx")
	procDrawIconEx                    = user32.NewProc("DrawIconEx")
	procRegisterClassExW              = user32.NewProc("RegisterClassExW")
	procCreateWindowExW               = user32.NewProc("CreateWindowExW")
	procFindWindowW                   = user32.NewProc("FindWindowW")
	procDefWindowProcW                = user32.NewProc("DefWindowProcW")
	procDestroyWindow                 = user32.NewProc("DestroyWindow")
	procShowWindow                    = user32.NewProc("ShowWindow")
	procUpdateWindow                  = user32.NewProc("UpdateWindow")
	procSetForegroundWindow           = user32.NewProc("SetForegroundWindow")
	procGetMessageW                   = user32.NewProc("GetMessageW")
	procTranslateMessage              = user32.NewProc("TranslateMessage")
	procDispatchMessageW              = user32.NewProc("DispatchMessageW")
	procPostQuitMessage               = user32.NewProc("PostQuitMessage")
	procPostMessageW                  = user32.NewProc("PostMessageW")
	procSendMessageW                  = user32.NewProc("SendMessageW")
	procSendMessageTimeoutW           = user32.NewProc("SendMessageTimeoutW")
	procInvalidateRect                = user32.NewProc("InvalidateRect")
	procBeginPaint                    = user32.NewProc("BeginPaint")
	procEndPaint                      = user32.NewProc("EndPaint")
	procGetClientRect                 = user32.NewProc("GetClientRect")
	procGetWindowRect                 = user32.NewProc("GetWindowRect")
	procFillRect                      = user32.NewProc("FillRect")
	procDrawTextW                     = user32.NewProc("DrawTextW")
	procSetWindowTextW                = user32.NewProc("SetWindowTextW")
	procGetWindowTextW                = user32.NewProc("GetWindowTextW")
	procGetWindowTextLengthW          = user32.NewProc("GetWindowTextLengthW")
	procMoveWindow                    = user32.NewProc("MoveWindow")
	procLoadCursorW                   = user32.NewProc("LoadCursorW")
	procLoadIconW                     = user32.NewProc("LoadIconW")
	procSetCursor                     = user32.NewProc("SetCursor")
	procCreatePopupMenu               = user32.NewProc("CreatePopupMenu")
	procAppendMenuW                   = user32.NewProc("AppendMenuW")
	procTrackPopupMenu                = user32.NewProc("TrackPopupMenu")
	procDestroyMenu                   = user32.NewProc("DestroyMenu")
	procGetCursorPos                  = user32.NewProc("GetCursorPos")
	procMessageBoxW                   = user32.NewProc("MessageBoxW")
	procIsWindowVisible               = user32.NewProc("IsWindowVisible")
	procGetFocus                      = user32.NewProc("GetFocus")
	procSetFocus                      = user32.NewProc("SetFocus")
	procPeekMessageW                  = user32.NewProc("PeekMessageW")
	procCreateIconIndirect            = user32.NewProc("CreateIconIndirect")
	procDestroyIcon                   = user32.NewProc("DestroyIcon")
	procPrintWindow                   = user32.NewProc("PrintWindow")
	procGetWindowThreadProcessId      = user32.NewProc("GetWindowThreadProcessId")
	procIsHungAppWindow               = user32.NewProc("IsHungAppWindow")
	procGetSystemMetrics              = user32.NewProc("GetSystemMetrics")
	procGetDC                         = user32.NewProc("GetDC")
	procReleaseDC                     = user32.NewProc("ReleaseDC")
	procSetTimer                      = user32.NewProc("SetTimer")
	procKillTimer                     = user32.NewProc("KillTimer")
	procOpenClipboard                 = user32.NewProc("OpenClipboard")
	procEmptyClipboard                = user32.NewProc("EmptyClipboard")
	procSetClipboardData              = user32.NewProc("SetClipboardData")
	procGetClipboardData              = user32.NewProc("GetClipboardData")
	procCloseClipboard                = user32.NewProc("CloseClipboard")
	procGetKeyState                   = user32.NewProc("GetKeyState")

	procCreateCompatibleDC     = gdi32.NewProc("CreateCompatibleDC")
	procCreateCompatibleBitmap = gdi32.NewProc("CreateCompatibleBitmap")
	procCreateDIBSection       = gdi32.NewProc("CreateDIBSection")
	procCreateBitmap           = gdi32.NewProc("CreateBitmap")
	procSelectObject           = gdi32.NewProc("SelectObject")
	procDeleteObject           = gdi32.NewProc("DeleteObject")
	procDeleteDC               = gdi32.NewProc("DeleteDC")
	procBitBlt                 = gdi32.NewProc("BitBlt")
	procCreateSolidBrush       = gdi32.NewProc("CreateSolidBrush")
	procCreatePen              = gdi32.NewProc("CreatePen")
	procRoundRect              = gdi32.NewProc("RoundRect")
	procCreateFontW            = gdi32.NewProc("CreateFontW")
	procSetBkMode              = gdi32.NewProc("SetBkMode")
	procSetBkColor             = gdi32.NewProc("SetBkColor")
	procSetTextColor           = gdi32.NewProc("SetTextColor")
	procGetStockObject         = gdi32.NewProc("GetStockObject")
	procSaveDC                 = gdi32.NewProc("SaveDC")
	procRestoreDC              = gdi32.NewProc("RestoreDC")
	procIntersectClipRect      = gdi32.NewProc("IntersectClipRect")

	// GDI+ 硬件抗锯齿矢量绘图接口（系统内置 gdiplus.dll，零外部依赖）
	procGdiplusStartup             = gdiplus.NewProc("GdiplusStartup")
	procGdiplusShutdown            = gdiplus.NewProc("GdiplusShutdown")
	procGdipCreateFromHDC          = gdiplus.NewProc("GdipCreateFromHDC")
	procGdipDeleteGraphics         = gdiplus.NewProc("GdipDeleteGraphics")
	procGdipSetSmoothingMode       = gdiplus.NewProc("GdipSetSmoothingMode")
	procGdipSetPixelOffsetMode     = gdiplus.NewProc("GdipSetPixelOffsetMode")
	procGdipCreatePath             = gdiplus.NewProc("GdipCreatePath")
	procGdipDeletePath             = gdiplus.NewProc("GdipDeletePath")
	procGdipAddPathArc             = gdiplus.NewProc("GdipAddPathArc")
	procGdipAddPathLine            = gdiplus.NewProc("GdipAddPathLine")
	procGdipClosePathFigure        = gdiplus.NewProc("GdipClosePathFigure")
	procGdipCreateSolidFill        = gdiplus.NewProc("GdipCreateSolidFill")
	procGdipCreateLineBrush        = gdiplus.NewProc("GdipCreateLineBrush")
	procGdipDeleteBrush            = gdiplus.NewProc("GdipDeleteBrush")
	procGdipCreatePen1             = gdiplus.NewProc("GdipCreatePen1")
	procGdipSetPenLineCap197819    = gdiplus.NewProc("GdipSetPenLineCap197819")
	procGdipSetPenLineJoin         = gdiplus.NewProc("GdipSetPenLineJoin")
	procGdipDeletePen              = gdiplus.NewProc("GdipDeletePen")
	procGdipFillPath               = gdiplus.NewProc("GdipFillPath")
	procGdipDrawPath               = gdiplus.NewProc("GdipDrawPath")
	procGdipFillEllipse            = gdiplus.NewProc("GdipFillEllipse")
	procGdipDrawEllipse            = gdiplus.NewProc("GdipDrawEllipse")
	procGdipDrawLine               = gdiplus.NewProc("GdipDrawLine")
	procGdipDrawArc                = gdiplus.NewProc("GdipDrawArc")
	procGdipCreateBitmapFromScan0  = gdiplus.NewProc("GdipCreateBitmapFromScan0")
	procGdipGetImageGraphicsContext = gdiplus.NewProc("GdipGetImageGraphicsContext")
	procGdipDisposeImage           = gdiplus.NewProc("GdipDisposeImage")

	procShellNotifyIconW   = shell32.NewProc("Shell_NotifyIconW")
	procGetModuleHandleW   = kernel32.NewProc("GetModuleHandleW")
	procGetCurrentThreadId = kernel32.NewProc("GetCurrentThreadId")
	procRtlMoveMemory      = kernel32.NewProc("RtlMoveMemory")
	procGlobalAlloc        = kernel32.NewProc("GlobalAlloc")
	procGlobalSize         = kernel32.NewProc("GlobalSize")
	procGlobalLock         = kernel32.NewProc("GlobalLock")
	procGlobalUnlock       = kernel32.NewProc("GlobalUnlock")
	procGlobalFree         = kernel32.NewProc("GlobalFree")
	procCreateActCtxW      = kernel32.NewProc("CreateActCtxW")
	procActivateActCtx     = kernel32.NewProc("ActivateActCtx")
	procDwmSetWindowAttrib = dwmapi.NewProc("DwmSetWindowAttribute")
	procSetWindowTheme     = uxtheme.NewProc("SetWindowTheme")
)

const (
	WS_OVERLAPPED       = 0x00000000
	WS_CAPTION          = 0x00C00000
	WS_SYSMENU          = 0x00080000
	WS_THICKFRAME       = 0x00040000
	WS_MINIMIZEBOX      = 0x00020000
	WS_MAXIMIZEBOX      = 0x00010000
	WS_OVERLAPPEDWINDOW = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX
	WS_CLIPCHILDREN     = 0x02000000
	WS_VISIBLE          = 0x10000000
	WS_CHILD            = 0x40000000
	WS_BORDER           = 0x00800000
	WS_TABSTOP          = 0x00010000
	WS_VSCROLL          = 0x00200000
	WS_HSCROLL          = 0x00100000
	ES_AUTOHSCROLL      = 0x0080
	ES_AUTOVSCROLL      = 0x0040
	ES_MULTILINE        = 0x0004
	ES_READONLY         = 0x0800
	ES_WANTRETURN       = 0x1000
	BS_AUTOCHECKBOX     = 0x0003
	BS_PUSHBUTTON       = 0x0000
	CBS_DROPDOWNLIST    = 0x0003

	SW_HIDE       = 0
	SW_SHOWNORMAL = 1
	SW_SHOW       = 5
	SW_MINIMIZE   = 6
	SW_RESTORE    = 9

	MSGFLT_ALLOW = 1

	HTCLIENT = 1

	WM_CREATE         = 0x0001
	WM_DESTROY        = 0x0002
	WM_SIZE           = 0x0005
	WM_CLOSE          = 0x0010
	WM_QUERYENDSESSION = 0x0011
	WM_ENDSESSION     = 0x0016
	WM_PAINT          = 0x000F
	SMTO_ABORTIFHUNG  = 0x0002
	WM_ERASEBKGND     = 0x0014
	WM_SETCURSOR      = 0x0020
	WM_GETMINMAXINFO  = 0x0024
	WM_SETFONT        = 0x0030
	WM_SETICON        = 0x0080
	WM_DISPLAYCHANGE  = 0x007E
	WM_KEYDOWN        = 0x0100
	WM_COMMAND        = 0x0111
	WM_TIMER          = 0x0113
	WM_CTLCOLOREDIT   = 0x0133
	WM_CTLCOLORSTATIC = 0x0138
	WM_CTLCOLORBTN    = 0x0135
	VK_RETURN         = 0x0D
	VK_TAB            = 0x09
	VK_CONTROL        = 0x11
	WM_MOUSEMOVE      = 0x0200
	CS_DBLCLKS        = 0x0008
	WM_LBUTTONDOWN    = 0x0201
	WM_LBUTTONUP      = 0x0202
	WM_RBUTTONUP      = 0x0205
	WM_LBUTTONDBLCLK  = 0x0203
	WM_MOUSEWHEEL     = 0x020A
	WM_DPICHANGED     = 0x02E0
	WM_USER           = 0x0400

	SWP_NOZORDER              = 0x0004
	SWP_NOACTIVATE            = 0x0010
	MONITOR_DEFAULTTONEAREST  = 0x00000002
	CLEARTYPE_NATURAL_QUALITY = 6

	EN_SETFOCUS     = 0x0100
	EN_KILLFOCUS    = 0x0200
	EN_CHANGE       = 0x0300
	EM_SETSEL       = 0x00B1
	EM_SCROLLCARET  = 0x00B7
	EM_SETLIMITTEXT = 0x00C5
	EM_SETCUEBANNER = 0x1501
	EM_SETMARGINS   = 0x00D3
	EC_LEFTMARGIN   = 0x0001
	EC_RIGHTMARGIN  = 0x0002

	CF_UNICODETEXT = 13
	GMEM_MOVEABLE  = 0x0002

	ICON_SMALL = 0
	ICON_BIG   = 1

	WM_APP_SNAPSHOT        = WM_USER + 10
	WM_APP_TRAY            = WM_USER + 11
	WM_APP_QUIT_FOR_UPDATE = WM_USER + 12
	WM_APP_ACTIVATE_MAIN   = WM_USER + 13

	NIM_ADD     = 0x00000000
	NIM_MODIFY  = 0x00000001
	NIM_DELETE  = 0x00000002
	NIF_MESSAGE = 0x00000001
	NIF_ICON    = 0x00000002
	NIF_TIP     = 0x00000004

	TPM_RIGHTBUTTON = 0x0002
	TPM_BOTTOMALIGN = 0x0020
	MF_STRING       = 0x0000
	MF_CHECKED      = 0x0008
	MF_GRAYED       = 0x0001
	MF_SEPARATOR    = 0x0800

	IDC_ARROW       = 32512
	IDC_IBEAM       = 32513
	IDC_HAND        = 32649
	IDI_APPLICATION = 32512
	IDI_SHIELD      = 32518

	TRANSPARENT = 1
	SRCCOPY     = 0x00CC0020
	NULL_BRUSH  = 5

	DT_LEFT         = 0x0000
	DT_CENTER       = 0x0001
	DT_RIGHT        = 0x0002
	DT_VCENTER      = 0x0004
	DT_WORDBREAK    = 0x0010
	DT_SINGLELINE   = 0x0020
	DT_CALCRECT     = 0x0400
	DT_END_ELLIPSIS = 0x8000

	BM_GETCHECK  = 0x00F0
	BM_SETCHECK  = 0x00F1
	CB_ADDSTRING = 0x0143
	CB_SETCURSEL = 0x014E
	CB_GETCURSEL = 0x0147

	MB_ICONINFORMATION = 0x00000040
	MB_ICONWARNING     = 0x00000030
	MB_ICONERROR       = 0x00000010
	MB_YESNO           = 0x00000004
	MB_SETFOREGROUND   = 0x00010000
	MB_TOPMOST         = 0x00040000
	IDYES          = 6
)

type RECT struct {
	Left, Top, Right, Bottom int32
}

func (r RECT) Contains(x, y int32) bool {
	return x >= r.Left && x < r.Right && y >= r.Top && y < r.Bottom
}

type POINT struct {
	X, Y int32
}

type MINMAXINFO struct {
	PtReserved     POINT
	PtMaxSize      POINT
	PtMaxPosition  POINT
	PtMinTrackSize POINT
	PtMaxTrackSize POINT
}

func setMinTrackSize(lParam uintptr, minW, minH int32) {
	if lParam == 0 {
		return
	}
	pt := POINT{X: minW, Y: minH}
	offset := unsafe.Offsetof(MINMAXINFO{}.PtMinTrackSize)
	procRtlMoveMemory.Call(lParam+offset, uintptr(unsafe.Pointer(&pt)), unsafe.Sizeof(pt))
	runtime.KeepAlive(pt)
}

type POINTF struct {
	X, Y float32
}

type MSG struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      POINT
}

type WNDCLASSEXW struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   uintptr
	Icon       uintptr
	Cursor     uintptr
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSm     uintptr
}

type PAINTSTRUCT struct {
	Hdc         uintptr
	Erase       int32
	RcPaint     RECT
	Restore     int32
	IncUpdate   int32
	RgbReserved [32]byte
}

type NOTIFYICONDATAW struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     uintptr
}

type ACTCTXW struct {
	CbSize                 uint32
	DwFlags                uint32
	LpSource               *uint16
	WProcessorArchitecture uint16
	WLangId                uint16
	LpAssemblyDirectory    *uint16
	LpResourceName         uintptr
	LpApplicationName      *uint16
	HModule                uintptr
}

type gdiplusStartupInput struct {
	GdiplusVersion           uint32
	DebugEventCallback       uintptr
	SuppressBackgroundThread int32
	SuppressExternalCodecs   int32
}

type BITMAPINFOHEADER struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type BITMAPINFO struct {
	BmiHeader BITMAPINFOHEADER
	BmiColors [1]uint32
}

type ICONINFO struct {
	FIcon    int32
	XHotspot uint32
	YHotspot uint32
	HbmMask  uintptr
	HbmColor uintptr
}

var gdipToken uintptr

func initGdiplus() {
	if procGdiplusStartup.Find() != nil {
		return
	}
	in := gdiplusStartupInput{GdiplusVersion: 1}
	procGdiplusStartup.Call(uintptr(unsafe.Pointer(&gdipToken)), uintptr(unsafe.Pointer(&in)), 0)
}

func shutdownGdiplus() {
	if gdipToken != 0 && procGdiplusShutdown.Find() == nil {
		procGdiplusShutdown.Call(gdipToken)
		gdipToken = 0
	}
}

// enableVisualStyles 激活 Windows ComCtl32 v6 现代视觉样式（使复选框、下拉框、滚动条与 CueBanner 摆脱 Win95 复古灰框）。
func enableVisualStyles() {
	if procCreateActCtxW.Find() != nil || procActivateActCtx.Find() != nil {
		return
	}
	sysDir, err := windows.GetSystemDirectory()
	if err != nil || sysDir == "" {
		sysDir = `C:\Windows\System32`
	}
	shellPath := filepath.Join(sysDir, "shell32.dll")
	if _, err := os.Stat(shellPath); err != nil {
		return
	}
	srcPtr := utf16Ptr(shellPath)
	dirPtr := utf16Ptr(sysDir)
	ctx := ACTCTXW{
		CbSize:              uint32(unsafe.Sizeof(ACTCTXW{})),
		DwFlags:             0x004 | 0x008 | 0x010, // ASSEMBLY_DIRECTORY_VALID | RESOURCE_NAME_VALID | SET_PROCESS_DEFAULT
		LpSource:            srcPtr,
		LpAssemblyDirectory: dirPtr,
		LpResourceName:      124,
	}
	hCtx, _, _ := procCreateActCtxW.Call(uintptr(unsafe.Pointer(&ctx)))
	runtime.KeepAlive(srcPtr)
	runtime.KeepAlive(dirPtr)
	runtime.KeepAlive(ctx)
	if hCtx != 0 && hCtx != ^uintptr(0) {
		var cookie uintptr
		procActivateActCtx.Call(hCtx, uintptr(unsafe.Pointer(&cookie)))
	}
}

func rgb(r, g, b byte) uintptr {
	return uintptr(uint32(r) | (uint32(g) << 8) | (uint32(b) << 16))
}

func argb(a, r, g, b byte) uint32 {
	return (uint32(a) << 24) | (uint32(r) << 16) | (uint32(g) << 8) | uint32(b)
}

func utf16Ptr(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

func f32Bits(v float32) uintptr {
	return uintptr(*(*uint32)(unsafe.Pointer(&v)))
}

type MONITORINFO struct {
	CbSize    uint32
	RcMonitor RECT
	RcWork    RECT
	DwFlags   uint32
}

func monitorWorkArea(hwnd uintptr) RECT {
	if hwnd != 0 && procMonitorFromWindow.Find() == nil && procGetMonitorInfoW.Find() == nil {
		hMon, _, _ := procMonitorFromWindow.Call(hwnd, MONITOR_DEFAULTTONEAREST)
		if hMon != 0 {
			mi := MONITORINFO{CbSize: uint32(unsafe.Sizeof(MONITORINFO{}))}
			if ok, _, _ := procGetMonitorInfoW.Call(hMon, uintptr(unsafe.Pointer(&mi))); ok != 0 {
				if mi.RcWork.Right > mi.RcWork.Left && mi.RcWork.Bottom > mi.RcWork.Top {
					return mi.RcWork
				}
			}
		}
	}
	sw, _, _ := procGetSystemMetrics.Call(0) // SM_CXSCREEN
	sh, _, _ := procGetSystemMetrics.Call(1) // SM_CYSCREEN
	if int32(sw) > 0 && int32(sh) > 0 {
		return RECT{0, 0, int32(sw), int32(sh)}
	}
	return RECT{0, 0, 1920, 1080}
}

// clampWindowRectToWorkArea 确保在远程桌面切换低分辨率或跨缩放显示器时，窗口尺寸既满足最小尺寸，又不超出当前屏幕可用工作区或飘出屏幕外。
func clampWindowRectToWorkArea(rc RECT, work RECT, minW, minH int32) RECT {
	workW := work.Right - work.Left
	workH := work.Bottom - work.Top
	if workW <= 0 || workH <= 0 {
		return rc
	}

	w := rc.Right - rc.Left
	h := rc.Bottom - rc.Top
	if minW > 0 && w < minW {
		w = minW
	}
	if minH > 0 && h < minH {
		h = minH
	}
	if w > workW {
		w = workW
	}
	if h > workH {
		h = workH
	}

	x := rc.Left
	y := rc.Top
	if x+w > work.Right {
		x = work.Right - w
	}
	if y+h > work.Bottom {
		y = work.Bottom - h
	}
	if x < work.Left {
		x = work.Left
	}
	if y < work.Top {
		y = work.Top
	}
	return RECT{Left: x, Top: y, Right: x + w, Bottom: y + h}
}

func applySuggestedDPIRect(hwnd uintptr, lParam uintptr, minW, minH int32) {
	if hwnd == 0 || lParam == 0 {
		return
	}
	var suggested RECT
	procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&suggested)), lParam, unsafe.Sizeof(suggested))
	runtime.KeepAlive(suggested)
	clamped := clampWindowRectToWorkArea(suggested, monitorWorkArea(hwnd), minW, minH)
	procSetWindowPos.Call(
		hwnd,
		0,
		uintptr(clamped.Left),
		uintptr(clamped.Top),
		uintptr(clamped.Right-clamped.Left),
		uintptr(clamped.Bottom-clamped.Top),
		SWP_NOZORDER|SWP_NOACTIVATE,
	)
}

func ensureWindowOnScreen(hwnd uintptr, minW, minH int32) {
	if hwnd == 0 {
		return
	}
	var cur RECT
	if ok, _, _ := procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&cur))); ok == 0 {
		return
	}
	clamped := clampWindowRectToWorkArea(cur, monitorWorkArea(hwnd), minW, minH)
	if clamped != cur {
		procSetWindowPos.Call(
			hwnd,
			0,
			uintptr(clamped.Left),
			uintptr(clamped.Top),
			uintptr(clamped.Right-clamped.Left),
			uintptr(clamped.Bottom-clamped.Top),
			SWP_NOZORDER|SWP_NOACTIVATE,
		)
	}
}

func centerWindowRect(parentHwnd uintptr, w, h int32) (x, y int32) {
	work := monitorWorkArea(parentHwnd)
	if parentHwnd != 0 {
		var pr RECT
		if r, _, _ := procGetWindowRect.Call(parentHwnd, uintptr(unsafe.Pointer(&pr))); r != 0 {
			pw := pr.Right - pr.Left
			ph := pr.Bottom - pr.Top
			if pw > 0 && ph > 0 {
				cx := pr.Left + (pw-w)/2
				cy := pr.Top + (ph-h)/2
				clamped := clampWindowRectToWorkArea(RECT{cx, cy, cx + w, cy + h}, work, w, h)
				return clamped.Left, clamped.Top
			}
		}
	}
	workW := work.Right - work.Left
	workH := work.Bottom - work.Top
	cx := work.Left + max(int32(0), (workW-w)/2)
	cy := work.Top + max(int32(20), (workH-h)/2-20)
	clamped := clampWindowRectToWorkArea(RECT{cx, cy, cx + w, cy + h}, work, w, h)
	return clamped.Left, clamped.Top
}

func enablePerMonitorDPI() {
	_, _, _ = procSetProcessDpiAwarenessContext.Call(^uintptr(3))
}

// allowWindowMessageFromLowerIntegrity 允许提权窗口接收来自中权限 explorer.exe 的特定消息（如 TaskbarCreated），
// 防止 Windows UIPI 静默拦截导致开机自启或资源管理器重启后系统托盘图标永久消失。
func allowWindowMessageFromLowerIntegrity(hwnd uintptr, msg uint32) {
	if hwnd == 0 || msg == 0 || procChangeWindowMessageFilterEx.Find() != nil {
		return
	}
	_, _, _ = procChangeWindowMessageFilterEx.Call(hwnd, uintptr(msg), MSGFLT_ALLOW, 0)
}

func systemDPI() uint32 {
	if procGetDpiForSystem.Find() == nil {
		dpi, _, _ := procGetDpiForSystem.Call()
		if dpi >= 96 && dpi <= 960 {
			return uint32(dpi)
		}
	}
	return 96
}

func windowDPI(hwnd uintptr) uint32 {
	if hwnd != 0 && procGetDpiForWindow.Find() == nil {
		dpi, _, _ := procGetDpiForWindow.Call(hwnd)
		if dpi >= 96 && dpi <= 960 {
			return uint32(dpi)
		}
	}
	return systemDPI()
}

func scaleForDPI(dpi uint32) float64 {
	if dpi < 96 {
		return 1.0
	}
	return float64(dpi) / 96.0
}

func scalePxForDPI(dpi uint32, v int32) int32 {
	return int32(math.Round(float64(v) * scaleForDPI(dpi)))
}

func windowScale(hwnd uintptr) float64 {
	return scaleForDPI(windowDPI(hwnd))
}

func enableWin11WindowChrome(hwnd uintptr, captionColorRef uintptr) {
	applyWin11WindowTheme(hwnd, captionColorRef, rgb(31, 45, 61), false)
}

func applyWin11WindowTheme(hwnd uintptr, captionColorRef, textColorRef uintptr, dark bool) {
	if hwnd == 0 || procDwmSetWindowAttrib.Find() != nil {
		return
	}
	// DWMWA_USE_IMMERSIVE_DARK_MODE = 20（深色主题下让系统标题栏控制按钮自动切为浅色）
	var darkVal uint32
	if dark {
		darkVal = 1
	}
	_, _, _ = procDwmSetWindowAttrib.Call(hwnd, 20, uintptr(unsafe.Pointer(&darkVal)), 4)

	// DWMWA_WINDOW_CORNER_PREFERENCE = 33, DWMWCP_ROUND = 2
	pref := uint32(2)
	_, _, _ = procDwmSetWindowAttrib.Call(hwnd, 33, uintptr(unsafe.Pointer(&pref)), 4)

	// DWMWA_CAPTION_COLOR = 35
	capCol := uint32(captionColorRef)
	_, _, _ = procDwmSetWindowAttrib.Call(hwnd, 35, uintptr(unsafe.Pointer(&capCol)), 4)

	// DWMWA_TEXT_COLOR = 36
	txtCol := uint32(textColorRef)
	_, _, _ = procDwmSetWindowAttrib.Call(hwnd, 36, uintptr(unsafe.Pointer(&txtCol)), 4)
}

func createUIFont(heightPx int32, weight int32, face string) uintptr {
	if heightPx < 1 {
		heightPx = 1
	}
	negH := -int(heightPx)
	f, _, _ := procCreateFontW.Call(
		uintptr(negH), 0, 0, 0,
		uintptr(weight), 0, 0, 0,
		1, 0, 0, CLEARTYPE_NATURAL_QUALITY,
		0, uintptr(unsafe.Pointer(utf16Ptr(face))),
	)
	return f
}

func setEditCueBanner(hwndEdit uintptr, placeholder string) {
	if hwndEdit == 0 {
		return
	}
	procSendMessageW.Call(hwndEdit, EM_SETCUEBANNER, 1, uintptr(unsafe.Pointer(utf16Ptr(placeholder))))
}

func getControlText(hwnd uintptr) string {
	length, _, _ := procGetWindowTextLengthW.Call(hwnd)
	buf := make([]uint16, length+2)
	procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), length+2)
	return syscall.UTF16ToString(buf)
}

func setControlText(hwnd uintptr, text string) {
	procSetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(utf16Ptr(text))))
}

// --- GDI+ 抗锯齿圆角与矢量绘制原语 ---

type gpCanvas struct {
	g uintptr
}

func newGPCanvas(hdc uintptr) gpCanvas {
	var g uintptr
	if procGdipCreateFromHDC.Call(hdc, uintptr(unsafe.Pointer(&g))); g != 0 {
		// SmoothingModeAntiAlias = 4, PixelOffsetModeHalf = 4 (高精抗锯齿圆角无毛刺)
		procGdipSetSmoothingMode.Call(g, 4)
		procGdipSetPixelOffsetMode.Call(g, 4)
	}
	return gpCanvas{g: g}
}

func (c gpCanvas) Close() {
	if c.g != 0 {
		procGdipDeleteGraphics.Call(c.g)
	}
}

func buildRoundRectPath(x, y, w, h, radius float32) uintptr {
	var path uintptr
	procGdipCreatePath.Call(0, uintptr(unsafe.Pointer(&path)))
	if path == 0 {
		return 0
	}
	if radius <= 0.5 {
		procGdipAddPathLine.Call(path, f32Bits(x), f32Bits(y), f32Bits(x+w), f32Bits(y))
		procGdipAddPathLine.Call(path, f32Bits(x+w), f32Bits(y), f32Bits(x+w), f32Bits(y+h))
		procGdipAddPathLine.Call(path, f32Bits(x+w), f32Bits(y+h), f32Bits(x), f32Bits(y+h))
		procGdipClosePathFigure.Call(path)
		return path
	}
	maxR := min(w, h) / 2
	if radius > maxR {
		radius = maxR
	}
	d := radius * 2
	procGdipAddPathArc.Call(path, f32Bits(x), f32Bits(y), f32Bits(d), f32Bits(d), f32Bits(180), f32Bits(90))
	procGdipAddPathArc.Call(path, f32Bits(x+w-d), f32Bits(y), f32Bits(d), f32Bits(d), f32Bits(270), f32Bits(90))
	procGdipAddPathArc.Call(path, f32Bits(x+w-d), f32Bits(y+h-d), f32Bits(d), f32Bits(d), f32Bits(0), f32Bits(90))
	procGdipAddPathArc.Call(path, f32Bits(x), f32Bits(y+h-d), f32Bits(d), f32Bits(d), f32Bits(90), f32Bits(90))
	procGdipClosePathFigure.Call(path)
	return path
}

func (c gpCanvas) FillStrokeRoundRect(rc RECT, radius float32, fillARGB uint32, strokeARGB uint32, strokeWidth float32) {
	if c.g == 0 {
		return
	}
	x := float32(rc.Left)
	y := float32(rc.Top)
	w := float32(rc.Right - rc.Left)
	h := float32(rc.Bottom - rc.Top)
	if w <= 0 || h <= 0 {
		return
	}
	path := buildRoundRectPath(x, y, w, h, radius)
	if path == 0 {
		return
	}
	defer procGdipDeletePath.Call(path)

	if (fillARGB >> 24) > 0 {
		var brush uintptr
		procGdipCreateSolidFill.Call(uintptr(fillARGB), uintptr(unsafe.Pointer(&brush)))
		if brush != 0 {
			procGdipFillPath.Call(c.g, brush, path)
			procGdipDeleteBrush.Call(brush)
		}
	}
	if (strokeARGB>>24) > 0 && strokeWidth > 0 {
		var pen uintptr
		procGdipCreatePen1.Call(uintptr(strokeARGB), f32Bits(strokeWidth), 2, uintptr(unsafe.Pointer(&pen))) // UnitPixel = 2
		if pen != 0 {
			procGdipDrawPath.Call(c.g, pen, path)
			procGdipDeletePen.Call(pen)
		}
	}
}

func (c gpCanvas) FillGradientRoundRect(rc RECT, radius float32, c1ARGB, c2ARGB uint32, vertical bool) {
	if c.g == 0 {
		return
	}
	x := float32(rc.Left)
	y := float32(rc.Top)
	w := float32(rc.Right - rc.Left)
	h := float32(rc.Bottom - rc.Top)
	if w <= 0 || h <= 0 {
		return
	}
	path := buildRoundRectPath(x, y, w, h, radius)
	if path == 0 {
		return
	}
	defer procGdipDeletePath.Call(path)

	p1 := POINTF{X: x, Y: y}
	p2 := POINTF{X: x + w, Y: y}
	if vertical {
		p2 = POINTF{X: x, Y: y + h}
	}
	var brush uintptr
	procGdipCreateLineBrush.Call(
		uintptr(unsafe.Pointer(&p1)),
		uintptr(unsafe.Pointer(&p2)),
		uintptr(c1ARGB),
		uintptr(c2ARGB),
		0, // WrapModeTile
		uintptr(unsafe.Pointer(&brush)),
	)
	if brush != 0 {
		procGdipFillPath.Call(c.g, brush, path)
		procGdipDeleteBrush.Call(brush)
	}
}

// DrawCard 绘制带柔和环境投影的现代纯白悬浮卡片。
func (c gpCanvas) DrawCard(rc RECT, radius float32, fillARGB, borderARGB uint32, scale float32) {
	c.FillStrokeRoundRect(RECT{rc.Left, rc.Top + int32(4*scale), rc.Right, rc.Bottom + int32(6*scale)}, radius+1, argb(8, 15, 23, 42), 0, 0)
	c.FillStrokeRoundRect(RECT{rc.Left, rc.Top + int32(1*scale), rc.Right, rc.Bottom + int32(2*scale)}, radius, argb(12, 15, 23, 42), 0, 0)
	c.FillStrokeRoundRect(rc, radius, fillARGB, borderARGB, max(1.0, scale))
}

func (c gpCanvas) FillCircle(cx, cy, r float32, fillARGB uint32) {
	if c.g == 0 {
		return
	}
	var brush uintptr
	procGdipCreateSolidFill.Call(uintptr(fillARGB), uintptr(unsafe.Pointer(&brush)))
	if brush != 0 {
		procGdipFillEllipse.Call(c.g, brush, f32Bits(cx-r), f32Bits(cy-r), f32Bits(r*2), f32Bits(r*2))
		procGdipDeleteBrush.Call(brush)
	}
}

func (c gpCanvas) StrokeCircle(cx, cy, r float32, strokeARGB uint32, width float32) {
	if c.g == 0 {
		return
	}
	var pen uintptr
	procGdipCreatePen1.Call(uintptr(strokeARGB), f32Bits(width), 2, uintptr(unsafe.Pointer(&pen)))
	if pen != 0 {
		procGdipDrawEllipse.Call(c.g, pen, f32Bits(cx-r), f32Bits(cy-r), f32Bits(r*2), f32Bits(r*2))
		procGdipDeletePen.Call(pen)
	}
}

func (c gpCanvas) DrawPowerIcon(cx, cy, r float32, colorARGB uint32, strokeW float32) {
	if c.g == 0 {
		return
	}
	var pen uintptr
	procGdipCreatePen1.Call(uintptr(colorARGB), f32Bits(strokeW), 2, uintptr(unsafe.Pointer(&pen)))
	if pen == 0 {
		return
	}
	defer procGdipDeletePen.Call(pen)
	if procGdipSetPenLineCap197819.Find() == nil {
		procGdipSetPenLineCap197819.Call(pen, 2, 2, 0) // LineCapRound = 2
	}
	procGdipDrawArc.Call(c.g, pen, f32Bits(cx-r), f32Bits(cy-r), f32Bits(r*2), f32Bits(r*2), f32Bits(-50), f32Bits(280))
	procGdipDrawLine.Call(c.g, pen, f32Bits(cx), f32Bits(cy-r-strokeW*0.25), f32Bits(cx), f32Bits(cy-r*0.05))
}

// DrawRefreshIcon 绘制抗锯齿环形同步箭头矢量图标。
func (c gpCanvas) DrawRefreshIcon(cx, cy, r float32, colorARGB uint32, strokeW float32) {
	if c.g == 0 {
		return
	}
	var pen uintptr
	procGdipCreatePen1.Call(uintptr(colorARGB), f32Bits(strokeW), 2, uintptr(unsafe.Pointer(&pen)))
	if pen == 0 {
		return
	}
	defer procGdipDeletePen.Call(pen)
	if procGdipSetPenLineCap197819.Find() == nil {
		procGdipSetPenLineCap197819.Call(pen, 2, 2, 0)
	}
	if procGdipSetPenLineJoin.Find() == nil {
		procGdipSetPenLineJoin.Call(pen, 2)
	}
	procGdipDrawArc.Call(c.g, pen, f32Bits(cx-r), f32Bits(cy-r), f32Bits(r*2), f32Bits(r*2), f32Bits(25), f32Bits(290))
	// 右上角箭头翼（终点约在 -45 度方向）
	ax := cx + r*0.71
	ay := cy - r*0.71
	arm := max(float32(2.6), r*0.52)
	procGdipDrawLine.Call(c.g, pen, f32Bits(ax-arm), f32Bits(ay-arm*0.12), f32Bits(ax+arm*0.12), f32Bits(ay))
	procGdipDrawLine.Call(c.g, pen, f32Bits(ax+arm*0.12), f32Bits(ay), f32Bits(ax+arm*0.05), f32Bits(ay-arm))
}

// DrawTerminalIcon 绘制现代圆角终端日志图标（>_）。
func (c gpCanvas) DrawTerminalIcon(cx, cy, r float32, colorARGB uint32, strokeW float32) {
	if c.g == 0 {
		return
	}
	rc := RECT{
		Left:   int32(math.Round(float64(cx - r*1.08))),
		Top:    int32(math.Round(float64(cy - r*0.86))),
		Right:  int32(math.Round(float64(cx + r*1.08))),
		Bottom: int32(math.Round(float64(cy + r*0.86))),
	}
	c.FillStrokeRoundRect(rc, max(float32(2.2), r*0.32), 0, colorARGB, strokeW)

	var pen uintptr
	procGdipCreatePen1.Call(uintptr(colorARGB), f32Bits(strokeW), 2, uintptr(unsafe.Pointer(&pen)))
	if pen == 0 {
		return
	}
	defer procGdipDeletePen.Call(pen)
	if procGdipSetPenLineCap197819.Find() == nil {
		procGdipSetPenLineCap197819.Call(pen, 2, 2, 0)
	}
	if procGdipSetPenLineJoin.Find() == nil {
		procGdipSetPenLineJoin.Call(pen, 2)
	}
	// >
	procGdipDrawLine.Call(c.g, pen, f32Bits(cx-r*0.56), f32Bits(cy-r*0.30), f32Bits(cx-r*0.16), f32Bits(cy))
	procGdipDrawLine.Call(c.g, pen, f32Bits(cx-r*0.16), f32Bits(cy), f32Bits(cx-r*0.56), f32Bits(cy+r*0.30))
	// _
	procGdipDrawLine.Call(c.g, pen, f32Bits(cx+r*0.04), f32Bits(cy+r*0.30), f32Bits(cx+r*0.58), f32Bits(cy+r*0.30))
}

// DrawSlidersIcon 绘制现代双轨偏好设置矢量图标。
func (c gpCanvas) DrawSlidersIcon(cx, cy, r float32, colorARGB uint32, strokeW float32) {
	if c.g == 0 {
		return
	}
	var pen uintptr
	procGdipCreatePen1.Call(uintptr(colorARGB), f32Bits(strokeW), 2, uintptr(unsafe.Pointer(&pen)))
	if pen == 0 {
		return
	}
	defer procGdipDeletePen.Call(pen)
	if procGdipSetPenLineCap197819.Find() == nil {
		procGdipSetPenLineCap197819.Call(pen, 2, 2, 0)
	}
	y1 := cy - r*0.48
	y2 := cy + r*0.48
	knobR := max(float32(2.0), r*0.28)

	// 上轨（旋钮偏右）
	k1x := cx + r*0.32
	procGdipDrawLine.Call(c.g, pen, f32Bits(cx-r), f32Bits(y1), f32Bits(k1x-knobR), f32Bits(y1))
	procGdipDrawLine.Call(c.g, pen, f32Bits(k1x+knobR), f32Bits(y1), f32Bits(cx+r), f32Bits(y1))
	c.StrokeCircle(k1x, y1, knobR, colorARGB, strokeW)

	// 下轨（旋钮偏左）
	k2x := cx - r*0.32
	procGdipDrawLine.Call(c.g, pen, f32Bits(cx-r), f32Bits(y2), f32Bits(k2x-knobR), f32Bits(y2))
	procGdipDrawLine.Call(c.g, pen, f32Bits(k2x+knobR), f32Bits(y2), f32Bits(cx+r), f32Bits(y2))
	c.StrokeCircle(k2x, y2, knobR, colorARGB, strokeW)
}

// DrawBoltIcon 绘制简洁测速闪电矢量图标。
func (c gpCanvas) DrawBoltIcon(cx, cy, r float32, colorARGB uint32, strokeW float32) {
	if c.g == 0 {
		return
	}
	var pen uintptr
	procGdipCreatePen1.Call(uintptr(colorARGB), f32Bits(strokeW), 2, uintptr(unsafe.Pointer(&pen)))
	if pen == 0 {
		return
	}
	defer procGdipDeletePen.Call(pen)
	if procGdipSetPenLineCap197819.Find() == nil {
		procGdipSetPenLineCap197819.Call(pen, 2, 2, 0)
	}
	if procGdipSetPenLineJoin.Find() == nil {
		procGdipSetPenLineJoin.Call(pen, 2)
	}
	var path uintptr
	procGdipCreatePath.Call(0, uintptr(unsafe.Pointer(&path)))
	if path != 0 {
		defer procGdipDeletePath.Call(path)
		procGdipAddPathLine.Call(path, f32Bits(cx+r*0.15), f32Bits(cy-r), f32Bits(cx-r*0.55), f32Bits(cy+r*0.08))
		procGdipAddPathLine.Call(path, f32Bits(cx-r*0.55), f32Bits(cy+r*0.08), f32Bits(cx+r*0.08), f32Bits(cy+r*0.08))
		procGdipAddPathLine.Call(path, f32Bits(cx+r*0.08), f32Bits(cy+r*0.08), f32Bits(cx-r*0.15), f32Bits(cy+r))
		procGdipDrawPath.Call(c.g, pen, path)
	}
}

// DrawNodesStackIcon 绘制三层主题渐变服务器节点堆叠图标。
func (c gpCanvas) DrawNodesStackIcon(rc RECT) {
	c.DrawNodesStackIconColors(rc, argb(255, 37, 99, 235), argb(255, 96, 165, 250), argb(255, 191, 219, 254))
}

func (c gpCanvas) DrawNodesStackIconColors(rc RECT, c1, c2, c3 uint32) {
	if c.g == 0 {
		return
	}
	w := rc.Right - rc.Left
	h := rc.Bottom - rc.Top
	barH := max(int32(3), h*22/100)
	rad := float32(barH) / 2
	y1 := rc.Top + h*14/100
	y2 := rc.Top + (h-barH)/2
	y3 := rc.Bottom - h*14/100 - barH
	c.FillStrokeRoundRect(RECT{rc.Left, y1, rc.Left + w, y1 + barH}, rad, c1, 0, 0)
	c.FillStrokeRoundRect(RECT{rc.Left, y2, rc.Left + w, y2 + barH}, rad, c2, 0, 0)
	c.FillStrokeRoundRect(RECT{rc.Left, y3, rc.Left + w, y3 + barH}, rad, c3, 0, 0)
}

// DrawArrowIcon 绘制简洁抗锯齿上下速率方向箭头图标（up=true 向上，false 向下）。
func (c gpCanvas) DrawArrowIcon(cx, cy, r float32, up bool, colorARGB uint32, strokeW float32) {
	if c.g == 0 {
		return
	}
	var pen uintptr
	procGdipCreatePen1.Call(uintptr(colorARGB), f32Bits(strokeW), 2, uintptr(unsafe.Pointer(&pen)))
	if pen == 0 {
		return
	}
	defer procGdipDeletePen.Call(pen)
	if procGdipSetPenLineCap197819.Find() == nil {
		procGdipSetPenLineCap197819.Call(pen, 2, 2, 0)
	}
	if procGdipSetPenLineJoin.Find() == nil {
		procGdipSetPenLineJoin.Call(pen, 2)
	}
	arm := r * 0.58
	if up {
		procGdipDrawLine.Call(c.g, pen, f32Bits(cx), f32Bits(cy+r*0.78), f32Bits(cx), f32Bits(cy-r*0.78))
		procGdipDrawLine.Call(c.g, pen, f32Bits(cx-arm), f32Bits(cy-r*0.20), f32Bits(cx), f32Bits(cy-r*0.78))
		procGdipDrawLine.Call(c.g, pen, f32Bits(cx+arm), f32Bits(cy-r*0.20), f32Bits(cx), f32Bits(cy-r*0.78))
	} else {
		procGdipDrawLine.Call(c.g, pen, f32Bits(cx), f32Bits(cy-r*0.78), f32Bits(cx), f32Bits(cy+r*0.78))
		procGdipDrawLine.Call(c.g, pen, f32Bits(cx-arm), f32Bits(cy+r*0.20), f32Bits(cx), f32Bits(cy+r*0.78))
		procGdipDrawLine.Call(c.g, pen, f32Bits(cx+arm), f32Bits(cy+r*0.20), f32Bits(cx), f32Bits(cy+r*0.78))
	}
}

// DrawClockIcon 绘制测延迟表盘矢量图标。
func (c gpCanvas) DrawClockIcon(cx, cy, r float32, colorARGB uint32, strokeW float32) {
	if c.g == 0 {
		return
	}
	c.StrokeCircle(cx, cy, r, colorARGB, strokeW)
	var pen uintptr
	procGdipCreatePen1.Call(uintptr(colorARGB), f32Bits(strokeW), 2, uintptr(unsafe.Pointer(&pen)))
	if pen == 0 {
		return
	}
	defer procGdipDeletePen.Call(pen)
	if procGdipSetPenLineCap197819.Find() == nil {
		procGdipSetPenLineCap197819.Call(pen, 2, 2, 0)
	}
	procGdipDrawLine.Call(c.g, pen, f32Bits(cx), f32Bits(cy-r*0.52), f32Bits(cx), f32Bits(cy))
	procGdipDrawLine.Call(c.g, pen, f32Bits(cx), f32Bits(cy), f32Bits(cx+r*0.42), f32Bits(cy+r*0.24))
}

// DrawGearIcon 绘制右下角抗锯齿八齿齿轮设置矢量图标。
func (c gpCanvas) DrawGearIcon(cx, cy, r float32, colorARGB uint32, strokeW float32) {
	if c.g == 0 {
		return
	}
	c.StrokeCircle(cx, cy, r*0.72, colorARGB, strokeW)
	c.StrokeCircle(cx, cy, r*0.30, colorARGB, strokeW*0.95)
	var pen uintptr
	procGdipCreatePen1.Call(uintptr(colorARGB), f32Bits(strokeW*1.15), 2, uintptr(unsafe.Pointer(&pen)))
	if pen == 0 {
		return
	}
	defer procGdipDeletePen.Call(pen)
	if procGdipSetPenLineCap197819.Find() == nil {
		procGdipSetPenLineCap197819.Call(pen, 2, 2, 0)
	}
	dirs := [8][2]float32{
		{1, 0}, {-1, 0}, {0, 1}, {0, -1},
		{0.707, 0.707}, {-0.707, 0.707}, {0.707, -0.707}, {-0.707, -0.707},
	}
	rIn := r * 0.72
	rOut := r * 1.02
	for _, d := range dirs {
		procGdipDrawLine.Call(c.g, pen, f32Bits(cx+d[0]*rIn), f32Bits(cy+d[1]*rIn), f32Bits(cx+d[0]*rOut), f32Bits(cy+d[1]*rOut))
	}
}

func (c gpCanvas) DrawBrandEmblem(rc RECT, radius float32) {
	c.DrawColoredEmblem(rc, radius, argb(255, 59, 130, 246), argb(255, 29, 78, 216), argb(38, 37, 99, 235))
}

func (c gpCanvas) DrawColoredEmblem(rc RECT, radius float32, c1ARGB, c2ARGB, shadowARGB uint32) {
	if (shadowARGB >> 24) > 0 {
		c.FillStrokeRoundRect(RECT{rc.Left, rc.Top + 2, rc.Right, rc.Bottom + 4}, radius, shadowARGB, 0, 0)
	}
	c.FillGradientRoundRect(rc, radius, c1ARGB, c2ARGB, true)

	// 简洁高辨识度几何白色 M 徽标
	w := float32(rc.Right - rc.Left)
	h := float32(rc.Bottom - rc.Top)
	x0 := float32(rc.Left)
	y0 := float32(rc.Top)
	strokeW := max(float32(2.2), w*0.118)

	var pen uintptr
	procGdipCreatePen1.Call(uintptr(argb(255, 255, 255, 255)), f32Bits(strokeW), 2, uintptr(unsafe.Pointer(&pen)))
	if pen != 0 {
		defer procGdipDeletePen.Call(pen)
		if procGdipSetPenLineCap197819.Find() == nil {
			procGdipSetPenLineCap197819.Call(pen, 2, 2, 0)
		}
		if procGdipSetPenLineJoin.Find() == nil {
			procGdipSetPenLineJoin.Call(pen, 2)
		}
		var path uintptr
		procGdipCreatePath.Call(0, uintptr(unsafe.Pointer(&path)))
		if path != 0 {
			defer procGdipDeletePath.Call(path)
			p1x, p1y := x0+w*0.24, y0+h*0.72
			p2x, p2y := x0+w*0.24, y0+h*0.28
			p3x, p3y := x0+w*0.50, y0+h*0.54
			p4x, p4y := x0+w*0.76, y0+h*0.28
			p5x, p5y := x0+w*0.76, y0+h*0.72
			procGdipAddPathLine.Call(path, f32Bits(p1x), f32Bits(p1y), f32Bits(p2x), f32Bits(p2y))
			procGdipAddPathLine.Call(path, f32Bits(p2x), f32Bits(p2y), f32Bits(p3x), f32Bits(p3y))
			procGdipAddPathLine.Call(path, f32Bits(p3x), f32Bits(p3y), f32Bits(p4x), f32Bits(p4y))
			procGdipAddPathLine.Call(path, f32Bits(p4x), f32Bits(p4y), f32Bits(p5x), f32Bits(p5y))
			procGdipDrawPath.Call(c.g, pen, path)
		}
	}
}

// DrawInputBox 绘制现代圆角输入框（自动适配当前全局颜色主题，含深色模式）。
func (c gpCanvas) DrawInputBox(rc RECT, radius float32, focused bool, scale float32) {
	th := currentTheme()
	c.DrawInputBoxThemed(rc, radius, focused, scale, th.InputIdleBg, th.InputFocusBg, th.CardBorder, th.Accent2, th.AccentGlow)
}

func (c gpCanvas) DrawInputBoxThemed(rc RECT, radius float32, focused bool, scale float32, idleBg, focusBg, idleBorder, focusBorder, focusGlow uint32) {
	if focused {
		glow := max(int32(3), int32(3.5*scale))
		c.FillStrokeRoundRect(
			RECT{rc.Left - glow, rc.Top - glow, rc.Right + glow, rc.Bottom + glow},
			radius+float32(glow),
			focusGlow,
			0, 0,
		)
		c.FillStrokeRoundRect(rc, radius, focusBg, focusBorder, max(1.3, 1.3*scale))
		return
	}
	c.FillStrokeRoundRect(rc, radius, idleBg, idleBorder, max(1.0, scale))
}

// DrawToggleSwitch 绘制胶囊拨动开关（自动使用当前主题主强调色）。
func (c gpCanvas) DrawToggleSwitch(rc RECT, checked bool, hovered bool) {
	th := currentTheme()
	c.DrawColorSwitch(rc, checked, hovered, th.Accent2, th.AccentHover2)
}

func (c gpCanvas) DrawColorSwitch(rc RECT, checked bool, hovered bool, onCol, onHoverCol uint32) {
	th := currentTheme()
	h := float32(rc.Bottom - rc.Top)
	radius := h / 2
	var track uint32
	if checked {
		track = onCol
		if hovered {
			track = onHoverCol
		}
	} else {
		track = th.SwitchOff
		if hovered {
			track = th.SwitchOffHover
		}
	}
	c.FillStrokeRoundRect(rc, radius, track, 0, 0)

	pad := max(float32(3.0), h*0.115)
	knobR := (h - pad*2) / 2
	cy := float32(rc.Top) + h/2
	cx := float32(rc.Left) + pad + knobR
	if checked {
		cx = float32(rc.Right) - pad - knobR
	}
	c.FillCircle(cx, cy+1.0, knobR, argb(38, 15, 23, 42))
	c.FillCircle(cx, cy, knobR, argb(255, 255, 255, 255))
}

// trayVisualState 表示系统托盘与任务栏图标的四种实时连接状态。
type trayVisualState int

const (
	trayStateIdle trayVisualState = iota
	trayStateConnecting
	trayStateConnectedRule
	trayStateConnectedGlobal
)

// createBrandAppIcon 生成窗口标题栏主品牌图标（现代深邃皇家蓝）。
func createBrandAppIcon() uintptr {
	return createStateIcon(argb(255, 59, 130, 246), argb(255, 29, 78, 216), 0)
}

// createTrayStateIcon 按连接与分流状态动态生成高对比度 64x64 32位真透明托盘图标：
//   - 未连接 (Idle)：沉稳冷岩灰 (#94A3B8 -> #475569)，一眼识别未开启代理；
//   - 连接中 (Connecting)：琥珀金 (#FBBF24 -> #D97706) + 亮琥珀角标；
//   - 已连接·绕过大陆 (Rule)：高醒目鲜朱红 (#F87171 -> #DC2626) + 纯白描边鲜红在线点；
//   - 已连接·全局代理 (Global)：深邃绯红 (#F43F5E -> #9F1239) + 纯白描边亮金在线点（全红系代表已开启，金点一眼辨全局）。
func createTrayStateIcon(st trayVisualState) uintptr {
	switch st {
	case trayStateConnecting:
		return createStateIcon(argb(255, 251, 191, 36), argb(255, 217, 119, 6), argb(255, 245, 158, 11))
	case trayStateConnectedRule:
		return createStateIcon(argb(255, 248, 113, 113), argb(255, 220, 38, 38), argb(255, 239, 68, 68))
	case trayStateConnectedGlobal:
		return createStateIcon(argb(255, 244, 63, 94), argb(255, 159, 18, 57), argb(255, 251, 191, 36))
	default:
		return createStateIcon(argb(255, 148, 163, 184), argb(255, 71, 85, 105), 0)
	}
}

func createStateIcon(c1ARGB, c2ARGB, dotARGB uint32) uintptr {
	const sz = 64
	var bmi BITMAPINFO
	bmi.BmiHeader.BiSize = uint32(unsafe.Sizeof(bmi.BmiHeader))
	bmi.BmiHeader.BiWidth = sz
	bmi.BmiHeader.BiHeight = -sz // top-down 32-bit ARGB DIB
	bmi.BmiHeader.BiPlanes = 1
	bmi.BmiHeader.BiBitCount = 32

	screenDC, _, _ := procGetDC.Call(0)
	var bits unsafe.Pointer
	hbmColor, _, _ := procCreateDIBSection.Call(screenDC, uintptr(unsafe.Pointer(&bmi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if screenDC != 0 {
		procReleaseDC.Call(0, screenDC)
	}
	if hbmColor == 0 || bits == nil {
		if hbmColor != 0 {
			procDeleteObject.Call(hbmColor)
		}
		icon, _, _ := procLoadIconW.Call(0, IDI_APPLICATION)
		return icon
	}

	var gpBmp uintptr
	const pixelFormat32bppPARGB = 0x000E200B
	procGdipCreateBitmapFromScan0.Call(sz, sz, sz*4, pixelFormat32bppPARGB, uintptr(bits), uintptr(unsafe.Pointer(&gpBmp)))
	if gpBmp != 0 {
		var g uintptr
		procGdipGetImageGraphicsContext.Call(gpBmp, uintptr(unsafe.Pointer(&g)))
		if g != 0 {
			procGdipSetSmoothingMode.Call(g, 4)
			procGdipSetPixelOffsetMode.Call(g, 4)
			gp := gpCanvas{g: g}
			// 铺满 2..62 画布，确保缩放到 16x16 / 20x20 托盘尺寸时依然饱满锐利
			gp.DrawColoredEmblem(RECT{2, 2, sz - 2, sz - 2}, 15, c1ARGB, c2ARGB, 0)
			if (dotARGB >> 24) > 0 {
				// 右下角高对比度白环状态指示点，小图标尺寸下依然清晰可辨
				gp.FillCircle(51, 51, 11.5, argb(255, 255, 255, 255))
				gp.FillCircle(51, 51, 8.0, dotARGB)
			}
			gp.Close()
		}
		procGdipDisposeImage.Call(gpBmp)
	}

	hbmMask, _, _ := procCreateBitmap.Call(sz, sz, 1, 1, 0)
	ii := ICONINFO{
		FIcon:    1,
		HbmMask:  hbmMask,
		HbmColor: hbmColor,
	}
	hIcon, _, _ := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	procDeleteObject.Call(hbmColor)
	if hbmMask != 0 {
		procDeleteObject.Call(hbmMask)
	}
	if hIcon == 0 {
		hIcon, _, _ = procLoadIconW.Call(0, IDI_APPLICATION)
	}
	return hIcon
}

func measureTextWidth(hdc uintptr, font uintptr, text string) int32 {
	if text == "" {
		return 0
	}
	oldF, _, _ := procSelectObject.Call(hdc, font)
	r := RECT{0, 0, 2000, 100}
	procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(utf16Ptr(text))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), DT_LEFT|DT_SINGLELINE|DT_CALCRECT)
	procSelectObject.Call(hdc, oldF)
	return r.Right - r.Left
}

func drawLabel(hdc uintptr, font uintptr, text string, rc RECT, color uintptr, flags uintptr) {
	oldF, _, _ := procSelectObject.Call(hdc, font)
	procSetBkMode.Call(hdc, TRANSPARENT)
	procSetTextColor.Call(hdc, color)
	r := rc
	procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(utf16Ptr(text))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), flags)
	procSelectObject.Call(hdc, oldF)
}

func copyTextToClipboard(hwnd uintptr, text string) bool {
	u16, err := syscall.UTF16FromString(text)
	if err != nil {
		return false
	}
	byteLen := uintptr(len(u16) * 2)
	hMem, _, _ := procGlobalAlloc.Call(GMEM_MOVEABLE, byteLen)
	if hMem == 0 {
		return false
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		procGlobalFree.Call(hMem)
		return false
	}
	procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&u16[0])), byteLen)
	runtime.KeepAlive(u16)
	procGlobalUnlock.Call(hMem)

	ok, _, _ := procOpenClipboard.Call(hwnd)
	if ok == 0 {
		procGlobalFree.Call(hMem)
		return false
	}
	procEmptyClipboard.Call()
	res, _, _ := procSetClipboardData.Call(CF_UNICODETEXT, hMem)
	procCloseClipboard.Call()
	if res == 0 {
		procGlobalFree.Call(hMem)
		return false
	}
	return true
}

func msgBox(hwnd uintptr, title, body string, iconFlag uintptr) {
	procMessageBoxW.Call(hwnd, uintptr(unsafe.Pointer(utf16Ptr(body))), uintptr(unsafe.Pointer(utf16Ptr(title))), iconFlag)
}

func (c gpCanvas) DrawPlusIcon(cx, cy, r float32, argbCol uint32, width float32) {
	var pen uintptr
	procGdipCreatePen1.Call(uintptr(argbCol), f32Bits(width), 2, uintptr(unsafe.Pointer(&pen)))
	if pen == 0 {
		return
	}
	defer procGdipDeletePen.Call(pen)
	if procGdipSetPenLineCap197819.Find() == nil {
		procGdipSetPenLineCap197819.Call(pen, 2, 2, 0)
	}
	procGdipDrawLine.Call(c.g, pen, f32Bits(cx-r), f32Bits(cy), f32Bits(cx+r), f32Bits(cy))
	procGdipDrawLine.Call(c.g, pen, f32Bits(cx), f32Bits(cy-r), f32Bits(cx), f32Bits(cy+r))
}

func readTextFromClipboard(hwnd uintptr) string {
	ok, _, _ := procOpenClipboard.Call(hwnd)
	if ok == 0 {
		return ""
	}
	defer procCloseClipboard.Call()
	hMem, _, _ := procGetClipboardData.Call(CF_UNICODETEXT)
	if hMem == 0 {
		return ""
	}
	byteLen, _, _ := procGlobalSize.Call(hMem)
	if byteLen < 2 || byteLen > 2<<20 {
		return ""
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		return ""
	}
	defer procGlobalUnlock.Call(hMem)
	buf := make([]uint16, byteLen/2)
	procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&buf[0])), ptr, uintptr(len(buf)*2))
	return syscall.UTF16ToString(buf)
}
