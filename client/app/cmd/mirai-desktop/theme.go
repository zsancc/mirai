//go:build windows

package main

import "strings"

// uiTheme 定义 Windows 11 原生客户端完整的软件内部色彩主题。
// 注意：系统托盘与任务栏图标颜色独立固定（开启=红色，连接中=琥珀，未开启=灰色），不随界面主题变化。
type uiTheme struct {
	ID     string
	Name   string
	IsDark bool

	// 画布与窗口 Chrome
	CanvasTop      uint32
	CanvasBottom   uint32
	CaptionRGB     uintptr
	CaptionTextRGB uintptr

	// 卡片、侧边栏、底栏与分割线
	SidebarBg       uint32
	ContentBg       uint32
	FooterBg        uint32
	CardBg          uint32
	CardBorder      uint32
	CardHoverBorder uint32
	Divider         uint32
	TrackBg         uint32
	SubtleBg        uint32
	SubtleHoverBg   uint32
	SwitchOff       uint32
	SwitchOffHover  uint32

	// 输入框
	InputIdleBg   uint32
	InputFocusBg  uint32
	InputIdleRGB  uintptr
	InputFocusRGB uintptr
	InputTextRGB  uintptr

	// 文字色阶
	TextPrimary   uintptr
	TextSecondary uintptr
	TextMuted     uintptr
	TextFaint     uintptr

	// 主品牌交互强调色（按钮、选中分流、选中节点左侧条、聚焦框）
	Accent1          uint32
	Accent2          uint32
	AccentHover1     uint32
	AccentHover2     uint32
	AccentSoftBg     uint32
	AccentSoftBorder uint32
	AccentText       uintptr
	AccentGlow       uint32
	StackBar1        uint32
	StackBar2        uint32
	StackBar3        uint32

	// 全局代理模式分段/徽章强调色
	Global1          uint32
	Global2          uint32
	GlobalSoftBg     uint32
	GlobalSoftBorder uint32
	GlobalText       uintptr

	// 软件内部“连接已开启”语义色（随主题协调定制）
	Conn1          uint32
	Conn2          uint32
	ConnSwitch     uint32
	ConnSwitchHov  uint32
	ConnRing       uint32
	ConnSoftBg     uint32
	ConnSoftBorder uint32
	ConnText       uintptr
	ConnDot        uint32

	// 节点行背景与边框
	RowSelBg       uint32
	RowSelBorder   uint32
	RowHoverBg     uint32
	RowHoverBorder uint32
	RowIdleBg      uint32
	RowIdleBorder  uint32

	// 延迟胶囊与状态指示
	DelayGoodBg     uint32
	DelayGoodBorder uint32
	DelayGoodText   uintptr
	DelayMidBg      uint32
	DelayMidBorder  uint32
	DelayMidText    uintptr
	DelayBadBg      uint32
	DelayBadBorder  uint32
	DelayBadText    uintptr

	// 实时速率徽标与危险按钮
	DownBadgeBg   uint32
	DownBadgeIco  uint32
	UpBadgeBg     uint32
	UpBadgeIco    uint32
	DangerBg      uint32
	DangerHoverBg uint32
	DangerBorder  uint32
	DangerText    uintptr

	// 设置页主题预览圆点双色
	Swatch1 uint32
	Swatch2 uint32
}

var builtinThemes = []uiTheme{
	{
		ID:     "emerald",
		Name:   "翡翠晴空",
		IsDark: false,

		CanvasTop:      argb(255, 244, 246, 250),
		CanvasBottom:   argb(255, 235, 240, 247),
		CaptionRGB:     rgb(244, 246, 250),
		CaptionTextRGB: rgb(31, 45, 61),

		SidebarBg:       argb(255, 238, 242, 248),
		ContentBg:       argb(255, 246, 248, 252),
		FooterBg:        argb(255, 241, 245, 249),
		CardBg:          argb(255, 255, 255, 255),
		CardBorder:      argb(255, 226, 232, 240),
		CardHoverBorder: argb(255, 191, 219, 254),
		Divider:         argb(255, 238, 244, 250),
		TrackBg:         argb(255, 241, 245, 249),
		SubtleBg:        argb(255, 248, 250, 252),
		SubtleHoverBg:   argb(255, 239, 246, 255),
		SwitchOff:       argb(255, 203, 213, 225),
		SwitchOffHover:  argb(255, 168, 182, 198),

		InputIdleBg:   argb(255, 248, 250, 252),
		InputFocusBg:  argb(255, 255, 255, 255),
		InputIdleRGB:  rgb(248, 250, 252),
		InputFocusRGB: rgb(255, 255, 255),
		InputTextRGB:  rgb(15, 23, 42),

		TextPrimary:   rgb(15, 23, 42),
		TextSecondary: rgb(51, 65, 85),
		TextMuted:     rgb(100, 116, 139),
		TextFaint:     rgb(148, 163, 184),

		Accent1:          argb(255, 59, 130, 246),
		Accent2:          argb(255, 37, 99, 235),
		AccentHover1:     argb(255, 96, 165, 250),
		AccentHover2:     argb(255, 29, 78, 216),
		AccentSoftBg:     argb(255, 239, 246, 255),
		AccentSoftBorder: argb(255, 191, 219, 254),
		AccentText:       rgb(37, 99, 235),
		AccentGlow:       argb(28, 37, 99, 235),
		StackBar1:        argb(255, 37, 99, 235),
		StackBar2:        argb(255, 96, 165, 250),
		StackBar3:        argb(255, 191, 219, 254),

		Global1:          argb(255, 99, 102, 241),
		Global2:          argb(255, 67, 56, 202),
		GlobalSoftBg:     argb(255, 238, 242, 255),
		GlobalSoftBorder: argb(255, 199, 210, 254),
		GlobalText:       rgb(67, 56, 202),

		Conn1:          argb(255, 52, 211, 153),
		Conn2:          argb(255, 5, 150, 105),
		ConnSwitch:     argb(255, 16, 185, 129),
		ConnSwitchHov:  argb(255, 5, 150, 105),
		ConnRing:       argb(26, 16, 185, 129),
		ConnSoftBg:     argb(255, 236, 253, 245),
		ConnSoftBorder: argb(255, 167, 243, 208),
		ConnText:       rgb(5, 150, 105),
		ConnDot:        argb(255, 16, 185, 129),

		RowSelBg:       argb(255, 240, 247, 255),
		RowSelBorder:   argb(255, 191, 219, 254),
		RowHoverBg:     argb(255, 245, 249, 255),
		RowHoverBorder: argb(255, 207, 226, 255),
		RowIdleBg:      argb(255, 248, 250, 252),
		RowIdleBorder:  argb(255, 241, 245, 249),

		DelayGoodBg:     argb(255, 236, 253, 245),
		DelayGoodBorder: argb(255, 167, 243, 208),
		DelayGoodText:   rgb(5, 150, 105),
		DelayMidBg:      argb(255, 255, 251, 235),
		DelayMidBorder:  argb(255, 253, 230, 138),
		DelayMidText:    rgb(217, 119, 6),
		DelayBadBg:      argb(255, 254, 242, 242),
		DelayBadBorder:  argb(255, 254, 202, 202),
		DelayBadText:    rgb(220, 38, 38),

		DownBadgeBg:   argb(255, 236, 253, 245),
		DownBadgeIco:  argb(255, 16, 185, 129),
		UpBadgeBg:     argb(255, 239, 246, 255),
		UpBadgeIco:    argb(255, 37, 99, 235),
		DangerBg:      argb(255, 254, 242, 242),
		DangerHoverBg: argb(255, 254, 226, 226),
		DangerBorder:  argb(255, 254, 202, 202),
		DangerText:    rgb(220, 38, 38),

		Swatch1: argb(255, 16, 185, 129),
		Swatch2: argb(255, 37, 99, 235),
	},
	{
		ID:     "ocean",
		Name:   "深海钴蓝",
		IsDark: false,

		CanvasTop:      argb(255, 240, 247, 254),
		CanvasBottom:   argb(255, 228, 240, 251),
		CaptionRGB:     rgb(240, 247, 254),
		CaptionTextRGB: rgb(15, 23, 42),

		SidebarBg:       argb(255, 231, 241, 252),
		ContentBg:       argb(255, 243, 248, 254),
		FooterBg:        argb(255, 235, 244, 253),
		CardBg:          argb(255, 255, 255, 255),
		CardBorder:      argb(255, 214, 230, 246),
		CardHoverBorder: argb(255, 125, 211, 252),
		Divider:         argb(255, 226, 238, 250),
		TrackBg:         argb(255, 236, 245, 253),
		SubtleBg:        argb(255, 245, 250, 255),
		SubtleHoverBg:   argb(255, 224, 242, 254),
		SwitchOff:       argb(255, 195, 211, 228),
		SwitchOffHover:  argb(255, 158, 180, 204),

		InputIdleBg:   argb(255, 245, 250, 255),
		InputFocusBg:  argb(255, 255, 255, 255),
		InputIdleRGB:  rgb(245, 250, 255),
		InputFocusRGB: rgb(255, 255, 255),
		InputTextRGB:  rgb(12, 34, 58),

		TextPrimary:   rgb(12, 34, 58),
		TextSecondary: rgb(44, 71, 99),
		TextMuted:     rgb(90, 118, 146),
		TextFaint:     rgb(138, 163, 188),

		Accent1:          argb(255, 14, 165, 233),
		Accent2:          argb(255, 2, 132, 199),
		AccentHover1:     argb(255, 56, 189, 248),
		AccentHover2:     argb(255, 3, 105, 161),
		AccentSoftBg:     argb(255, 224, 242, 254),
		AccentSoftBorder: argb(255, 125, 211, 252),
		AccentText:       rgb(2, 132, 199),
		AccentGlow:       argb(28, 2, 132, 199),
		StackBar1:        argb(255, 2, 132, 199),
		StackBar2:        argb(255, 56, 189, 248),
		StackBar3:        argb(255, 186, 230, 253),

		Global1:          argb(255, 37, 99, 235),
		Global2:          argb(255, 29, 78, 216),
		GlobalSoftBg:     argb(255, 239, 246, 255),
		GlobalSoftBorder: argb(255, 191, 219, 254),
		GlobalText:       rgb(29, 78, 216),

		Conn1:          argb(255, 56, 189, 248),
		Conn2:          argb(255, 2, 132, 199),
		ConnSwitch:     argb(255, 14, 165, 233),
		ConnSwitchHov:  argb(255, 2, 132, 199),
		ConnRing:       argb(28, 14, 165, 233),
		ConnSoftBg:     argb(255, 224, 242, 254),
		ConnSoftBorder: argb(255, 125, 211, 252),
		ConnText:       rgb(3, 105, 161),
		ConnDot:        argb(255, 14, 165, 233),

		RowSelBg:       argb(255, 235, 246, 255),
		RowSelBorder:   argb(255, 125, 211, 252),
		RowHoverBg:     argb(255, 242, 249, 255),
		RowHoverBorder: argb(255, 186, 230, 253),
		RowIdleBg:      argb(255, 247, 251, 255),
		RowIdleBorder:  argb(255, 232, 242, 252),

		DelayGoodBg:     argb(255, 236, 253, 245),
		DelayGoodBorder: argb(255, 167, 243, 208),
		DelayGoodText:   rgb(5, 150, 105),
		DelayMidBg:      argb(255, 255, 251, 235),
		DelayMidBorder:  argb(255, 253, 230, 138),
		DelayMidText:    rgb(217, 119, 6),
		DelayBadBg:      argb(255, 254, 242, 242),
		DelayBadBorder:  argb(255, 254, 202, 202),
		DelayBadText:    rgb(220, 38, 38),

		DownBadgeBg:   argb(255, 224, 242, 254),
		DownBadgeIco:  argb(255, 2, 132, 199),
		UpBadgeBg:     argb(255, 238, 242, 255),
		UpBadgeIco:    argb(255, 79, 70, 229),
		DangerBg:      argb(255, 254, 242, 242),
		DangerHoverBg: argb(255, 254, 226, 226),
		DangerBorder:  argb(255, 254, 202, 202),
		DangerText:    rgb(220, 38, 38),

		Swatch1: argb(255, 56, 189, 248),
		Swatch2: argb(255, 2, 132, 199),
	},
	{
		ID:     "violet",
		Name:   "暮光星紫",
		IsDark: false,

		CanvasTop:      argb(255, 245, 243, 255),
		CanvasBottom:   argb(255, 237, 233, 254),
		CaptionRGB:     rgb(245, 243, 255),
		CaptionTextRGB: rgb(30, 27, 75),

		SidebarBg:       argb(255, 238, 235, 252),
		ContentBg:       argb(255, 247, 245, 255),
		FooterBg:        argb(255, 241, 238, 253),
		CardBg:          argb(255, 255, 255, 255),
		CardBorder:      argb(255, 226, 221, 246),
		CardHoverBorder: argb(255, 196, 181, 253),
		Divider:         argb(255, 235, 231, 248),
		TrackBg:         argb(255, 243, 240, 252),
		SubtleBg:        argb(255, 249, 248, 255),
		SubtleHoverBg:   argb(255, 237, 233, 254),
		SwitchOff:       argb(255, 206, 200, 226),
		SwitchOffHover:  argb(255, 174, 166, 204),

		InputIdleBg:   argb(255, 249, 248, 255),
		InputFocusBg:  argb(255, 255, 255, 255),
		InputIdleRGB:  rgb(249, 248, 255),
		InputFocusRGB: rgb(255, 255, 255),
		InputTextRGB:  rgb(30, 27, 75),

		TextPrimary:   rgb(30, 27, 75),
		TextSecondary: rgb(67, 58, 102),
		TextMuted:     rgb(109, 102, 140),
		TextFaint:     rgb(154, 148, 182),

		Accent1:          argb(255, 139, 92, 246),
		Accent2:          argb(255, 109, 40, 217),
		AccentHover1:     argb(255, 167, 139, 250),
		AccentHover2:     argb(255, 91, 33, 182),
		AccentSoftBg:     argb(255, 243, 238, 255),
		AccentSoftBorder: argb(255, 196, 181, 253),
		AccentText:       rgb(109, 40, 217),
		AccentGlow:       argb(28, 109, 40, 217),
		StackBar1:        argb(255, 109, 40, 217),
		StackBar2:        argb(255, 167, 139, 250),
		StackBar3:        argb(255, 221, 214, 254),

		Global1:          argb(255, 192, 38, 211),
		Global2:          argb(255, 147, 51, 234),
		GlobalSoftBg:     argb(255, 250, 232, 255),
		GlobalSoftBorder: argb(255, 240, 171, 252),
		GlobalText:       rgb(147, 51, 234),

		Conn1:          argb(255, 167, 139, 250),
		Conn2:          argb(255, 109, 40, 217),
		ConnSwitch:     argb(255, 124, 58, 237),
		ConnSwitchHov:  argb(255, 109, 40, 217),
		ConnRing:       argb(28, 124, 58, 237),
		ConnSoftBg:     argb(255, 243, 238, 255),
		ConnSoftBorder: argb(255, 196, 181, 253),
		ConnText:       rgb(109, 40, 217),
		ConnDot:        argb(255, 124, 58, 237),

		RowSelBg:       argb(255, 245, 241, 255),
		RowSelBorder:   argb(255, 196, 181, 253),
		RowHoverBg:     argb(255, 249, 246, 255),
		RowHoverBorder: argb(255, 221, 214, 254),
		RowIdleBg:      argb(255, 250, 249, 255),
		RowIdleBorder:  argb(255, 240, 237, 250),

		DelayGoodBg:     argb(255, 236, 253, 245),
		DelayGoodBorder: argb(255, 167, 243, 208),
		DelayGoodText:   rgb(5, 150, 105),
		DelayMidBg:      argb(255, 255, 251, 235),
		DelayMidBorder:  argb(255, 253, 230, 138),
		DelayMidText:    rgb(217, 119, 6),
		DelayBadBg:      argb(255, 254, 242, 242),
		DelayBadBorder:  argb(255, 254, 202, 202),
		DelayBadText:    rgb(220, 38, 38),

		DownBadgeBg:   argb(255, 240, 253, 250),
		DownBadgeIco:  argb(255, 13, 148, 136),
		UpBadgeBg:     argb(255, 243, 238, 255),
		UpBadgeIco:    argb(255, 124, 58, 237),
		DangerBg:      argb(255, 254, 242, 242),
		DangerHoverBg: argb(255, 254, 226, 226),
		DangerBorder:  argb(255, 254, 202, 202),
		DangerText:    rgb(220, 38, 38),

		Swatch1: argb(255, 167, 139, 250),
		Swatch2: argb(255, 109, 40, 217),
	},
	{
		ID:     "coral",
		Name:   "绯红暖阳",
		IsDark: false,

		CanvasTop:      argb(255, 254, 246, 247),
		CanvasBottom:   argb(255, 252, 238, 240),
		CaptionRGB:     rgb(254, 246, 247),
		CaptionTextRGB: rgb(56, 24, 32),

		SidebarBg:       argb(255, 252, 238, 241),
		ContentBg:       argb(255, 254, 248, 249),
		FooterBg:        argb(255, 252, 241, 243),
		CardBg:          argb(255, 255, 255, 255),
		CardBorder:      argb(255, 243, 222, 227),
		CardHoverBorder: argb(255, 253, 164, 175),
		Divider:         argb(255, 248, 232, 236),
		TrackBg:         argb(255, 252, 241, 243),
		SubtleBg:        argb(255, 255, 249, 250),
		SubtleHoverBg:   argb(255, 255, 241, 242),
		SwitchOff:       argb(255, 224, 205, 210),
		SwitchOffHover:  argb(255, 198, 172, 179),

		InputIdleBg:   argb(255, 255, 249, 250),
		InputFocusBg:  argb(255, 255, 255, 255),
		InputIdleRGB:  rgb(255, 249, 250),
		InputFocusRGB: rgb(255, 255, 255),
		InputTextRGB:  rgb(56, 24, 32),

		TextPrimary:   rgb(56, 24, 32),
		TextSecondary: rgb(95, 58, 67),
		TextMuted:     rgb(138, 102, 111),
		TextFaint:     rgb(179, 148, 156),

		Accent1:          argb(255, 244, 63, 94),
		Accent2:          argb(255, 225, 29, 72),
		AccentHover1:     argb(255, 251, 113, 133),
		AccentHover2:     argb(255, 190, 18, 60),
		AccentSoftBg:     argb(255, 255, 241, 242),
		AccentSoftBorder: argb(255, 254, 205, 211),
		AccentText:       rgb(225, 29, 72),
		AccentGlow:       argb(28, 225, 29, 72),
		StackBar1:        argb(255, 225, 29, 72),
		StackBar2:        argb(255, 251, 113, 133),
		StackBar3:        argb(255, 254, 205, 211),

		Global1:          argb(255, 249, 115, 22),
		Global2:          argb(255, 234, 88, 12),
		GlobalSoftBg:     argb(255, 255, 247, 237),
		GlobalSoftBorder: argb(255, 254, 215, 170),
		GlobalText:       rgb(234, 88, 12),

		Conn1:          argb(255, 251, 113, 133),
		Conn2:          argb(255, 225, 29, 72),
		ConnSwitch:     argb(255, 244, 63, 94),
		ConnSwitchHov:  argb(255, 225, 29, 72),
		ConnRing:       argb(28, 244, 63, 94),
		ConnSoftBg:     argb(255, 255, 241, 242),
		ConnSoftBorder: argb(255, 254, 205, 211),
		ConnText:       rgb(225, 29, 72),
		ConnDot:        argb(255, 244, 63, 94),

		RowSelBg:       argb(255, 255, 243, 245),
		RowSelBorder:   argb(255, 254, 205, 211),
		RowHoverBg:     argb(255, 255, 247, 248),
		RowHoverBorder: argb(255, 254, 226, 226),
		RowIdleBg:      argb(255, 254, 250, 250),
		RowIdleBorder:  argb(255, 248, 236, 238),

		DelayGoodBg:     argb(255, 236, 253, 245),
		DelayGoodBorder: argb(255, 167, 243, 208),
		DelayGoodText:   rgb(5, 150, 105),
		DelayMidBg:      argb(255, 255, 251, 235),
		DelayMidBorder:  argb(255, 253, 230, 138),
		DelayMidText:    rgb(217, 119, 6),
		DelayBadBg:      argb(255, 254, 242, 242),
		DelayBadBorder:  argb(255, 254, 202, 202),
		DelayBadText:    rgb(220, 38, 38),

		DownBadgeBg:   argb(255, 236, 253, 245),
		DownBadgeIco:  argb(255, 16, 185, 129),
		UpBadgeBg:     argb(255, 255, 241, 242),
		UpBadgeIco:    argb(255, 225, 29, 72),
		DangerBg:      argb(255, 254, 242, 242),
		DangerHoverBg: argb(255, 254, 226, 226),
		DangerBorder:  argb(255, 254, 202, 202),
		DangerText:    rgb(220, 38, 38),

		Swatch1: argb(255, 251, 113, 133),
		Swatch2: argb(255, 225, 29, 72),
	},
	{
		ID:     "obsidian",
		Name:   "暗夜墨玉",
		IsDark: true,

		CanvasTop:      argb(255, 15, 23, 42),
		CanvasBottom:   argb(255, 11, 17, 32),
		CaptionRGB:     rgb(15, 23, 42),
		CaptionTextRGB: rgb(241, 245, 249),

		SidebarBg:       argb(255, 15, 23, 42),
		ContentBg:       argb(255, 17, 24, 39),
		FooterBg:        argb(255, 15, 23, 42),
		CardBg:          argb(255, 30, 41, 59),
		CardBorder:      argb(255, 51, 65, 85),
		CardHoverBorder: argb(255, 96, 165, 250),
		Divider:         argb(255, 51, 65, 85),
		TrackBg:         argb(255, 15, 23, 42),
		SubtleBg:        argb(255, 30, 41, 59),
		SubtleHoverBg:   argb(255, 39, 53, 76),
		SwitchOff:       argb(255, 71, 85, 105),
		SwitchOffHover:  argb(255, 100, 116, 139),

		InputIdleBg:   argb(255, 15, 23, 42),
		InputFocusBg:  argb(255, 22, 33, 54),
		InputIdleRGB:  rgb(15, 23, 42),
		InputFocusRGB: rgb(22, 33, 54),
		InputTextRGB:  rgb(241, 245, 249),

		TextPrimary:   rgb(248, 250, 252),
		TextSecondary: rgb(203, 213, 225),
		TextMuted:     rgb(148, 163, 184),
		TextFaint:     rgb(100, 116, 139),

		Accent1:          argb(255, 56, 189, 248),
		Accent2:          argb(255, 37, 99, 235),
		AccentHover1:     argb(255, 125, 211, 252),
		AccentHover2:     argb(255, 59, 130, 246),
		AccentSoftBg:     argb(255, 23, 37, 84),
		AccentSoftBorder: argb(255, 37, 99, 235),
		AccentText:       rgb(96, 165, 250),
		AccentGlow:       argb(56, 56, 189, 248),
		StackBar1:        argb(255, 56, 189, 248),
		StackBar2:        argb(255, 96, 165, 250),
		StackBar3:        argb(255, 51, 65, 85),

		Global1:          argb(255, 129, 140, 248),
		Global2:          argb(255, 79, 70, 229),
		GlobalSoftBg:     argb(255, 30, 27, 75),
		GlobalSoftBorder: argb(255, 99, 102, 241),
		GlobalText:       rgb(165, 180, 252),

		Conn1:          argb(255, 52, 211, 153),
		Conn2:          argb(255, 5, 150, 105),
		ConnSwitch:     argb(255, 16, 185, 129),
		ConnSwitchHov:  argb(255, 5, 150, 105),
		ConnRing:       argb(45, 16, 185, 129),
		ConnSoftBg:     argb(255, 6, 78, 59),
		ConnSoftBorder: argb(255, 16, 185, 129),
		ConnText:       rgb(110, 231, 183),
		ConnDot:        argb(255, 52, 211, 153),

		RowSelBg:       argb(255, 23, 37, 84),
		RowSelBorder:   argb(255, 37, 99, 235),
		RowHoverBg:     argb(255, 36, 49, 71),
		RowHoverBorder: argb(255, 71, 85, 105),
		RowIdleBg:      argb(255, 22, 31, 47),
		RowIdleBorder:  argb(255, 41, 53, 72),

		DelayGoodBg:     argb(255, 6, 78, 59),
		DelayGoodBorder: argb(255, 16, 185, 129),
		DelayGoodText:   rgb(110, 231, 183),
		DelayMidBg:      argb(255, 69, 26, 3),
		DelayMidBorder:  argb(255, 217, 119, 6),
		DelayMidText:    rgb(252, 211, 77),
		DelayBadBg:      argb(255, 69, 10, 10),
		DelayBadBorder:  argb(255, 220, 38, 38),
		DelayBadText:    rgb(252, 165, 165),

		DownBadgeBg:   argb(255, 6, 78, 59),
		DownBadgeIco:  argb(255, 52, 211, 153),
		UpBadgeBg:     argb(255, 23, 37, 84),
		UpBadgeIco:    argb(255, 96, 165, 250),
		DangerBg:      argb(255, 69, 10, 10),
		DangerHoverBg: argb(255, 127, 29, 29),
		DangerBorder:  argb(255, 185, 28, 28),
		DangerText:    rgb(252, 165, 165),

		Swatch1: argb(255, 51, 65, 85),
		Swatch2: argb(255, 15, 23, 42),
	},
}

var (
	activeThemeID      = "emerald"
	appliedBrushTheme  = ""
	themePreviewActive bool
)

func normalizeThemeID(id string) string {
	low := strings.ToLower(strings.TrimSpace(id))
	for _, t := range builtinThemes {
		if t.ID == low {
			return t.ID
		}
	}
	return builtinThemes[0].ID
}

func resolveTheme(id string) uiTheme {
	norm := normalizeThemeID(id)
	for _, t := range builtinThemes {
		if t.ID == norm {
			return t
		}
	}
	return builtinThemes[0]
}

func currentTheme() uiTheme {
	return resolveTheme(activeThemeID)
}

// syncThemeFromID 更新全局激活主题、重建 GDI 控件画刷，并同步刷新所有打开窗口的 Win11 DWM 标题栏与画面。
func syncThemeFromID(id string) {
	norm := normalizeThemeID(id)
	changed := activeThemeID != norm
	activeThemeID = norm
	th := resolveTheme(norm)
	ensureThemeBrushes(th)
	if !changed {
		return
	}
	refreshAllWindowsForTheme(th)
}

func ensureThemeBrushes(th uiTheme) {
	if appliedBrushTheme == th.ID && brushCanvas != 0 && brushInputIdle != 0 && brushInputFocus != 0 {
		return
	}
	old := []uintptr{brushCanvas, brushInputIdle, brushInputFocus}
	brushCanvas, _, _ = procCreateSolidBrush.Call(th.CaptionRGB)
	brushInputIdle, _, _ = procCreateSolidBrush.Call(th.InputIdleRGB)
	brushInputFocus, _, _ = procCreateSolidBrush.Call(th.InputFocusRGB)
	appliedBrushTheme = th.ID
	for _, b := range old {
		if b != 0 {
			procDeleteObject.Call(b)
		}
	}
}

func refreshAllWindowsForTheme(th uiTheme) {
	if mainHwnd != 0 {
		applyWin11WindowTheme(mainHwnd, th.CaptionRGB, th.CaptionTextRGB, th.IsDark)
		procInvalidateRect.Call(mainHwnd, 0, 1)
	}
	if activeSettingsDlg != nil && activeSettingsDlg.hwnd != 0 {
		applyWin11WindowTheme(activeSettingsDlg.hwnd, th.CaptionRGB, th.CaptionTextRGB, th.IsDark)
		for _, ed := range []uintptr{
			activeSettingsDlg.edMixedPort, activeSettingsDlg.edTunMTU,
			activeSettingsDlg.edProxyDom, activeSettingsDlg.edDirectDom,
			activeSettingsDlg.edRealIPDom, activeSettingsDlg.edBypassCIDR,
			activeSettingsDlg.edDirectProc, activeSettingsDlg.edCustomYAML,
		} {
			if ed != 0 {
				procInvalidateRect.Call(ed, 0, 1)
			}
		}
		procInvalidateRect.Call(activeSettingsDlg.hwnd, 0, 1)
	}
	if activeNodeDlg != nil && activeNodeDlg.hwnd != 0 {
		applyWin11WindowTheme(activeNodeDlg.hwnd, th.CaptionRGB, th.CaptionTextRGB, th.IsDark)
		procInvalidateRect.Call(activeNodeDlg.hwnd, 0, 1)
	}
	if activeLogViewer != nil && activeLogViewer.hwnd != 0 {
		applyWin11WindowTheme(activeLogViewer.hwnd, th.CaptionRGB, th.CaptionTextRGB, th.IsDark)
		if activeLogViewer.edSearch != 0 {
			procInvalidateRect.Call(activeLogViewer.edSearch, 0, 1)
		}
		procInvalidateRect.Call(activeLogViewer.hwnd, 0, 1)
	}
}
