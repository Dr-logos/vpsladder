//go:build windows

package main

import (
	"fmt"
	goruntime "runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Win32 常量（纯系统 DLL，遵循 SEC-01）
const (
	popupCSHRedraw = 0x0002
	popupCSVRedraw = 0x0001

	popupWSPopup        = 0x80000000
	popupWSClipSiblings = 0x04000000
	popupWSExTopmost    = 0x00000008
	popupWSExToolWindow = 0x00000080

	popupSWHide       = 0
	popupSWShowNormal = 1

	popupSWPShowWindow = 0x0040
	popupSWPHideWindow = 0x0080
	popupHWNDTopmost   = ^uintptr(0) // (HWND)-1

	popupWMCreate      = 0x0001
	popupWMDestroy     = 0x0002
	popupWMActivate    = 0x0006
	popupWMPaint       = 0x000F
	popupWMClose       = 0x0010
	popupWMEraseBkgnd  = 0x0014
	popupWMKeyDown     = 0x0100
	popupWMTimer       = 0x0113
	popupWMMouseMove   = 0x0200
	popupWMLButtonUp   = 0x0202
	popupWMRButtonUp   = 0x0205
	popupWMMouseLeave  = 0x02A3
	popupWMDpiChanged  = 0x02E0
	popupWMAppShow     = 0x8001
	popupWMAppRefresh  = 0x8002
	popupWMAppHide     = 0x8003
	popupTimerRefresh  = 1

	popupWAInactive = 0
	popupVKTab      = 0x09
	popupVKReturn   = 0x0D
	popupVKEscape   = 0x1B
	popupVKSpace    = 0x20
	popupVKLeft     = 0x25
	popupVKUp       = 0x26
	popupVKRight    = 0x27
	popupVKDown     = 0x28

	popupTMELeave = 0x00000002

	popupMonitorDefaultToNearest = 0x00000002
	popupIDCArrow                = 32512

	popupDWMWAUseImmersiveDarkMode = 20
	popupDWMWAWindowCornerPref     = 33
	popupDWMWABorderColor          = 34
	popupDWMWCPRound               = 2

	popupSPIGetHighContrast = 0x0042
	popupHCFHighContrastOn  = 0x00000001

	popupColorWindow        = 5
	popupColorWindowText    = 8
	popupColorHighlight     = 13
	popupColorHighlightText = 14
	popupColorGrayText      = 17
	popupColorBtnFace       = 15

	popupLogPixelsX       = 88
	popupTransparent      = 1
	popupClearTypeQuality = 5
	popupFWNormal         = 400
	popupFWSemiBold       = 600
	popupFWBold           = 700
	popupDefaultCharset   = 1
	popupOutDefaultPrecis = 0
	popupClipDefault      = 0
	popupDefaultPitch     = 0
	popupPSolid           = 0
	popupNullBrush        = 5
	popupSRCCopy          = 0x00CC0020

	popupDTLeft        = 0x00000000
	popupDTCenter      = 0x00000001
	popupDTRight       = 0x00000002
	popupDTVCenter     = 0x00000004
	popupDTSingleLine  = 0x00000020
	popupDTNoPrefix    = 0x00000800
	popupDTEndEllipsis = 0x00008000

	trayPopupClassName      = "vpsladderTrayPopupClass"
	trayPopupLogicalW       = 292
	trayPopupLogicalH       = 346
	trayPopupMarginDP       = 8
	trayPopupToggleDebounce = 240 * time.Millisecond
)

var (
	modGdi32Popup  = windows.NewLazySystemDLL("gdi32.dll")
	modDwmPopup    = windows.NewLazySystemDLL("dwmapi.dll")
	modKernelPopup = windows.NewLazySystemDLL("kernel32.dll")

	popupProcGetModuleHandleW      = modKernelPopup.NewProc("GetModuleHandleW")
	popupProcRegisterClassExW      = modUser32Tray.NewProc("RegisterClassExW")
	popupProcCreateWindowExW       = modUser32Tray.NewProc("CreateWindowExW")
	popupProcDestroyWindow         = modUser32Tray.NewProc("DestroyWindow")
	popupProcDefWindowProcW        = modUser32Tray.NewProc("DefWindowProcW")
	popupProcGetMessageW           = modUser32Tray.NewProc("GetMessageW")
	popupProcTranslateMessage      = modUser32Tray.NewProc("TranslateMessage")
	popupProcDispatchMessageW      = modUser32Tray.NewProc("DispatchMessageW")
	popupProcPostMessageW          = modUser32Tray.NewProc("PostMessageW")
	popupProcPostQuitMessage       = modUser32Tray.NewProc("PostQuitMessage")
	popupProcShowWindow            = modUser32Tray.NewProc("ShowWindow")
	popupProcSetWindowPos          = modUser32Tray.NewProc("SetWindowPos")
	popupProcSetForegroundWindow   = modUser32Tray.NewProc("SetForegroundWindow")
	popupProcSetFocus              = modUser32Tray.NewProc("SetFocus")
	popupProcInvalidateRect        = modUser32Tray.NewProc("InvalidateRect")
	popupProcBeginPaint            = modUser32Tray.NewProc("BeginPaint")
	popupProcEndPaint              = modUser32Tray.NewProc("EndPaint")
	popupProcGetClientRect         = modUser32Tray.NewProc("GetClientRect")
	popupProcGetCursorPos          = modUser32Tray.NewProc("GetCursorPos")
	popupProcMonitorFromPoint      = modUser32Tray.NewProc("MonitorFromPoint")
	popupProcGetMonitorInfoW       = modUser32Tray.NewProc("GetMonitorInfoW")
	popupProcGetDpiForWindow       = modUser32Tray.NewProc("GetDpiForWindow")
	popupProcGetDC                 = modUser32Tray.NewProc("GetDC")
	popupProcReleaseDC             = modUser32Tray.NewProc("ReleaseDC")
	popupProcLoadCursorW           = modUser32Tray.NewProc("LoadCursorW")
	popupProcTrackMouseEvent       = modUser32Tray.NewProc("TrackMouseEvent")
	popupProcSetTimer              = modUser32Tray.NewProc("SetTimer")
	popupProcKillTimer             = modUser32Tray.NewProc("KillTimer")
	popupProcSetWindowRgn          = modUser32Tray.NewProc("SetWindowRgn")
	popupProcDrawTextW             = modUser32Tray.NewProc("DrawTextW")
	popupProcFillRect              = modUser32Tray.NewProc("FillRect")
	popupProcSystemParametersInfoW = modUser32Tray.NewProc("SystemParametersInfoW")
	popupProcGetSysColor           = modUser32Tray.NewProc("GetSysColor")

	popupProcCreateCompatibleDC     = modGdi32Popup.NewProc("CreateCompatibleDC")
	popupProcDeleteDC               = modGdi32Popup.NewProc("DeleteDC")
	popupProcCreateCompatibleBitmap = modGdi32Popup.NewProc("CreateCompatibleBitmap")
	popupProcSelectObject           = modGdi32Popup.NewProc("SelectObject")
	popupProcDeleteObject           = modGdi32Popup.NewProc("DeleteObject")
	popupProcBitBlt                 = modGdi32Popup.NewProc("BitBlt")
	popupProcCreateSolidBrush       = modGdi32Popup.NewProc("CreateSolidBrush")
	popupProcCreatePen              = modGdi32Popup.NewProc("CreatePen")
	popupProcGetStockObject         = modGdi32Popup.NewProc("GetStockObject")
	popupProcRoundRect              = modGdi32Popup.NewProc("RoundRect")
	popupProcEllipse                = modGdi32Popup.NewProc("Ellipse")
	popupProcCreateRoundRectRgn     = modGdi32Popup.NewProc("CreateRoundRectRgn")
	popupProcCreateFontW            = modGdi32Popup.NewProc("CreateFontW")
	popupProcSetBkMode              = modGdi32Popup.NewProc("SetBkMode")
	popupProcSetTextColor           = modGdi32Popup.NewProc("SetTextColor")
	popupProcGetDeviceCaps          = modGdi32Popup.NewProc("GetDeviceCaps")

	popupProcDwmSetWindowAttribute = modDwmPopup.NewProc("DwmSetWindowAttribute")
)

type winPoint struct {
	X, Y int32
}

type winMsg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
}

type winWndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type winPaintStruct struct {
	Hdc         uintptr
	FErase      int32
	RcPaint     winRect
	FRestore    int32
	FIncUpdate  int32
	RgbReserved [32]byte
}

type winMonitorInfo struct {
	CbSize    uint32
	RcMonitor winRect
	RcWork    winRect
	DwFlags   uint32
}

type winTrackMouseEvent struct {
	CbSize      uint32
	DwFlags     uint32
	HwndTrack   uintptr
	DwHoverTime uint32
}

type winHighContrast struct {
	CbSize        uint32
	DwFlags       uint32
	LpszDefaultSm uintptr
}

// trayPopupAction 标识自定义托盘弹出面板中的操作项。
type trayPopupAction int

const (
	trayPopupActNone trayPopupAction = iota
	trayPopupActToggle
	trayPopupActSwitchProfile
	trayPopupActSwitchProto
	trayPopupActSysProxy
	trayPopupActTunMode
	trayPopupActAutostart
	trayPopupActShow
	trayPopupActQuit
)

// trayPopupView 是自定义深色托盘面板的不可变渲染快照。
type trayPopupView struct {
	Running             bool
	HasError            bool
	NodeSummary         string // 节点 · 协议 · 分流模式
	SpeedSummary        string // ↓ 0 B/s  ↑ 0 B/s
	UptimeText          string // 运行 01:23
	ErrorSummary        string
	ToggleLabel         string // 启动代理 | 停止代理
	SwitchProfileText   string // → <下一节点> | 仅 1 个
	SwitchProfileDis    bool
	SwitchProtoText     string // REALITY | HY2 | 单协议 | —
	SwitchProtoDis      bool
	SysProxyOn          bool
	SysProxyText        string // 已开 | 已关 | TUN 接管
	SysDisabled         bool
	TunMode             bool
	TunPending          bool
	TunModeText         string // 已开 | 待提权 | 已关
	AutostartOn         bool
}

type trayPopupItem struct {
	Action    trayPopupAction
	Label     string
	Badge     string
	BadgeKind string // "" | "ok" | "warn" | "muted" | "accent"
	Rect      winRect
	Primary   bool
	Footer    bool
	Danger    bool
	Disabled  bool
}

type trayPopupLayout struct {
	Width       int32
	Height      int32
	Scale       float64
	CardRect    winRect
	DividerY    int32
	Items       []trayPopupItem
	CornerRadPx int32
}

// nextProfileInCycle 按节点列表顺序返回当前节点之后的下一个节点；节点数不足 2 个时返回空串。
func nextProfileInCycle(names []string, current string) string {
	if len(names) < 2 {
		return ""
	}
	for i, n := range names {
		if n == current {
			return names[(i+1)%len(names)]
		}
	}
	return names[0]
}

// nextProtocolForTray 返回当前节点可用的备用协议（reality <-> hy2）；单协议节点返回空串。
func nextProtocolForTray(avail []string, current string) string {
	if len(avail) < 2 {
		return ""
	}
	for _, p := range avail {
		if p != current {
			return p
		}
	}
	return ""
}

func shortProtocolLabel(proto string) string {
	switch proto {
	case "reality":
		return "REALITY"
	case "hy2":
		return "HY2"
	default:
		return "—"
	}
}

// buildTrayPopupView 根据最新 ProxyStatus 与节点/协议列表构造托盘面板展示数据，与主界面口径一致。
func buildTrayPopupView(st *ProxyStatus, autostart bool, fallbackProfile string, profileNames, availProtos []string, effectiveProto string, tunPending bool) trayPopupView {
	v := trayPopupView{
		AutostartOn:       autostart,
		ToggleLabel:       "启动代理",
		SwitchProfileText: "仅 1 个",
		SwitchProfileDis:  true,
		SwitchProtoText:   "—",
		SwitchProtoDis:    true,
		SysProxyText:      "已关",
		SysDisabled:       true,
		TunPending:        tunPending,
		TunModeText:       "已关",
	}

	curProf := fallbackProfile
	if st != nil {
		v.Running = st.Running
		v.TunMode = st.TunMode
		v.TunPending = tunPending || st.TunPending
		v.SysProxyOn = st.SysProxy
		v.HasError = st.Error != ""
		v.ErrorSummary = st.Error
		if st.TunMode {
			v.TunPending = false
			v.TunModeText = "已开"
		} else if v.TunPending {
			v.TunModeText = "待提权"
		}
		if st.Running && st.Profile != "" {
			curProf = st.Profile
		} else if st.LastProfile != "" {
			curProf = st.LastProfile
		}
	} else if v.TunPending {
		v.TunModeText = "待提权"
	}

	if nextProf := nextProfileInCycle(profileNames, curProf); nextProf != "" {
		v.SwitchProfileText = "→ " + nextProf
		v.SwitchProfileDis = false
	} else if len(profileNames) == 0 {
		v.SwitchProfileText = "无节点"
	}

	curProto := effectiveProto
	if st != nil && st.Running && st.Node != "" {
		curProto = st.Node
	}
	if len(availProtos) >= 2 && curProto != "" {
		v.SwitchProtoText = shortProtocolLabel(curProto)
		v.SwitchProtoDis = false
	} else if len(availProtos) == 1 {
		v.SwitchProtoText = shortProtocolLabel(availProtos[0]) + "·单"
		v.SwitchProtoDis = true
	}

	if st == nil {
		if curProf != "" {
			v.NodeSummary = "未启动 · " + curProf
		} else {
			v.NodeSummary = "尚未配置节点"
		}
		v.SpeedSummary = "点击下方启动本地代理"
		return v
	}

	modeLabel := "智能分流"
	if st.RouteMode == "global" {
		modeLabel = "全局代理"
	}

	if st.Running {
		v.ToggleLabel = "停止代理"
		if st.TunMode {
			v.SysProxyText = "TUN 接管"
			v.SysDisabled = true
		} else {
			v.SysDisabled = false
			if st.SysProxy {
				v.SysProxyText = "已开"
			} else {
				v.SysProxyText = "已关"
			}
		}
		proto := shortProtocolLabel(st.Node)
		if proto == "—" {
			proto = st.Node
		}
		if curProf != "" && proto != "" {
			v.NodeSummary = fmt.Sprintf("%s · %s · %s", curProf, proto, modeLabel)
		} else if curProf != "" {
			v.NodeSummary = fmt.Sprintf("%s · %s", curProf, modeLabel)
		} else {
			v.NodeSummary = modeLabel
		}
		v.SpeedSummary = fmt.Sprintf("↓ %s/s   ↑ %s/s", humanBytes(st.Down), humanBytes(st.Up))
		if st.Uptime != "" {
			v.UptimeText = "运行 " + st.Uptime
		}
		return v
	}

	if curProf != "" {
		v.NodeSummary = fmt.Sprintf("未启动 · %s · %s", curProf, modeLabel)
	} else {
		v.NodeSummary = "还没有节点 · 打开主界面部署"
	}
	if st.Error != "" {
		v.SpeedSummary = st.Error
	} else {
		v.SpeedSummary = "点击下方按钮快速启动代理"
	}
	return v
}

func scaleDP(dp int, scale float64) int32 {
	if scale <= 0 {
		scale = 1
	}
	return int32(float64(dp)*scale + 0.5)
}

// computeTrayPopupLayout 按当前显示器 DPI 缩放计算状态卡、快捷切换项与底部双按钮的命中矩形。
func computeTrayPopupLayout(scale float64, view trayPopupView) trayPopupLayout {
	if scale < 0.75 {
		scale = 1.0
	}
	s := func(dp int) int32 { return scaleDP(dp, scale) }
	w := s(trayPopupLogicalW)
	h := s(trayPopupLogicalH)
	pad := s(12)
	innerR := w - pad

	profKind := "muted"
	if !view.SwitchProfileDis {
		profKind = "accent"
	}
	protoKind := "muted"
	if !view.SwitchProtoDis {
		protoKind = "accent"
	}
	sysKind := "muted"
	if view.TunMode && view.Running {
		sysKind = "accent"
	} else if view.SysProxyOn && !view.SysDisabled {
		sysKind = "ok"
	}
	tunKind := "muted"
	if view.TunMode {
		tunKind = "ok"
	} else if view.TunPending {
		tunKind = "warn"
	}
	autoBadge := "已关"
	autoKind := "muted"
	if view.AutostartOn {
		autoBadge = "已开"
		autoKind = "ok"
	}

	footGap := s(8)
	footW := (innerR - pad - footGap) / 2

	items := []trayPopupItem{
		{
			Action:  trayPopupActToggle,
			Label:   view.ToggleLabel,
			Rect:    winRect{Left: pad, Top: s(76), Right: innerR, Bottom: s(110)},
			Primary: !view.Running,
			Danger:  view.Running,
		},
		{
			Action:    trayPopupActSwitchProfile,
			Label:     "切换节点",
			Badge:     view.SwitchProfileText,
			BadgeKind: profKind,
			Rect:      winRect{Left: pad, Top: s(118), Right: innerR, Bottom: s(150)},
			Disabled:  view.SwitchProfileDis,
		},
		{
			Action:    trayPopupActSwitchProto,
			Label:     "切换协议",
			Badge:     view.SwitchProtoText,
			BadgeKind: protoKind,
			Rect:      winRect{Left: pad, Top: s(152), Right: innerR, Bottom: s(184)},
			Disabled:  view.SwitchProtoDis,
		},
		{
			Action:    trayPopupActSysProxy,
			Label:     "系统代理",
			Badge:     view.SysProxyText,
			BadgeKind: sysKind,
			Rect:      winRect{Left: pad, Top: s(186), Right: innerR, Bottom: s(218)},
			Disabled:  view.SysDisabled,
		},
		{
			Action:    trayPopupActTunMode,
			Label:     "TUN 模式",
			Badge:     view.TunModeText,
			BadgeKind: tunKind,
			Rect:      winRect{Left: pad, Top: s(220), Right: innerR, Bottom: s(252)},
		},
		{
			Action:    trayPopupActAutostart,
			Label:     "开机自启",
			Badge:     autoBadge,
			BadgeKind: autoKind,
			Rect:      winRect{Left: pad, Top: s(254), Right: innerR, Bottom: s(286)},
		},
		{
			Action: trayPopupActShow,
			Label:  "显示主窗口",
			Rect:   winRect{Left: pad, Top: s(302), Right: pad + footW, Bottom: s(334)},
			Footer: true,
		},
		{
			Action: trayPopupActQuit,
			Label:  "退出",
			Rect:   winRect{Left: pad + footW + footGap, Top: s(302), Right: innerR, Bottom: s(334)},
			Footer: true,
			Danger: true,
		},
	}

	return trayPopupLayout{
		Width:       w,
		Height:      h,
		Scale:       scale,
		CardRect:    winRect{Left: pad, Top: s(12), Right: innerR, Bottom: s(68)},
		DividerY:    s(294),
		Items:       items,
		CornerRadPx: s(10),
	}
}

// computeTrayPopupRect 根据鼠标位置与当前显示器工作区（支持上/下/左/右任务栏及多屏负坐标）计算不越界弹出坐标。
func computeTrayPopupRect(cursorX, cursorY, winW, winH int32, work winRect, margin int32) (x, y int32) {
	if margin < 0 {
		margin = 0
	}
	minX := work.Left + margin
	maxX := work.Right - margin - winW
	if maxX < minX {
		maxX = minX
	}
	minY := work.Top + margin
	maxY := work.Bottom - margin - winH
	if maxY < minY {
		maxY = minY
	}

	switch {
	case cursorY >= work.Bottom:
		// 任务栏在底部：贴工作区下沿向上展开
		x = cursorX - winW/2
		y = work.Bottom - margin - winH
	case cursorY <= work.Top:
		// 任务栏在顶部：贴工作区上沿向下展开
		x = cursorX - winW/2
		y = work.Top + margin
	case cursorX <= work.Left:
		// 任务栏在左侧：贴工作区左沿向右展开
		x = work.Left + margin
		y = cursorY - winH/2
	case cursorX >= work.Right:
		// 任务栏在右侧：贴工作区右沿向左展开
		x = work.Right - margin - winW
		y = cursorY - winH/2
	default:
		// 光标位于工作区内（例如 Windows 11 折叠托盘浮层）：优先在光标左上方展开，不够则自动翻转
		if cursorY-margin-winH >= minY {
			y = cursorY - margin - winH
		} else {
			y = cursorY + margin
		}
		if cursorX-winW/2 >= minX && cursorX-winW/2 <= maxX {
			x = cursorX - winW/2
		} else if cursorX-winW >= minX {
			x = cursorX - winW
		} else {
			x = cursorX
		}
	}

	if x < minX {
		x = minX
	} else if x > maxX {
		x = maxX
	}
	if y < minY {
		y = minY
	} else if y > maxY {
		y = maxY
	}
	return x, y
}

func hitTestTrayPopup(layout trayPopupLayout, x, y int32) int {
	for i, it := range layout.Items {
		if x >= it.Rect.Left && x <= it.Rect.Right && y >= it.Rect.Top && y <= it.Rect.Bottom {
			return i
		}
	}
	return -1
}

// nextPopupFocusIndex 在可用按钮之间循环移动键盘焦点，自动跳过禁用项。
func nextPopupFocusIndex(items []trayPopupItem, cur int, delta int) int {
	n := len(items)
	if n == 0 {
		return -1
	}
	if delta == 0 {
		delta = 1
	}
	start := cur
	if start < 0 || start >= n {
		if delta > 0 {
			start = -1
		} else {
			start = n
		}
	}
	for step := 0; step < n; step++ {
		idx := (start + delta*(step+1)) % n
		if idx < 0 {
			idx += n
		}
		if !items[idx].Disabled {
			return idx
		}
	}
	return -1
}

// shouldToggleClosePopup 判断再次右键托盘时应关闭而非立刻重开（含 WA_INACTIVE 刚失焦隐藏的防抖窗口）。
func shouldToggleClosePopup(visible bool, lastHideNano, nowNano int64, debounce time.Duration) bool {
	if visible {
		return true
	}
	if lastHideNano <= 0 || debounce <= 0 {
		return false
	}
	diff := time.Duration(nowNano - lastHideNano)
	return diff >= 0 && diff < debounce
}

type trayPopupController struct {
	mu            sync.Mutex
	app           *App
	hwnd          uintptr
	ready         atomic.Bool
	visible       atomic.Bool
	closing       atomic.Bool
	lastHideNano  atomic.Int64
	view          trayPopupView
	layout        trayPopupLayout
	cursor        winPoint
	hoverIdx      int
	focusIdx      int
	trackingMouse bool
	dwmRounded    bool
	refreshBusy   atomic.Bool
	onAction      func(trayPopupAction) // 仅测试注入：拦截真实窗口点击/键盘动作分发
}

var (
	trayPopup             = &trayPopupController{hoverIdx: -1, focusIdx: -1}
	trayPopupByHWNDMu     sync.RWMutex
	trayPopupByHWND       = make(map[uintptr]*trayPopupController)
	trayPopupWndProcOnce  sync.Once
	trayPopupWndProcPtr   uintptr
	trayPopupClassRegOnce sync.Once
	trayPopupClassRegErr  error
)

func registerTrayPopupWindow(hwnd uintptr, c *trayPopupController) {
	trayPopupByHWNDMu.Lock()
	trayPopupByHWND[hwnd] = c
	trayPopupByHWNDMu.Unlock()
}

func lookupTrayPopupWindow(hwnd uintptr) *trayPopupController {
	trayPopupByHWNDMu.RLock()
	c := trayPopupByHWND[hwnd]
	trayPopupByHWNDMu.RUnlock()
	return c
}

func unregisterTrayPopupWindow(hwnd uintptr) {
	trayPopupByHWNDMu.Lock()
	delete(trayPopupByHWND, hwnd)
	trayPopupByHWNDMu.Unlock()
}

func (c *trayPopupController) isVisible() bool {
	return c.visible.Load()
}

// Start 在独立锁定 OS 线程的 goroutine 上创建隐藏的自定义深色弹出窗口并运行其消息循环。
func (c *trayPopupController) Start(a *App) error {
	if c.ready.Load() {
		return nil
	}
	c.closing.Store(false)
	readyCh := make(chan error, 1)
	go func() {
		goruntime.LockOSThread()
		defer goruntime.UnlockOSThread()
		defer func() {
			c.ready.Store(false)
			c.visible.Store(false)
			c.mu.Lock()
			h := c.hwnd
			c.hwnd = 0
			c.mu.Unlock()
			if h != 0 {
				unregisterTrayPopupWindow(h)
			}
		}()
		defer func() {
			if r := recover(); r != nil {
				aiEvent("error", "tray_popup_panic", map[string]any{"panic": fmt.Sprint(r)})
			}
		}()

		hwnd, err := c.createHiddenWindow()
		if err != nil {
			readyCh <- err
			return
		}
		registerTrayPopupWindow(hwnd, c)
		c.mu.Lock()
		c.app = a
		c.hwnd = hwnd
		c.hoverIdx = -1
		c.focusIdx = -1
		c.mu.Unlock()
		c.ready.Store(true)
		readyCh <- nil

		var msg winMsg
		for {
			ret, _, _ := popupProcGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
			if int32(ret) <= 0 {
				break
			}
			_, _, _ = popupProcTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
			_, _, _ = popupProcDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
		}
	}()

	select {
	case err := <-readyCh:
		return err
	case <-time.After(3 * time.Second):
		return fmt.Errorf("创建自定义托盘面板超时")
	}
}

func (c *trayPopupController) createHiddenWindow() (uintptr, error) {
	hInst, _, _ := popupProcGetModuleHandleW.Call(0)
	clsPtr, err := windows.UTF16PtrFromString(trayPopupClassName)
	if err != nil {
		return 0, err
	}

	trayPopupWndProcOnce.Do(func() {
		trayPopupWndProcPtr = windows.NewCallback(trayPopupWndProc)
	})
	trayPopupClassRegOnce.Do(func() {
		cursor, _, _ := popupProcLoadCursorW.Call(0, popupIDCArrow)
		wc := winWndClassExW{
			CbSize:        uint32(unsafe.Sizeof(winWndClassExW{})),
			Style:         popupCSHRedraw | popupCSVRedraw,
			LpfnWndProc:   trayPopupWndProcPtr,
			HInstance:     hInst,
			HCursor:       cursor,
			LpszClassName: clsPtr,
		}
		atom, _, regErr := popupProcRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
		if atom == 0 {
			trayPopupClassRegErr = fmt.Errorf("RegisterClassExW 失败: %v", regErr)
		}
	})
	if trayPopupClassRegErr != nil {
		return 0, trayPopupClassRegErr
	}

	titlePtr, _ := windows.UTF16PtrFromString("vpsladder")
	hwnd, _, createErr := popupProcCreateWindowExW.Call(
		popupWSExTopmost|popupWSExToolWindow,
		uintptr(unsafe.Pointer(clsPtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		popupWSPopup|popupWSClipSiblings,
		0, 0, trayPopupLogicalW, trayPopupLogicalH,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return 0, fmt.Errorf("CreateWindowExW 失败: %v", createErr)
	}

	// Windows 11 原生深色圆角与细边框（Windows 10 自动降级为 SetWindowRgn 圆角）
	dark := int32(1)
	_, _, _ = popupProcDwmSetWindowAttribute.Call(hwnd, popupDWMWAUseImmersiveDarkMode, uintptr(unsafe.Pointer(&dark)), unsafe.Sizeof(dark))
	corner := uint32(popupDWMWCPRound)
	hr, _, _ := popupProcDwmSetWindowAttribute.Call(hwnd, popupDWMWAWindowCornerPref, uintptr(unsafe.Pointer(&corner)), unsafe.Sizeof(corner))
	if hr == 0 {
		c.dwmRounded = true
		borderBGR := uint32(rgbToBGR(0x24, 0x30, 0x47))
		_, _, _ = popupProcDwmSetWindowAttribute.Call(hwnd, popupDWMWABorderColor, uintptr(unsafe.Pointer(&borderBGR)), unsafe.Sizeof(borderBGR))
	}
	return hwnd, nil
}

// Toggle 异步切换显示/隐藏（绝不阻塞 systray 消息泵）。
func (c *trayPopupController) Toggle(a *App) bool {
	if !c.ready.Load() || c.closing.Load() {
		return false
	}
	nowNano := time.Now().UnixNano()
	if shouldToggleClosePopup(c.visible.Load(), c.lastHideNano.Load(), nowNano, trayPopupToggleDebounce) {
		c.Hide()
		return true
	}

	var pt winPoint
	_, _, _ = popupProcGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))

	go func() {
		if c.closing.Load() {
			return
		}
		view := a.snapshotTrayPopupView()
		if c.closing.Load() {
			return
		}
		c.mu.Lock()
		hwnd := c.hwnd
		c.view = view
		c.cursor = pt
		c.hoverIdx = -1
		c.focusIdx = -1
		c.mu.Unlock()
		if hwnd != 0 && !c.closing.Load() {
			_, _, _ = popupProcPostMessageW.Call(hwnd, popupWMAppShow, 0, 0)
		}
	}()
	return true
}

func (c *trayPopupController) Hide() {
	c.mu.Lock()
	hwnd := c.hwnd
	c.mu.Unlock()
	if hwnd != 0 && c.visible.Load() {
		_, _, _ = popupProcPostMessageW.Call(hwnd, popupWMAppHide, 0, 0)
	}
}

func (c *trayPopupController) RefreshView(view trayPopupView) {
	if !c.visible.Load() || c.closing.Load() {
		return
	}
	c.mu.Lock()
	hwnd := c.hwnd
	c.view = view
	c.mu.Unlock()
	if hwnd != 0 && !c.closing.Load() {
		_, _, _ = popupProcPostMessageW.Call(hwnd, popupWMAppRefresh, 0, 0)
	}
}

func (c *trayPopupController) Close() {
	c.closing.Store(true)
	c.mu.Lock()
	hwnd := c.hwnd
	c.mu.Unlock()
	if hwnd != 0 {
		_, _, _ = popupProcPostMessageW.Call(hwnd, popupWMClose, 0, 0)
	}
}

func (c *trayPopupController) queryWindowScale(hwnd uintptr) float64 {
	if popupProcGetDpiForWindow.Find() == nil {
		if dpi, _, _ := popupProcGetDpiForWindow.Call(hwnd); dpi >= 72 && dpi <= 480 {
			return float64(dpi) / 96.0
		}
	}
	hdc, _, _ := popupProcGetDC.Call(hwnd)
	if hdc != 0 {
		dpi, _, _ := popupProcGetDeviceCaps.Call(hdc, popupLogPixelsX)
		_, _, _ = popupProcReleaseDC.Call(hwnd, hdc)
		if dpi >= 72 && dpi <= 480 {
			return float64(dpi) / 96.0
		}
	}
	return 1.0
}

func (c *trayPopupController) monitorWorkAreaAt(pt winPoint) winRect {
	// MonitorFromPoint 接收按值打包的 POINT（x 在低 32 位，y 在高 32 位）
	packed := uintptr(uint32(pt.X)) | (uintptr(uint32(pt.Y)) << 32)
	hmon, _, _ := popupProcMonitorFromPoint.Call(packed, popupMonitorDefaultToNearest)
	var mi winMonitorInfo
	mi.CbSize = uint32(unsafe.Sizeof(mi))
	if hmon != 0 {
		if ok, _, _ := popupProcGetMonitorInfoW.Call(hmon, uintptr(unsafe.Pointer(&mi))); ok != 0 {
			return mi.RcWork
		}
	}
	return winRect{Left: 0, Top: 0, Right: 1920, Bottom: 1040}
}

func (c *trayPopupController) showOnUIThread(hwnd uintptr) {
	c.mu.Lock()
	pt := c.cursor
	view := c.view
	c.mu.Unlock()

	work := c.monitorWorkAreaAt(pt)
	// 先按初步 DPI 定位到目标显示器再读取准确 Per-Monitor DPI
	scale := c.queryWindowScale(hwnd)
	layout := computeTrayPopupLayout(scale, view)
	margin := scaleDP(trayPopupMarginDP, scale)
	x, y := computeTrayPopupRect(pt.X, pt.Y, layout.Width, layout.Height, work, margin)

	_, _, _ = popupProcSetWindowPos.Call(hwnd, popupHWNDTopmost, uintptr(x), uintptr(y), uintptr(layout.Width), uintptr(layout.Height), popupSWPHideWindow)
	if newScale := c.queryWindowScale(hwnd); newScale != scale {
		scale = newScale
		layout = computeTrayPopupLayout(scale, view)
		margin = scaleDP(trayPopupMarginDP, scale)
		x, y = computeTrayPopupRect(pt.X, pt.Y, layout.Width, layout.Height, work, margin)
	}

	if !c.dwmRounded {
		r := layout.CornerRadPx * 2
		rgn, _, _ := popupProcCreateRoundRectRgn.Call(0, 0, uintptr(layout.Width+1), uintptr(layout.Height+1), uintptr(r), uintptr(r))
		if rgn != 0 {
			_, _, _ = popupProcSetWindowRgn.Call(hwnd, rgn, 1)
		}
	}

	c.mu.Lock()
	c.layout = layout
	c.hoverIdx = -1
	c.focusIdx = -1
	c.mu.Unlock()

	c.visible.Store(true)
	_, _, _ = popupProcSetWindowPos.Call(hwnd, popupHWNDTopmost, uintptr(x), uintptr(y), uintptr(layout.Width), uintptr(layout.Height), popupSWPShowWindow)
	_, _, _ = popupProcShowWindow.Call(hwnd, popupSWShowNormal)
	_, _, _ = popupProcSetForegroundWindow.Call(hwnd)
	_, _, _ = popupProcSetFocus.Call(hwnd)
	_, _, _ = popupProcInvalidateRect.Call(hwnd, 0, 1)
	// 仅在面板展开期间开启 1 秒定时器刷新实时速率，隐藏即停，空闲 0 消耗
	_, _, _ = popupProcSetTimer.Call(hwnd, popupTimerRefresh, 1000, 0)
}

func (c *trayPopupController) hideOnUIThread(hwnd uintptr, recordDeactivate bool) {
	_, _, _ = popupProcKillTimer.Call(hwnd, popupTimerRefresh)
	_, _, _ = popupProcShowWindow.Call(hwnd, popupSWHide)
	c.visible.Store(false)
	if recordDeactivate {
		c.lastHideNano.Store(time.Now().UnixNano())
	}
	c.mu.Lock()
	c.hoverIdx = -1
	c.focusIdx = -1
	c.trackingMouse = false
	c.mu.Unlock()
}

func (c *trayPopupController) refreshOnUIThread(hwnd uintptr) {
	if !c.visible.Load() {
		return
	}
	c.mu.Lock()
	scale := c.layout.Scale
	if scale <= 0 {
		scale = 1.0
	}
	c.layout = computeTrayPopupLayout(scale, c.view)
	c.mu.Unlock()
	_, _, _ = popupProcInvalidateRect.Call(hwnd, 0, 0)
}

func (c *trayPopupController) invokeAction(hwnd uintptr, act trayPopupAction) {
	c.hideOnUIThread(hwnd, false)
	c.mu.Lock()
	a := c.app
	hook := c.onAction
	c.mu.Unlock()
	if hook != nil {
		hook(act)
		return
	}
	if a == nil {
		return
	}
	switch act {
	case trayPopupActToggle:
		a.trayTriggerToggleProxy()
	case trayPopupActSwitchProfile:
		a.trayTriggerSwitchProfile()
	case trayPopupActSwitchProto:
		a.trayTriggerSwitchProto()
	case trayPopupActSysProxy:
		a.trayTriggerToggleSysProxy()
	case trayPopupActTunMode:
		a.trayTriggerToggleTun()
	case trayPopupActAutostart:
		a.trayTriggerToggleAutostart()
	case trayPopupActShow:
		a.trayShowWindowAsync()
	case trayPopupActQuit:
		a.trayQuitAsync()
	}
}

func trayPopupWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	c := lookupTrayPopupWindow(hwnd)
	if c == nil {
		ret, _, _ := popupProcDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return ret
	}
	switch msg {
	case popupWMAppShow:
		if !c.closing.Load() {
			c.showOnUIThread(hwnd)
		}
		return 0

	case popupWMAppHide:
		c.hideOnUIThread(hwnd, false)
		return 0

	case popupWMAppRefresh:
		if !c.closing.Load() {
			c.refreshOnUIThread(hwnd)
		}
		return 0

	case popupWMTimer:
		if wParam == popupTimerRefresh && c.visible.Load() && !c.closing.Load() && c.refreshBusy.CompareAndSwap(false, true) {
			c.mu.Lock()
			a := c.app
			c.mu.Unlock()
			go func() {
				defer c.refreshBusy.Store(false)
				if a != nil && c.visible.Load() && !c.closing.Load() {
					c.RefreshView(a.snapshotTrayPopupView())
				}
			}()
		}
		return 0

	case popupWMActivate:
		if (wParam & 0xFFFF) == popupWAInactive {
			c.hideOnUIThread(hwnd, true)
		}
		return 0

	case popupWMDpiChanged:
		if c.visible.Load() {
			c.showOnUIThread(hwnd)
		}
		return 0

	case popupWMEraseBkgnd:
		return 1 // 双缓冲全量自绘，屏蔽系统擦除防闪烁

	case popupWMMouseMove:
		x := int32(int16(lParam & 0xFFFF))
		y := int32(int16((lParam >> 16) & 0xFFFF))
		c.mu.Lock()
		if !c.trackingMouse {
			c.trackingMouse = true
			tme := winTrackMouseEvent{
				CbSize:    uint32(unsafe.Sizeof(winTrackMouseEvent{})),
				DwFlags:   popupTMELeave,
				HwndTrack: hwnd,
			}
			_, _, _ = popupProcTrackMouseEvent.Call(uintptr(unsafe.Pointer(&tme)))
		}
		idx := hitTestTrayPopup(c.layout, x, y)
		changed := idx != c.hoverIdx
		c.hoverIdx = idx
		c.mu.Unlock()
		if changed {
			_, _, _ = popupProcInvalidateRect.Call(hwnd, 0, 0)
		}
		return 0

	case popupWMMouseLeave:
		c.mu.Lock()
		changed := c.hoverIdx != -1
		c.hoverIdx = -1
		c.trackingMouse = false
		c.mu.Unlock()
		if changed {
			_, _, _ = popupProcInvalidateRect.Call(hwnd, 0, 0)
		}
		return 0

	case popupWMLButtonUp:
		x := int32(int16(lParam & 0xFFFF))
		y := int32(int16((lParam >> 16) & 0xFFFF))
		c.mu.Lock()
		idx := hitTestTrayPopup(c.layout, x, y)
		var act trayPopupAction
		if idx >= 0 && idx < len(c.layout.Items) && !c.layout.Items[idx].Disabled {
			act = c.layout.Items[idx].Action
		}
		c.mu.Unlock()
		if act != trayPopupActNone {
			c.invokeAction(hwnd, act)
		}
		return 0

	case popupWMRButtonUp:
		c.hideOnUIThread(hwnd, true)
		return 0

	case popupWMKeyDown:
		switch wParam {
		case popupVKEscape:
			c.hideOnUIThread(hwnd, false)
			return 0
		case popupVKDown, popupVKTab, popupVKRight:
			c.mu.Lock()
			c.focusIdx = nextPopupFocusIndex(c.layout.Items, c.focusIdx, 1)
			c.mu.Unlock()
			_, _, _ = popupProcInvalidateRect.Call(hwnd, 0, 0)
			return 0
		case popupVKUp, popupVKLeft:
			c.mu.Lock()
			c.focusIdx = nextPopupFocusIndex(c.layout.Items, c.focusIdx, -1)
			c.mu.Unlock()
			_, _, _ = popupProcInvalidateRect.Call(hwnd, 0, 0)
			return 0
		case popupVKReturn, popupVKSpace:
			c.mu.Lock()
			var act trayPopupAction
			if c.focusIdx >= 0 && c.focusIdx < len(c.layout.Items) && !c.layout.Items[c.focusIdx].Disabled {
				act = c.layout.Items[c.focusIdx].Action
			}
			c.mu.Unlock()
			if act != trayPopupActNone {
				c.invokeAction(hwnd, act)
			}
			return 0
		}

	case popupWMPaint:
		var ps winPaintStruct
		hdc, _, _ := popupProcBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		if hdc != 0 {
			c.mu.Lock()
			view := c.view
			layout := c.layout
			hover := c.hoverIdx
			focus := c.focusIdx
			c.mu.Unlock()
			if layout.Width <= 0 || layout.Height <= 0 {
				layout = computeTrayPopupLayout(1.0, view)
			}
			paintTrayPopup(hdc, view, layout, hover, focus)
			_, _, _ = popupProcEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		}
		return 0

	case popupWMClose:
		c.hideOnUIThread(hwnd, false)
		_, _, _ = popupProcDestroyWindow.Call(hwnd)
		return 0

	case popupWMDestroy:
		unregisterTrayPopupWindow(hwnd)
		_, _, _ = popupProcPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := popupProcDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

// ---- 双缓冲深色主题 GDI 绘制（支持 Windows 高对比度无障碍自动切换） ----

type popupPalette struct {
	bg            uint32
	border        uint32
	cardBg        uint32
	cardBorder    uint32
	divider       uint32
	textPrimary   uint32
	textSecondary uint32
	textMuted     uint32
	accent        uint32
	accentHover   uint32
	accentText    uint32
	ok            uint32
	okBg          uint32
	warn          uint32
	warnBg        uint32
	danger        uint32
	dangerBg      uint32
	dangerHover   uint32
	dangerBorder  uint32
	rowHover      uint32
	focusRing     uint32
	pillBg        uint32
}

func rgbToBGR(r, g, b uint8) uint32 {
	return uint32(r) | (uint32(g) << 8) | (uint32(b) << 16)
}

func isHighContrastEnabled() bool {
	var hc winHighContrast
	hc.CbSize = uint32(unsafe.Sizeof(hc))
	ok, _, _ := popupProcSystemParametersInfoW.Call(popupSPIGetHighContrast, uintptr(hc.CbSize), uintptr(unsafe.Pointer(&hc)), 0)
	return ok != 0 && (hc.DwFlags&popupHCFHighContrastOn) != 0
}

func sysColor(idx int32) uint32 {
	c, _, _ := popupProcGetSysColor.Call(uintptr(idx))
	return uint32(c)
}

func activePopupPalette() popupPalette {
	if isHighContrastEnabled() {
		bg := sysColor(popupColorWindow)
		fg := sysColor(popupColorWindowText)
		hl := sysColor(popupColorHighlight)
		hlFg := sysColor(popupColorHighlightText)
		muted := sysColor(popupColorGrayText)
		btn := sysColor(popupColorBtnFace)
		return popupPalette{
			bg: bg, border: fg, cardBg: btn, cardBorder: fg, divider: muted,
			textPrimary: fg, textSecondary: fg, textMuted: muted,
			accent: hl, accentHover: hl, accentText: hlFg,
			ok: fg, okBg: btn, warn: fg, warnBg: btn, danger: fg, dangerBg: btn, dangerHover: hl, dangerBorder: fg,
			rowHover: hl, focusRing: hl, pillBg: btn,
		}
	}
	return popupPalette{
		bg:            rgbToBGR(0x0d, 0x13, 0x1f),
		border:        rgbToBGR(0x24, 0x30, 0x47),
		cardBg:        rgbToBGR(0x13, 0x1c, 0x2d),
		cardBorder:    rgbToBGR(0x22, 0x30, 0x4a),
		divider:       rgbToBGR(0x1e, 0x29, 0x3e),
		textPrimary:   rgbToBGR(0xe6, 0xea, 0xf2),
		textSecondary: rgbToBGR(0xb6, 0xc0, 0xd4),
		textMuted:     rgbToBGR(0x7d, 0x8a, 0xa2),
		accent:        rgbToBGR(0x4f, 0x8c, 0xff),
		accentHover:   rgbToBGR(0x63, 0x9b, 0xff),
		accentText:    rgbToBGR(0xff, 0xff, 0xff),
		ok:            rgbToBGR(0x35, 0xc2, 0x7e),
		okBg:          rgbToBGR(0x11, 0x2a, 0x22),
		warn:          rgbToBGR(0xf0, 0xb4, 0x29),
		warnBg:        rgbToBGR(0x2c, 0x23, 0x13),
		danger:        rgbToBGR(0xff, 0x78, 0x82),
		dangerBg:      rgbToBGR(0x2a, 0x16, 0x1e),
		dangerHover:   rgbToBGR(0x3a, 0x1d, 0x28),
		dangerBorder:  rgbToBGR(0x6a, 0x2a, 0x38),
		rowHover:      rgbToBGR(0x1a, 0x25, 0x3a),
		focusRing:     rgbToBGR(0x5f, 0x97, 0xff),
		pillBg:        rgbToBGR(0x1a, 0x24, 0x36),
	}
}

func makePopupFont(pxHeight int32, weight int32, face string) uintptr {
	facePtr, _ := windows.UTF16PtrFromString(face)
	f, _, _ := popupProcCreateFontW.Call(
		uintptr(-pxHeight), 0, 0, 0,
		uintptr(weight),
		0, 0, 0,
		popupDefaultCharset, popupOutDefaultPrecis, popupClipDefault, popupClearTypeQuality, popupDefaultPitch,
		uintptr(unsafe.Pointer(facePtr)),
	)
	return f
}

func fillRoundBox(hdc uintptr, r winRect, radius int32, fillColor, borderColor uint32, borderWidth int32) {
	brush, _, _ := popupProcCreateSolidBrush.Call(uintptr(fillColor))
	var pen uintptr
	if borderWidth > 0 {
		pen, _, _ = popupProcCreatePen.Call(popupPSolid, uintptr(borderWidth), uintptr(borderColor))
	} else {
		pen, _, _ = popupProcCreatePen.Call(popupPSolid, 1, uintptr(fillColor))
	}
	oldBrush, _, _ := popupProcSelectObject.Call(hdc, brush)
	oldPen, _, _ := popupProcSelectObject.Call(hdc, pen)
	_, _, _ = popupProcRoundRect.Call(hdc, uintptr(r.Left), uintptr(r.Top), uintptr(r.Right), uintptr(r.Bottom), uintptr(radius*2), uintptr(radius*2))
	_, _, _ = popupProcSelectObject.Call(hdc, oldBrush)
	_, _, _ = popupProcSelectObject.Call(hdc, oldPen)
	_, _, _ = popupProcDeleteObject.Call(brush)
	_, _, _ = popupProcDeleteObject.Call(pen)
}

func strokeRoundOutline(hdc uintptr, r winRect, radius int32, borderColor uint32, borderWidth int32) {
	nullBrush, _, _ := popupProcGetStockObject.Call(popupNullBrush)
	pen, _, _ := popupProcCreatePen.Call(popupPSolid, uintptr(borderWidth), uintptr(borderColor))
	oldBrush, _, _ := popupProcSelectObject.Call(hdc, nullBrush)
	oldPen, _, _ := popupProcSelectObject.Call(hdc, pen)
	_, _, _ = popupProcRoundRect.Call(hdc, uintptr(r.Left), uintptr(r.Top), uintptr(r.Right), uintptr(r.Bottom), uintptr(radius*2), uintptr(radius*2))
	_, _, _ = popupProcSelectObject.Call(hdc, oldBrush)
	_, _, _ = popupProcSelectObject.Call(hdc, oldPen)
	_, _, _ = popupProcDeleteObject.Call(pen)
}

func drawTextBox(hdc, font uintptr, text string, r winRect, color uint32, flags uint32) {
	if text == "" {
		return
	}
	u16, err := windows.UTF16FromString(text)
	if err != nil || len(u16) == 0 {
		return
	}
	oldFont, _, _ := popupProcSelectObject.Call(hdc, font)
	_, _, _ = popupProcSetTextColor.Call(hdc, uintptr(color))
	rc := r
	_, _, _ = popupProcDrawTextW.Call(hdc, uintptr(unsafe.Pointer(&u16[0])), uintptr(len(u16)-1), uintptr(unsafe.Pointer(&rc)), uintptr(flags|popupDTNoPrefix))
	_, _, _ = popupProcSelectObject.Call(hdc, oldFont)
}

func paintTrayPopup(dstDC uintptr, view trayPopupView, layout trayPopupLayout, hoverIdx, focusIdx int) {
	w, h := layout.Width, layout.Height
	if w <= 0 || h <= 0 {
		return
	}
	memDC, _, _ := popupProcCreateCompatibleDC.Call(dstDC)
	if memDC == 0 {
		return
	}
	defer popupProcDeleteDC.Call(memDC)

	bmp, _, _ := popupProcCreateCompatibleBitmap.Call(dstDC, uintptr(w), uintptr(h))
	if bmp == 0 {
		return
	}
	defer popupProcDeleteObject.Call(bmp)

	oldBmp, _, _ := popupProcSelectObject.Call(memDC, bmp)
	defer popupProcSelectObject.Call(memDC, oldBmp)

	_, _, _ = popupProcSetBkMode.Call(memDC, popupTransparent)
	pal := activePopupPalette()
	sc := layout.Scale
	s := func(dp int) int32 { return scaleDP(dp, sc) }

	// 1. 深色背景 + 细描边
	fullRect := winRect{Left: 0, Top: 0, Right: w, Bottom: h}
	bgBrush, _, _ := popupProcCreateSolidBrush.Call(uintptr(pal.bg))
	_, _, _ = popupProcFillRect.Call(memDC, uintptr(unsafe.Pointer(&fullRect)), bgBrush)
	_, _, _ = popupProcDeleteObject.Call(bgBrush)
	strokeRoundOutline(memDC, winRect{Left: 0, Top: 0, Right: w, Bottom: h}, layout.CornerRadPx, pal.border, 1)

	fontBody := makePopupFont(s(12), popupFWNormal, "Microsoft YaHei UI")
	fontSemi := makePopupFont(s(12), popupFWSemiBold, "Microsoft YaHei UI")
	fontSmall := makePopupFont(s(11), popupFWNormal, "Microsoft YaHei UI")
	defer popupProcDeleteObject.Call(fontBody)
	defer popupProcDeleteObject.Call(fontSemi)
	defer popupProcDeleteObject.Call(fontSmall)

	// 2. 顶部当前节点与实时速率信息卡（内置状态色点，不再重复占一整行品牌图标栏）
	cr := layout.CardRect
	fillRoundBox(memDC, cr, s(8), pal.cardBg, pal.cardBorder, 1)

	statusCol := pal.textMuted
	if view.Running {
		statusCol = pal.ok
	} else if view.HasError {
		statusCol = pal.danger
	}
	dotR := s(4)
	dotCX := cr.Left + s(13)
	dotCY := cr.Top + s(18)
	dotBrush, _, _ := popupProcCreateSolidBrush.Call(uintptr(statusCol))
	dotPen, _, _ := popupProcCreatePen.Call(popupPSolid, 1, uintptr(statusCol))
	ob, _, _ := popupProcSelectObject.Call(memDC, dotBrush)
	op, _, _ := popupProcSelectObject.Call(memDC, dotPen)
	_, _, _ = popupProcEllipse.Call(memDC, uintptr(dotCX-dotR), uintptr(dotCY-dotR), uintptr(dotCX+dotR), uintptr(dotCY+dotR))
	_, _, _ = popupProcSelectObject.Call(memDC, ob)
	_, _, _ = popupProcSelectObject.Call(memDC, op)
	_, _, _ = popupProcDeleteObject.Call(dotBrush)
	_, _, _ = popupProcDeleteObject.Call(dotPen)

	nodeLine := winRect{Left: dotCX + dotR + s(7), Top: cr.Top + s(8), Right: cr.Right - s(10), Bottom: cr.Top + s(28)}
	drawTextBox(memDC, fontSemi, view.NodeSummary, nodeLine, pal.textPrimary, popupDTLeft|popupDTVCenter|popupDTSingleLine|popupDTEndEllipsis)

	speedRight := cr.Right - s(10)
	if view.UptimeText != "" {
		upRect := winRect{Left: cr.Right - s(76), Top: cr.Top + s(31), Right: cr.Right - s(10), Bottom: cr.Bottom - s(7)}
		drawTextBox(memDC, fontSmall, view.UptimeText, upRect, pal.textMuted, popupDTRight|popupDTVCenter|popupDTSingleLine)
		speedRight = upRect.Left - s(6)
	}
	speedColor := pal.textSecondary
	if !view.Running && view.HasError {
		speedColor = pal.danger
	}
	speedLine := winRect{Left: cr.Left + s(10), Top: cr.Top + s(31), Right: speedRight, Bottom: cr.Bottom - s(7)}
	drawTextBox(memDC, fontSmall, view.SpeedSummary, speedLine, speedColor, popupDTLeft|popupDTVCenter|popupDTSingleLine|popupDTEndEllipsis)

	// 3. 分割线
	divRect := winRect{Left: cr.Left, Top: layout.DividerY, Right: cr.Right, Bottom: layout.DividerY + 1}
	divBrush, _, _ := popupProcCreateSolidBrush.Call(uintptr(pal.divider))
	_, _, _ = popupProcFillRect.Call(memDC, uintptr(unsafe.Pointer(&divRect)), divBrush)
	_, _, _ = popupProcDeleteObject.Call(divBrush)

	// 4. 操作按钮与快捷切换列表
	for i, it := range layout.Items {
		hovered := i == hoverIdx && !it.Disabled
		focused := i == focusIdx && !it.Disabled

		switch {
		case it.Primary:
			bg := pal.accent
			if hovered {
				bg = pal.accentHover
			}
			fillRoundBox(memDC, it.Rect, s(8), bg, bg, 0)
			drawTextBox(memDC, fontSemi, it.Label, it.Rect, pal.accentText, popupDTCenter|popupDTVCenter|popupDTSingleLine)

		case it.Action == trayPopupActToggle && it.Danger:
			bg := pal.dangerBg
			if hovered {
				bg = pal.dangerHover
			}
			fillRoundBox(memDC, it.Rect, s(8), bg, pal.dangerBorder, 1)
			drawTextBox(memDC, fontSemi, it.Label, it.Rect, pal.danger, popupDTCenter|popupDTVCenter|popupDTSingleLine)

		case it.Footer:
			bg := pal.cardBg
			bd := pal.cardBorder
			txtCol := pal.textPrimary
			if it.Danger {
				txtCol = pal.textSecondary
				if hovered {
					bg = pal.dangerHover
					bd = pal.dangerBorder
					txtCol = pal.danger
				}
			} else if hovered {
				bg = pal.rowHover
			}
			fillRoundBox(memDC, it.Rect, s(7), bg, bd, 1)
			drawTextBox(memDC, fontBody, it.Label, it.Rect, txtCol, popupDTCenter|popupDTVCenter|popupDTSingleLine)

		default:
			if hovered {
				fillRoundBox(memDC, it.Rect, s(7), pal.rowHover, pal.rowHover, 0)
			}
			txtCol := pal.textPrimary
			if it.Disabled {
				txtCol = pal.textMuted
			}

			bw := s(54)
			if it.Badge != "" {
				if it.Action == trayPopupActSwitchProfile {
					bw = s(108)
				} else if len(it.Badge) > 8 {
					bw = s(72)
				} else if len(it.Badge) > 6 {
					bw = s(64)
				}
			}
			labelRight := it.Rect.Right - s(10)
			if it.Badge != "" {
				labelRight = it.Rect.Right - bw - s(14)
			}
			labelRect := winRect{Left: it.Rect.Left + s(10), Top: it.Rect.Top, Right: labelRight, Bottom: it.Rect.Bottom}
			drawTextBox(memDC, fontBody, it.Label, labelRect, txtCol, popupDTLeft|popupDTVCenter|popupDTSingleLine|popupDTEndEllipsis)

			if it.Badge != "" {
				bCol := pal.textMuted
				bBg := pal.pillBg
				switch it.BadgeKind {
				case "ok":
					bCol = pal.ok
					bBg = pal.okBg
				case "warn":
					bCol = pal.warn
					bBg = pal.warnBg
				case "accent":
					bCol = pal.accent
					bBg = pal.pillBg
				}
				bRect := winRect{Left: it.Rect.Right - bw - s(6), Top: it.Rect.Top + s(5), Right: it.Rect.Right - s(6), Bottom: it.Rect.Bottom - s(5)}
				fillRoundBox(memDC, bRect, s(6), bBg, pal.cardBorder, 1)
				bTextRect := winRect{Left: bRect.Left + s(4), Top: bRect.Top, Right: bRect.Right - s(4), Bottom: bRect.Bottom}
				drawTextBox(memDC, fontSmall, it.Badge, bTextRect, bCol, popupDTCenter|popupDTVCenter|popupDTSingleLine|popupDTEndEllipsis)
			}
		}

		if focused {
			strokeRoundOutline(memDC, it.Rect, s(8), pal.focusRing, 2)
		}
	}

	_, _, _ = popupProcBitBlt.Call(dstDC, 0, 0, uintptr(w), uintptr(h), memDC, 0, 0, popupSRCCopy)
}
