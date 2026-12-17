//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
	"unsafe"
)

// TestTunNoticeCountPersistenceNormalizationAndConcurrency 验证 TUN 前三次风险确认计数：
// 旧版配置缺省为 0、异常负值/超界值自动归一到 [0,3]、上限封顶 3、并发自增不丢写不越界。
func TestTunNoticeCountPersistenceNormalizationAndConcurrency(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()

	// 1. 旧版 settings.json 无 tunNoticeCount 字段 -> 默认 0
	p, err := app.settingsPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(`{"closeAction":"tray","routeMode":"rule"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := app.TunNoticeCount(); got != 0 {
		t.Fatalf("旧版无字段应返回 0，实际 %d", got)
	}

	// 2. 负值与超大值归一到 [0,3]
	if err := os.WriteFile(p, []byte(`{"closeAction":"tray","routeMode":"rule","tunNoticeCount":-5}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := app.TunNoticeCount(); got != 0 {
		t.Fatalf("负数应归一为 0，实际 %d", got)
	}
	if err := os.WriteFile(p, []byte(`{"closeAction":"tray","routeMode":"rule","tunNoticeCount":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := app.TunNoticeCount(); got != 3 {
		t.Fatalf("超过 3 应归一为 3，实际 %d", got)
	}

	// 3. 从 0 连续确认 4 次：1 -> 2 -> 3 -> 3（封顶）
	if err := os.WriteFile(p, []byte(`{"closeAction":"tray","routeMode":"rule"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{1, 2, 3, 3} {
		got, err := app.ConfirmTunNotice()
		if err != nil {
			t.Fatalf("第 %d 次 ConfirmTunNotice 失败: %v", i+1, err)
		}
		if got != want {
			t.Fatalf("第 %d 次 ConfirmTunNotice = %d，期望 %d", i+1, got, want)
		}
	}

	// 4. 并发 16 协程同时确认：最终严格为 3 且 JSON 可正常解析
	if err := os.WriteFile(p, []byte(`{"closeAction":"tray","routeMode":"rule"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, err := app.ConfirmTunNotice()
			if err != nil {
				t.Errorf("并发 ConfirmTunNotice 失败: %v", err)
			}
			if n < 1 || n > 3 {
				t.Errorf("并发计数越界: %d", n)
			}
		}()
	}
	wg.Wait()
	if got := app.TunNoticeCount(); got != 3 {
		t.Fatalf("并发后最终计数应封顶为 3，实际 %d", got)
	}
}

// TestTrayMultiSizeIconsAndStateSelection 验证 3 套托盘 ICO 均包含完整的 9 层多尺寸并按状态正确选择。
func TestTrayMultiSizeIconsAndStateSelection(t *testing.T) {
	wantSizes := []int{16, 20, 24, 32, 40, 48, 64, 128, 256}
	icons := map[string][]byte{
		"idle":      trayIcon,
		"connected": trayIconConnected,
		"error":     trayIconError,
	}
	for name, data := range icons {
		if len(data) < 22 {
			t.Fatalf("%s 图标过小: %d 字节", name, len(data))
		}
		reserved := binary.LittleEndian.Uint16(data[0:2])
		icoType := binary.LittleEndian.Uint16(data[2:4])
		count := int(binary.LittleEndian.Uint16(data[4:6]))
		if reserved != 0 || icoType != 1 || count != len(wantSizes) {
			t.Fatalf("%s ICO 头非法: reserved=%d type=%d count=%d", name, reserved, icoType, count)
		}
		for i, want := range wantSizes {
			off := 6 + i*16
			w := int(data[off])
			if w == 0 {
				w = 256
			}
			imgBytes := int(binary.LittleEndian.Uint32(data[off+8 : off+12]))
			imgOffset := int(binary.LittleEndian.Uint32(data[off+12 : off+16]))
			if w != want || imgBytes <= 0 || imgOffset+imgBytes > len(data) {
				t.Fatalf("%s 第 %d 层异常: w=%d(期望 %d) size=%d offset=%d total=%d", name, i, w, want, imgBytes, imgOffset, len(data))
			}
		}
	}

	if got := buildTrayViewState(nil).iconState; got != trayIconStateIdle {
		t.Fatalf("nil 状态应为 idle，实际 %q", got)
	}
	if got := buildTrayViewState(&ProxyStatus{Running: true, Profile: "n1", Node: "reality"}).iconState; got != trayIconStateConnected {
		t.Fatalf("运行中应为 connected，实际 %q", got)
	}
	if got := buildTrayViewState(&ProxyStatus{Running: false, Error: "启动失败"}).iconState; got != trayIconStateError {
		t.Fatalf("停机报错应为 error，实际 %q", got)
	}
	if len(trayIconBytesForState(trayIconStateConnected)) == 0 || len(trayIconBytesForState(trayIconStateError)) == 0 {
		t.Fatal("状态图标字节不可为空")
	}
}

// TestTrayPopupPositioningAllTaskbarEdgesAndMultiMonitor 验证四边任务栏、折叠浮层与多屏负坐标下的弹窗不越界定位。
func TestTrayPopupPositioningAllTaskbarEdgesAndMultiMonitor(t *testing.T) {
	w, h, margin := int32(272), int32(328), int32(8)
	cases := []struct {
		name           string
		cx, cy         int32
		work           winRect
		wantNearBottom bool
		wantNearTop    bool
		wantNearLeft   bool
		wantNearRight  bool
	}{
		{
			name:           "底部任务栏_右下角托盘",
			cx:             1850, cy: 1060,
			work:           winRect{Left: 0, Top: 0, Right: 1920, Bottom: 1040},
			wantNearBottom: true,
		},
		{
			name:        "顶部任务栏",
			cx:          1800, cy: 20,
			work:        winRect{Left: 0, Top: 40, Right: 1920, Bottom: 1080},
			wantNearTop: true,
		},
		{
			name:         "左侧任务栏",
			cx:           24, cy: 900,
			work:         winRect{Left: 64, Top: 0, Right: 1920, Bottom: 1080},
			wantNearLeft: true,
		},
		{
			name:          "右侧任务栏",
			cx:            1890, cy: 900,
			work:          winRect{Left: 0, Top: 0, Right: 1856, Bottom: 1080},
			wantNearRight: true,
		},
		{
			name: "左副屏负坐标_高DPI窗口",
			cx:   -120, cy: 1060,
			work: winRect{Left: -1920, Top: 0, Right: 0, Bottom: 1040},
		},
		{
			name: "工作区内折叠托盘浮层",
			cx:   1700, cy: 900,
			work: winRect{Left: 0, Top: 0, Right: 1920, Bottom: 1040},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			x, y := computeTrayPopupRect(tc.cx, tc.cy, w, h, tc.work, margin)
			if x < tc.work.Left+margin || x+w > tc.work.Right-margin {
				t.Fatalf("X 越界: x=%d..%d work=%d..%d", x, x+w, tc.work.Left, tc.work.Right)
			}
			if y < tc.work.Top+margin || y+h > tc.work.Bottom-margin {
				t.Fatalf("Y 越界: y=%d..%d work=%d..%d", y, y+h, tc.work.Top, tc.work.Bottom)
			}
			if tc.wantNearBottom && y+h != tc.work.Bottom-margin {
				t.Fatalf("底部任务栏应贴底展开: y+h=%d want=%d", y+h, tc.work.Bottom-margin)
			}
			if tc.wantNearTop && y != tc.work.Top+margin {
				t.Fatalf("顶部任务栏应贴顶展开: y=%d want=%d", y, tc.work.Top+margin)
			}
			if tc.wantNearLeft && x != tc.work.Left+margin {
				t.Fatalf("左侧任务栏应贴左展开: x=%d want=%d", x, tc.work.Left+margin)
			}
			if tc.wantNearRight && x+w != tc.work.Right-margin {
				t.Fatalf("右侧任务栏应贴右展开: x+w=%d want=%d", x+w, tc.work.Right-margin)
			}
		})
	}
}

// TestTrayPopupLayoutHitTestKeyboardAndToggleDebounce 验证 DPI 缩放布局、点击命中、键盘跳过禁用项与再次右键防抖关闭。
func TestTrayPopupLayoutHitTestKeyboardAndToggleDebounce(t *testing.T) {
	stoppedView := buildTrayPopupView(&ProxyStatus{Running: false, LastProfile: "demo"}, true, "demo")
	layout100 := computeTrayPopupLayout(1.0, stoppedView)
	layout150 := computeTrayPopupLayout(1.5, stoppedView)
	if layout150.Width <= layout100.Width || layout150.Height <= layout100.Height {
		t.Fatalf("150%% DPI 应等比放大: 100%%=(%d,%d) 150%%=(%d,%d)", layout100.Width, layout100.Height, layout150.Width, layout150.Height)
	}
	if len(layout100.Items) != 5 {
		t.Fatalf("应包含 5 个交互项，实际 %d", len(layout100.Items))
	}

	// 命中测试第一个按钮（启动代理）
	first := layout100.Items[0].Rect
	if hit := hitTestTrayPopup(layout100, (first.Left+first.Right)/2, (first.Top+first.Bottom)/2); hit != 0 {
		t.Fatalf("命中测试应返回 0，实际 %d", hit)
	}
	if hit := hitTestTrayPopup(layout100, 1, 1); hit != -1 {
		t.Fatalf("空白处命中测试应返回 -1，实际 %d", hit)
	}

	// 停机态下第 2 项（系统代理）应为禁用态，键盘焦点导航应自动跳过它
	if !layout100.Items[2].Disabled {
		t.Fatal("停机态下系统代理项应禁用")
	}
	f0 := nextPopupFocusIndex(layout100.Items, -1, 1) // 0: 启动代理
	f1 := nextPopupFocusIndex(layout100.Items, f0, 1) // 1: 显示主窗口
	f2 := nextPopupFocusIndex(layout100.Items, f1, 1) // 应跳过禁用的 2，直接到 3: 开机自启
	if f0 != 0 || f1 != 1 || f2 != 3 {
		t.Fatalf("键盘向下导航未正确跳过禁用项: %d -> %d -> %d", f0, f1, f2)
	}
	fBack := nextPopupFocusIndex(layout100.Items, f2, -1) // 向上应跳过 2 回到 1
	if fBack != 1 {
		t.Fatalf("键盘向上导航应回到 1，实际 %d", fBack)
	}

	// 再次右键防抖关闭判定
	now := time.Now().UnixNano()
	if !shouldToggleClosePopup(true, 0, now, trayPopupToggleDebounce) {
		t.Fatal("当前可见时应触发关闭")
	}
	if !shouldToggleClosePopup(false, now-int64(80*time.Millisecond), now, trayPopupToggleDebounce) {
		t.Fatal("刚失焦 80ms 内再次右键应视作关闭而非立即重开")
	}
	if shouldToggleClosePopup(false, now-int64(500*time.Millisecond), now, trayPopupToggleDebounce) {
		t.Fatal("失焦 500ms 后右键应正常重新打开")
	}
}

// TestTraySecondaryActionAutomaticFallbackToNative 验证自定义面板成功接管、初始化失败自动回退、配置/参数强制原生、运行期失效回退。
func TestTraySecondaryActionAutomaticFallbackToNative(t *testing.T) {
	origSetSec := traySetSecondaryTappedFn
	origStart := startTrayPopupFn
	origToggle := toggleTrayPopupFn
	origFlag := forceNativeTrayMenuFn
	t.Cleanup(func() {
		traySetSecondaryTappedFn = origSetSec
		startTrayPopupFn = origStart
		toggleTrayPopupFn = origToggle
		forceNativeTrayMenuFn = origFlag
	})

	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()

	var lastHandler func()
	setCalls := 0
	traySetSecondaryTappedFn = func(fn func()) {
		setCalls++
		lastHandler = fn
	}
	forceNativeTrayMenuFn = func() bool { return false }

	// 1. 初始化失败 -> 自动传 nil 回退原生菜单
	startTrayPopupFn = func(_ *App) error { return errors.New("window create failed") }
	if ok := app.setupTraySecondaryAction(); ok {
		t.Fatal("窗口初始化失败不应返回 true")
	}
	if setCalls == 0 || lastHandler != nil {
		t.Fatalf("初始化失败必须自动回退原生菜单（SetOnSecondaryTapped(nil)），setCalls=%d handlerNil=%v", setCalls, lastHandler == nil)
	}

	// 2. 初始化成功 -> 绑定右键回调；运行期 Toggle 返回 false -> 自动回退原生菜单
	startTrayPopupFn = func(_ *App) error { return nil }
	toggleTrayPopupFn = func(_ *App) bool { return false }
	if ok := app.setupTraySecondaryAction(); !ok || lastHandler == nil {
		t.Fatal("初始化成功应绑定右键自定义面板回调")
	}
	lastHandler()
	if lastHandler != nil {
		t.Fatal("运行期 Toggle 失败应自动调用 SetOnSecondaryTapped(nil) 回退原生菜单")
	}

	// 3. 设置 NativeTrayMenu=true -> 直接走原生菜单且不启动自定义窗口
	startCalled := false
	startTrayPopupFn = func(_ *App) error { startCalled = true; return nil }
	if err := app.updateSettings(func(s *settings) { s.NativeTrayMenu = true }); err != nil {
		t.Fatal(err)
	}
	if ok := app.setupTraySecondaryAction(); ok || startCalled || lastHandler != nil {
		t.Fatalf("NativeTrayMenu=true 应跳过自定义面板并回退原生：ok=%v startCalled=%v handlerNil=%v", ok, startCalled, lastHandler == nil)
	}

	// 4. 启动参数 --native-tray-menu -> 同样直接回退原生
	_ = app.updateSettings(func(s *settings) { s.NativeTrayMenu = false })
	forceNativeTrayMenuFn = func() bool { return true }
	if ok := app.setupTraySecondaryAction(); ok || startCalled || lastHandler != nil {
		t.Fatalf("--native-tray-menu 应跳过自定义面板并回退原生：ok=%v startCalled=%v", ok, startCalled)
	}
}

// TestTrayPopupRealWin32WindowCreateAndClose 验证真实 Windows Win32 自定义托盘窗口创建与优雅销毁无泄漏无卡死。
func TestTrayPopupRealWin32WindowCreateAndClose(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()

	ctrl := &trayPopupController{hoverIdx: -1, focusIdx: -1}
	if err := ctrl.Start(app); err != nil {
		t.Fatalf("创建真实 Win32 托盘面板窗口失败: %v", err)
	}
	if !ctrl.ready.Load() {
		t.Fatal("窗口创建完成后 ready 应为 true")
	}
	ctrl.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !ctrl.ready.Load() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("Close 后 Win32 托盘面板消息循环未在 2 秒内退出")
}

// TestFilterRelaunchArgsPreservesNativeTrayMenuFlag 验证 --native-tray-menu 在提权重启白名单中保留，未知参数仍被剔除。
func TestFilterRelaunchArgsPreservesNativeTrayMenuFlag(t *testing.T) {
	got := filterRelaunchArgs([]string{"--minimized", "--native-tray-menu", "--evil=1"}, true)
	if len(got) != 3 || got[0] != "--minimized" || got[1] != "--native-tray-menu" || got[2] != "--handoff" {
		t.Fatalf("filterRelaunchArgs 结果异常: %v", got)
	}
}

type testBitmapInfoHeader struct {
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

// TestTrayPopupRealGDIPaintSmoke 在真实 Win32 内存 DC 上执行 paintTrayPopup（覆盖已连接/未连接与 150% 高 DPI），
// 验证双缓冲 GDI 绘制无崩溃且产出有效深色像素。
func TestTrayPopupRealGDIPaintSmoke(t *testing.T) {
	procCreateDIBSection := modGdi32Popup.NewProc("CreateDIBSection")
	renderView := func(scale float64, view trayPopupView, hover, focus int) *image.NRGBA {
		layout := computeTrayPopupLayout(scale, view)
		screenDC, _, _ := popupProcGetDC.Call(0)
		defer popupProcReleaseDC.Call(0, screenDC)
		memDC, _, _ := popupProcCreateCompatibleDC.Call(screenDC)
		if memDC == 0 {
			t.Fatal("CreateCompatibleDC 失败")
		}
		defer popupProcDeleteDC.Call(memDC)

		bi := testBitmapInfoHeader{
			BiSize:     uint32(unsafe.Sizeof(testBitmapInfoHeader{})),
			BiWidth:    layout.Width,
			BiHeight:   -layout.Height, // top-down DIB
			BiPlanes:   1,
			BiBitCount: 32,
		}
		var bits unsafe.Pointer
		dib, _, _ := procCreateDIBSection.Call(memDC, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
		if dib == 0 || bits == nil {
			t.Fatal("CreateDIBSection 失败")
		}
		defer popupProcDeleteObject.Call(dib)

		oldBmp, _, _ := popupProcSelectObject.Call(memDC, dib)
		defer popupProcSelectObject.Call(memDC, oldBmp)

		paintTrayPopup(memDC, view, layout, hover, focus)

		w, h := int(layout.Width), int(layout.Height)
		raw := unsafe.Slice((*byte)(bits), w*h*4)
		img := image.NewNRGBA(image.Rect(0, 0, w, h))
		nonZero := 0
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				off := (y*w + x) * 4
				b, g, r := raw[off], raw[off+1], raw[off+2]
				if r != 0 || g != 0 || b != 0 {
					nonZero++
				}
				img.SetNRGBA(x, y, color.NRGBA{R: r, G: g, B: b, A: 255})
			}
		}
		if nonZero < w*h/2 {
			t.Fatalf("GDI 绘制结果异常空白: nonZero=%d total=%d", nonZero, w*h)
		}
		return img
	}

	connView := buildTrayPopupView(&ProxyStatus{
		Running:   true,
		Profile:   "edge-tokyo",
		Node:      "reality",
		RouteMode: "rule",
		TunMode:   true,
		Down:      184320,
		Up:        24576,
		Uptime:    "12:34",
	}, true, "edge-tokyo")
	idleView := buildTrayPopupView(&ProxyStatus{
		Running:     false,
		LastProfile: "demo-node",
		RouteMode:   "rule",
	}, false, "demo-node")

	img1 := renderView(1.5, connView, 1, -1)
	img2 := renderView(1.5, idleView, 0, 3)

	if outDir := os.Getenv("VPSLADDER_DUMP_POPUP_PREVIEW"); outDir != "" {
		for name, im := range map[string]*image.NRGBA{"tray_popup_connected.png": img1, "tray_popup_idle.png": img2} {
			f, err := os.Create(filepath.Join(outDir, name))
			if err != nil {
				t.Fatal(err)
			}
			_ = png.Encode(f, im)
			_ = f.Close()
		}
	}
}
