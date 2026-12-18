//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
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

// TestTrayIconAssetValid 验证内嵌托盘图标为有效的非空 ICO 资源。
func TestTrayIconAssetValid(t *testing.T) {
	if len(trayIcon) < 22 {
		t.Fatalf("tray.ico 过小: %d 字节", len(trayIcon))
	}
	reserved := binary.LittleEndian.Uint16(trayIcon[0:2])
	icoType := binary.LittleEndian.Uint16(trayIcon[2:4])
	count := int(binary.LittleEndian.Uint16(trayIcon[4:6]))
	if reserved != 0 || icoType != 1 || count < 1 {
		t.Fatalf("tray.ico 头非法: reserved=%d type=%d count=%d", reserved, icoType, count)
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

// TestTrayPopupLayoutHitTestKeyboardAndToggleDebounce 验证无品牌图标行的新 8 项布局（含切换节点/切换协议/TUN/双列底栏）、DPI 缩放、命中、键盘跳过禁用项与再次右键防抖关闭。
func TestTrayPopupLayoutHitTestKeyboardAndToggleDebounce(t *testing.T) {
	if got := nextProfileInCycle([]string{"a", "b", "c"}, "a"); got != "b" {
		t.Fatalf("nextProfileInCycle(a) = %q，期望 b", got)
	}
	if got := nextProfileInCycle([]string{"a", "b"}, "b"); got != "a" {
		t.Fatalf("nextProfileInCycle(b) 应循环回 a，实际 %q", got)
	}
	if got := nextProfileInCycle([]string{"only"}, "only"); got != "" {
		t.Fatalf("单节点不应返回下一节点，实际 %q", got)
	}
	if got := nextProtocolForTray([]string{"reality", "hy2"}, "reality"); got != "hy2" {
		t.Fatalf("nextProtocolForTray(reality) = %q，期望 hy2", got)
	}
	if got := nextProtocolForTray([]string{"reality"}, "reality"); got != "" {
		t.Fatalf("单协议不应返回备用协议，实际 %q", got)
	}

	// 单节点 + 单协议 + 停机态：索引 1(切换节点)、2(切换协议)、3(系统代理) 均禁用
	stoppedView := buildTrayPopupView(&ProxyStatus{Running: false, LastProfile: "demo"}, true, "demo", []string{"demo"}, []string{"reality"}, "reality", false)
	layout100 := computeTrayPopupLayout(1.0, stoppedView)
	layout150 := computeTrayPopupLayout(1.5, stoppedView)
	if layout150.Width <= layout100.Width || layout150.Height <= layout100.Height {
		t.Fatalf("150%% DPI 应等比放大: 100%%=(%d,%d) 150%%=(%d,%d)", layout100.Width, layout100.Height, layout150.Width, layout150.Height)
	}
	if len(layout100.Items) != 8 {
		t.Fatalf("应包含 8 个交互项，实际 %d", len(layout100.Items))
	}
	// 确认双列底栏（显示主窗口 / 退出）左右不重叠且同高
	showRect := layout100.Items[6].Rect
	quitRect := layout100.Items[7].Rect
	if showRect.Top != quitRect.Top || showRect.Right >= quitRect.Left {
		t.Fatalf("双列底栏坐标异常: show=%+v quit=%+v", showRect, quitRect)
	}

	// 命中测试第一个按钮（启动代理）
	first := layout100.Items[0].Rect
	if hit := hitTestTrayPopup(layout100, (first.Left+first.Right)/2, (first.Top+first.Bottom)/2); hit != 0 {
		t.Fatalf("命中测试应返回 0，实际 %d", hit)
	}
	if hit := hitTestTrayPopup(layout100, 1, 1); hit != -1 {
		t.Fatalf("空白处命中测试应返回 -1，实际 %d", hit)
	}

	// 停机单节点单协议下，索引 1/2/3 禁用，键盘应从 0(启动代理) 直接跳到 4(TUN 模式)
	if !layout100.Items[1].Disabled || !layout100.Items[2].Disabled || !layout100.Items[3].Disabled {
		t.Fatalf("停机单节点单协议时 1/2/3 项应禁用: %v/%v/%v", layout100.Items[1].Disabled, layout100.Items[2].Disabled, layout100.Items[3].Disabled)
	}
	f0 := nextPopupFocusIndex(layout100.Items, -1, 1) // 0: 启动代理
	f1 := nextPopupFocusIndex(layout100.Items, f0, 1) // 跳过 1/2/3，直接到 4: TUN 模式
	f2 := nextPopupFocusIndex(layout100.Items, f1, 1) // 5: 开机自启
	if f0 != 0 || f1 != 4 || f2 != 5 {
		t.Fatalf("键盘向下导航未正确跳过禁用项: %d -> %d -> %d", f0, f1, f2)
	}
	fBack := nextPopupFocusIndex(layout100.Items, f1, -1) // 向上跳过 3/2/1 回到 0
	if fBack != 0 {
		t.Fatalf("键盘向上导航应回到 0，实际 %d", fBack)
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

// TestTrayToggleTunRespectsNoticeCountAndAdmin 验证托盘开关 TUN：
// 1) 前三次风险确认未满或非管理员时，唤起主窗口并派发 tray:request-tun-on，绝不绕过确认与 UAC；
// 2) 满 3 次且已提权时直接在后台开启 TUN；关闭 TUN 始终直接后台安全关闭。
func TestTrayToggleTunRespectsNoticeCountAndAdmin(t *testing.T) {
	resetProxyTestState(t)
	origAdmin := isAdminFn
	origEmit := trayEmitEventFn
	origShow := trayShowWindowFn
	t.Cleanup(func() {
		isAdminFn = origAdmin
		trayEmitEventFn = origEmit
		trayShowWindowFn = origShow
	})

	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	app.setContext(context.Background())

	var emitted []string
	trayEmitEventFn = func(_ context.Context, name string, _ ...any) {
		emitted = append(emitted, name)
	}
	trayShowWindowFn = func(_ context.Context) {}

	// 1. 即使已管理员，前三次确认未满（count=0）-> 派发事件走主窗口弹窗，不直接改 TunMode
	isAdminFn = func() bool { return true }
	app.trayToggleTun()
	if len(emitted) != 1 || emitted[0] != "tray:request-tun-on" {
		t.Fatalf("未满 3 次确认应派发 tray:request-tun-on，实际 %v", emitted)
	}
	if app.TunMode() {
		t.Fatal("未确认前不应直接开启 TunMode")
	}

	// 2. 满 3 次但非管理员 -> 仍派发事件走主窗口 UAC 提示
	for i := 0; i < 3; i++ {
		if _, err := app.ConfirmTunNotice(); err != nil {
			t.Fatal(err)
		}
	}
	isAdminFn = func() bool { return false }
	app.trayToggleTun()
	if len(emitted) != 2 || emitted[1] != "tray:request-tun-on" {
		t.Fatalf("非管理员开 TUN 应派发 tray:request-tun-on，实际 %v", emitted)
	}

	// 3. 满 3 次且已管理员（停机态）-> 直接在后台开启 TunMode，不再弹主窗口事件
	isAdminFn = func() bool { return true }
	app.trayToggleTun()
	if len(emitted) != 2 {
		t.Fatalf("满 3 次且已管理员应直接后台开启，不应再派发事件：%v", emitted)
	}
	if !app.TunMode() {
		t.Fatal("满 3 次且已管理员后应已开启 TunMode")
	}

	// 4. 关 TUN 始终直接后台安全关闭
	app.trayToggleTun()
	if app.TunMode() {
		t.Fatal("托盘再次点击 TUN 应直接关闭 TunMode")
	}
}

// TestTrayToggleTunPendingPreservesSettingAndRequestsElevation 回归 R1 [P2]：
// 之前已保存 settings.TunMode=true（即使前三次提醒已满），后续以普通权限启动进入 TunPending=true 时：
// 1) 托盘面板明确展示琥珀色「待提权」而非「已关」；
// 2) 点击托盘 TUN 行会唤起主窗口并派发 tray:request-tun-on 引导提权，绝不把持久化 TunMode 静默清成 false。
func TestTrayToggleTunPendingPreservesSettingAndRequestsElevation(t *testing.T) {
	resetProxyTestState(t)
	origAdmin := isAdminFn
	origEmit := trayEmitEventFn
	origShow := trayShowWindowFn
	t.Cleanup(func() {
		isAdminFn = origAdmin
		trayEmitEventFn = origEmit
		trayShowWindowFn = origShow
	})

	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	app.setContext(context.Background())

	if err := app.updateSettings(func(s *settings) {
		s.TunMode = true
		s.TunNoticeCount = maxTunNoticeCount
	}); err != nil {
		t.Fatal(err)
	}
	isAdminFn = func() bool { return false }
	proxyMu.Lock()
	activeTunMode = false
	activeTunPending = true
	proxyMu.Unlock()

	view := app.snapshotTrayPopupView()
	if !view.TunPending || view.TunModeText != "待提权" {
		t.Fatalf("待提权态应展示「待提权」：TunPending=%v text=%q", view.TunPending, view.TunModeText)
	}
	layout := computeTrayPopupLayout(1.0, view)
	if layout.Items[4].Badge != "待提权" || layout.Items[4].BadgeKind != "warn" {
		t.Fatalf("TUN 行徽标应为 warn/待提权，实际 %+v", layout.Items[4])
	}

	var showCalls atomic.Int32
	var emitted []string
	trayShowWindowFn = func(_ context.Context) { showCalls.Add(1) }
	trayEmitEventFn = func(_ context.Context, name string, _ ...any) { emitted = append(emitted, name) }

	app.trayToggleTun()
	if len(emitted) != 1 || emitted[0] != "tray:request-tun-on" {
		t.Fatalf("待提权态点击托盘 TUN 应派发 tray:request-tun-on，实际 %v", emitted)
	}
	if !app.TunMode() {
		t.Fatal("待提权态点击托盘 TUN 绝不可静默关闭持久化 settings.TunMode")
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && showCalls.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if showCalls.Load() == 0 {
		t.Fatal("待提权态点击托盘 TUN 应唤起主窗口")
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

// TestTrayPopupRealWin32WindowCreateAndClose 回归 R2/R3：
// 使用独立实例验证按 HWND 路由的真实 Win32 窗口生命周期：显示 -> 键盘导航回车触发动作 -> 失焦隐藏与防抖时间戳 ->
// 左键点击命中分发 -> Esc 隐藏 -> Close() 防竞态与 HWND 注册表清理。
func TestTrayPopupRealWin32WindowCreateAndClose(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()

	actCh := make(chan trayPopupAction, 4)
	ctrl := &trayPopupController{
		hoverIdx: -1,
		focusIdx: -1,
		onAction: func(a trayPopupAction) { actCh <- a },
	}
	if err := ctrl.Start(app); err != nil {
		t.Fatalf("创建真实 Win32 托盘面板窗口失败: %v", err)
	}
	if !ctrl.ready.Load() {
		t.Fatal("窗口创建完成后 ready 应为 true")
	}
	ctrl.mu.Lock()
	hwnd := ctrl.hwnd
	ctrl.view = buildTrayPopupView(
		&ProxyStatus{Running: true, Profile: "n1", Node: "reality", Nodes: []string{"reality", "hy2"}, RouteMode: "rule"},
		false, "n1", []string{"n1", "n2"}, []string{"reality", "hy2"}, "reality", false,
	)
	ctrl.cursor = winPoint{X: 400, Y: 400}
	ctrl.mu.Unlock()
	if hwnd == 0 || lookupTrayPopupWindow(hwnd) != ctrl {
		t.Fatalf("窗口应注册到 HWND 路由表指向当前独立实例: hwnd=%x", hwnd)
	}

	waitVisible := func(want bool) {
		t.Helper()
		dl := time.Now().Add(2 * time.Second)
		for time.Now().Before(dl) {
			if ctrl.isVisible() == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("等待窗口 visible=%v 超时（当前 %v）", want, ctrl.isVisible())
	}

	// 1. 真实 WM_APP_SHOW 展示 -> 键盘 Down + Return 触发第 0 项（停止代理）并自动隐藏
	_, _, _ = popupProcPostMessageW.Call(hwnd, popupWMAppShow, 0, 0)
	waitVisible(true)
	_, _, _ = popupProcPostMessageW.Call(hwnd, popupWMKeyDown, popupVKDown, 0)
	_, _, _ = popupProcPostMessageW.Call(hwnd, popupWMKeyDown, popupVKReturn, 0)
	select {
	case got := <-actCh:
		if got != trayPopupActToggle {
			t.Fatalf("键盘回车期望触发 trayPopupActToggle，实际 %v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("键盘回车未触发动作")
	}
	waitVisible(false)

	// 2. 再次展示 -> 真实 WM_ACTIVATE(WA_INACTIVE) 失焦自动隐藏并记录防抖时间戳
	_, _, _ = popupProcPostMessageW.Call(hwnd, popupWMAppShow, 0, 0)
	waitVisible(true)
	_, _, _ = popupProcPostMessageW.Call(hwnd, popupWMActivate, popupWAInactive, 0)
	waitVisible(false)
	if ctrl.lastHideNano.Load() <= 0 {
		t.Fatal("WA_INACTIVE 失焦隐藏应记录防抖时间戳")
	}

	// 3. 再次展示 -> 真实 WM_LBUTTONUP 命中 TUN 模式行并分发 trayPopupActTunMode
	_, _, _ = popupProcPostMessageW.Call(hwnd, popupWMAppShow, 0, 0)
	waitVisible(true)
	ctrl.mu.Lock()
	tunRect := ctrl.layout.Items[4].Rect
	ctrl.mu.Unlock()
	cx := (tunRect.Left + tunRect.Right) / 2
	cy := (tunRect.Top + tunRect.Bottom) / 2
	lParam := uintptr(uint16(cx)) | (uintptr(uint16(cy)) << 16)
	_, _, _ = popupProcPostMessageW.Call(hwnd, popupWMLButtonUp, 0, lParam)
	select {
	case got := <-actCh:
		if got != trayPopupActTunMode {
			t.Fatalf("点击 TUN 行期望触发 trayPopupActTunMode，实际 %v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("点击 TUN 行未触发动作")
	}
	waitVisible(false)

	// 4. 再次展示 -> Esc 键隐藏且不触发任何动作
	_, _, _ = popupProcPostMessageW.Call(hwnd, popupWMAppShow, 0, 0)
	waitVisible(true)
	_, _, _ = popupProcPostMessageW.Call(hwnd, popupWMKeyDown, popupVKEscape, 0)
	waitVisible(false)

	// 5. Close() 置 closing 标志并阻止后续 Toggle、优雅销毁窗口且从 HWND 表注销
	ctrl.Close()
	if ctrl.Toggle(app) {
		t.Fatal("closing 期间 Toggle 不应继续派发")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !ctrl.ready.Load() && lookupTrayPopupWindow(hwnd) == nil {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("Close 后 Win32 托盘面板消息循环未在 2 秒内退出或未注销 HWND")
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
		Nodes:     []string{"reality", "hy2"},
		RouteMode: "rule",
		TunMode:   true,
		Down:      184320,
		Up:        24576,
		Uptime:    "12:34",
	}, true, "edge-tokyo", []string{"edge-tokyo", "demo-lax"}, []string{"reality", "hy2"}, "reality", false)
	idleView := buildTrayPopupView(&ProxyStatus{
		Running:     false,
		LastProfile: "demo-node",
		RouteMode:   "rule",
		TunPending:  true,
	}, false, "demo-node", []string{"demo-node", "edge-tokyo"}, []string{"reality", "hy2"}, "hy2", true)

	img1 := renderView(1.5, connView, 1, -1)
	img2 := renderView(1.5, idleView, 4, 6)

	// R3：20 轮双缓冲 GDI 完整绘制前后核对进程 GDI 句柄计数，确保零 GDI 句柄泄漏
	procGetGuiResources := modUser32Tray.NewProc("GetGuiResources")
	hProc := windows.CurrentProcess()
	gdiBefore, _, _ := procGetGuiResources.Call(uintptr(hProc), 0)
	for i := 0; i < 20; i++ {
		_ = renderView(1.5, connView, i%8, (i+1)%8)
	}
	gdiAfter, _, _ := procGetGuiResources.Call(uintptr(hProc), 0)
	if gdiAfter > gdiBefore {
		t.Fatalf("20 轮 GDI 绘制后检测到 GDI 句柄增长（疑似泄漏）: before=%d after=%d", gdiBefore, gdiAfter)
	}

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
