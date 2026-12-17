package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fyne.io/systray"
)

// TestTrayThreadSafetyAndAsyncGuards 验证 H1/H2/H3 关键结构守卫：
// 1) startTray 必须调用 LockOSThread 绑定 Win32 托盘消息泵线程；
// 2) onTrayReady 绑定左键单击异步唤起主窗口；
// 3) trayLoop 不得同步调用 StartProxy/Disconnect/WindowShow；
// 4) trayRefresh 使用差量缓存减少跨线程 Win32 菜单更新。
func TestTrayThreadSafetyAndAsyncGuards(t *testing.T) {
	raw, err := os.ReadFile("tray.go")
	if err != nil {
		t.Fatalf("读取 tray.go 失败: %v", err)
	}
	src := string(raw)

	startIdx := strings.Index(src, "func (a *App) startTray()")
	if startIdx < 0 || !strings.Contains(src[startIdx:startIdx+350], "LockOSThread()") {
		t.Fatal("H1 startTray 必须在托盘 goroutine 中调用 runtime.LockOSThread()")
	}
	if !strings.Contains(src, "systray.SetOnTapped(") {
		t.Fatal("onTrayReady 应绑定左键单击异步恢复主窗口")
	}

	loopIdx := strings.Index(src, "func (a *App) trayLoop()")
	if loopIdx < 0 {
		t.Fatal("缺少 trayLoop")
	}
	loopBlock := src[loopIdx : loopIdx+1200]
	for _, blocking := range []string{"runtime.WindowShow(", "a.trayToggleProxy()", "a.trayToggleSysProxy()", "a.trayToggleAutostart()", "a.trayRefresh()"} {
		if strings.Contains(loopBlock, blocking) {
			t.Errorf("H2/G2 trayLoop 不应同步阻塞调用 %s，应改用异步方法", blocking)
		}
	}
	if !strings.Contains(src, "trayLastView") || !strings.Contains(src, "prev.statusTitle != next.statusTitle") {
		t.Error("H3 trayRefresh 应使用差量对比，避免无变化时高频跨线程刷新 Win32 菜单")
	}
}

// TestBuildTrayViewStateDiffsCleanly 验证托盘视图状态构造在不同状态下的文案与差量相等性。
func TestBuildTrayViewStateDiffsCleanly(t *testing.T) {
	idle1 := buildTrayViewState(nil)
	idle2 := buildTrayViewState(&ProxyStatus{Running: false})
	if idle1 != idle2 || idle1.statusTitle != "未连接" || idle1.toggleTitle != "启动代理" || idle1.sysChecked {
		t.Fatalf("未连接态视图状态异常: %+v vs %+v", idle1, idle2)
	}

	run := buildTrayViewState(&ProxyStatus{
		Running:   true,
		Profile:   "node-a",
		Node:      "reality",
		Down:      2048,
		Up:        1024,
		SysProxy:  true,
		RouteMode: "rule",
		TunMode:   true,
	})
	if run.toggleTitle != "停止代理" || !run.sysChecked || !strings.Contains(run.tooltip, "node-a (reality)") || !strings.Contains(run.tooltip, "TUN") {
		t.Fatalf("运行态视图状态异常: %+v", run)
	}
}

// TestWriteHangStackDumpWritesToIsolatedDataDir 验证卡死栈转储落盘到受隔离的数据目录并受冷却限频保护。
func TestWriteHangStackDumpWritesToIsolatedDataDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)

	diagDumpMu.Lock()
	lastDumpTime = time.Time{}
	diagDumpMu.Unlock()

	p1 := writeHangStackDump("unit_test_hang")
	if p1 == "" {
		t.Fatal("首次 writeHangStackDump 应写出栈转储文件")
	}
	if !strings.HasPrefix(filepath.Clean(p1), filepath.Clean(home)) {
		t.Fatalf("栈转储必须写入隔离的 VPSLADDER_HOME 内，实际 %q", p1)
	}
	body, err := os.ReadFile(p1)
	if err != nil || !strings.Contains(string(body), "unit_test_hang") || !strings.Contains(string(body), "goroutine") {
		t.Fatalf("栈转储内容异常: err=%v len=%d", err, len(body))
	}

	// 冷却期内二次触发应被限频跳过
	if p2 := writeHangStackDump("unit_test_hang_2"); p2 != "" {
		t.Fatalf("冷却期内不应重复刷盘，实际返回 %q", p2)
	}
}

// TestTestMainIsolatesVPSLADDERHome 验证 TestMain 已默认隔离真实用户目录，防止测试日志污染 events.jsonl。
func TestTestMainIsolatesVPSLADDERHome(t *testing.T) {
	got := os.Getenv("VPSLADDER_HOME")
	if got == "" || !strings.Contains(strings.ToLower(got), "vpsladder-desktop-test-") {
		t.Fatalf("TestMain 未正确隔离 VPSLADDER_HOME，实际 %q", got)
	}
}

// TestTrayQuitWatchdogFiresWhenRuntimeQuitBlocks 行为级回归 G1：
// 即使 runtime.Quit(a.ctx) 因主线程/WebView2 卡死而永久阻塞，独立看门狗也必须按时留栈并调用退出函数。
func TestTrayQuitWatchdogFiresWhenRuntimeQuitBlocks(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)

	origRuntimeQuit := trayQuitRuntimeFn
	origSystrayQuit := trayQuitSystrayFn
	origExit := trayQuitExitFn
	origTimeout := trayQuitTimeout
	origForceWait := trayForceStopWait
	t.Cleanup(func() {
		trayQuitRuntimeFn = origRuntimeQuit
		trayQuitSystrayFn = origSystrayQuit
		trayQuitExitFn = origExit
		trayQuitTimeout = origTimeout
		trayForceStopWait = origForceWait
		trayQuitting.Store(false)
	})

	diagDumpMu.Lock()
	lastDumpTime = time.Time{}
	diagDumpMu.Unlock()
	trayQuitting.Store(false)

	blockCh := make(chan struct{})
	defer close(blockCh)
	exitCh := make(chan int, 1)
	systrayQuitCalled := false

	trayQuitRuntimeFn = func(_ context.Context) { <-blockCh } // 模拟主线程永久卡死
	trayQuitSystrayFn = func() { systrayQuitCalled = true }
	trayQuitExitFn = func(code int) { exitCh <- code }
	trayQuitTimeout = 40 * time.Millisecond
	trayForceStopWait = 30 * time.Millisecond

	app := NewApp()
	app.setContext(context.Background())
	app.trayQuitAsync()

	if !systrayQuitCalled {
		t.Fatal("G1 trayQuitAsync 应立即调用 systray.Quit，不被 runtime.Quit 阻塞")
	}
	select {
	case code := <-exitCh:
		if code != 0 {
			t.Fatalf("期望退出码 0，实际 %d", code)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("G1 主线程卡死时独立退出看门狗未按时触发强制退出")
	}
	dumpPath := filepath.Join(home, "logs", "hang-stack.txt")
	body, err := os.ReadFile(dumpPath)
	if err != nil || !strings.Contains(string(body), "tray_quit_timeout") {
		t.Fatalf("G1 退出看门狗未写出 tray_quit_timeout 栈转储: err=%v", err)
	}
}

// TestTrayHeartbeatMonitorDetectsStall 行为级回归 G4：
// 当 trayLoop 心跳停止更新超过阈值时，无需用户点击菜单即可自动转储 goroutine 栈。
func TestTrayHeartbeatMonitorDetectsStall(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)

	origHB := trayLoopHeartbeat.Load()
	t.Cleanup(func() {
		trayQuitting.Store(true)
		trayLoopHeartbeat.Store(origHB)
	})

	diagDumpMu.Lock()
	lastDumpTime = time.Time{}
	diagDumpMu.Unlock()
	trayQuitting.Store(false)
	trayLoopHeartbeat.Store(time.Now().Add(-1 * time.Minute).UnixNano())

	app := NewApp()
	ctx, cancel := context.WithCancel(context.Background())
	monDone := make(chan struct{})
	go func() {
		defer close(monDone)
		app.runTrayHeartbeatMonitor(ctx, 15*time.Millisecond, 50*time.Millisecond)
	}()
	defer func() {
		cancel()
		<-monDone
	}()

	dumpPath := filepath.Join(home, "logs", "hang-stack.txt")
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if body, err := os.ReadFile(dumpPath); err == nil && strings.Contains(string(body), "tray_loop_heartbeat_stalled") {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("G4 心跳停滞后未自动写出 tray_loop_heartbeat_stalled 栈转储")
}

// TestTrayHeartbeatMonitorDetectsNativePumpUnresponsive 行为级回归 G4-残：
// 模拟 trayLoop 心跳持续新鲜（3s ticker 正常运转），但 Win32 原生 systray 消息泵无响应（经典 H1 形态），
// 独立看门狗必须捕获并自动写出 tray_native_pump_unresponsive 栈转储。
func TestTrayHeartbeatMonitorDetectsNativePumpUnresponsive(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)

	origHB := trayLoopHeartbeat.Load()
	origProbe := probeNativeTrayPumpFn
	origMenuOpen := trayMenuOpenFn
	origTimeout := trayNativeProbeTimeout
	t.Cleanup(func() {
		trayQuitting.Store(true)
		trayLoopHeartbeat.Store(origHB)
		probeNativeTrayPumpFn = origProbe
		trayMenuOpenFn = origMenuOpen
		trayNativeProbeTimeout = origTimeout
	})

	diagDumpMu.Lock()
	lastDumpTime = time.Time{}
	diagDumpMu.Unlock()
	trayQuitting.Store(false)
	trayMenuOpenFn = func() bool { return false }
	// 心跳保持完全新鲜，验证不依赖 trayLoop 停滞也能捕获原生消息泵卡死
	trayLoopHeartbeat.Store(time.Now().UnixNano())
	trayNativeProbeTimeout = 50 * time.Millisecond
	probeNativeTrayPumpFn = func(_ time.Duration) error {
		return errors.New("模拟 SystrayClass 对 WM_NULL 超时无响应")
	}

	app := NewApp()
	ctx, cancel := context.WithCancel(context.Background())
	monDone := make(chan struct{})
	go func() {
		defer close(monDone)
		app.runTrayHeartbeatMonitor(ctx, 15*time.Millisecond, 10*time.Second)
	}()
	defer func() {
		cancel()
		<-monDone
	}()

	dumpPath := filepath.Join(home, "logs", "hang-stack.txt")
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if body, err := os.ReadFile(dumpPath); err == nil && strings.Contains(string(body), "tray_native_pump_unresponsive") {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("G4-残 原生托盘消息泵无响应时未自动写出 tray_native_pump_unresponsive 栈转储")
}

// TestTrayRefreshSkipsWhenMenuOpen 验证 G3 菜单展开态保护：
// 当 GetGUIThreadInfo 检测到托盘弹出菜单打开时，trayRefresh 直接跳过本轮跨线程更新，不改动缓存快照。
func TestTrayRefreshSkipsWhenMenuOpen(t *testing.T) {
	origMenuOpen := trayMenuOpenFn
	origTray := tray
	trayCacheMu.Lock()
	origHas := trayHasCached
	origView := trayLastView
	trayCacheMu.Unlock()
	t.Cleanup(func() {
		trayMenuOpenFn = origMenuOpen
		tray = origTray
		trayCacheMu.Lock()
		trayHasCached = origHas
		trayLastView = origView
		trayCacheMu.Unlock()
	})

	tray.status = &systray.MenuItem{}
	trayMenuOpenFn = func() bool { return true }
	trayCacheMu.Lock()
	trayHasCached = false
	trayLastView = trayViewState{}
	trayCacheMu.Unlock()

	app := NewApp()
	app.trayRefresh()

	trayCacheMu.Lock()
	cached := trayHasCached
	trayCacheMu.Unlock()
	if cached {
		t.Fatal("G3 托盘弹出菜单展开期间 trayRefresh 应跳过刷新，不应写入 trayLastView 缓存")
	}
}

// TestTrayHeartbeatMonitorSkipsNativeProbeWhenMenuOpen 行为级回归 O2：
// 托盘弹出菜单处于模态展开态时，心跳监控应跳过原生 WM_NULL 探活（避免误报）；
// 菜单关闭后若原生消息泵仍无响应，则应立即检出并写出 tray_native_pump_unresponsive 栈转储。
func TestTrayHeartbeatMonitorSkipsNativeProbeWhenMenuOpen(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)

	origHB := trayLoopHeartbeat.Load()
	origProbe := probeNativeTrayPumpFn
	origMenuOpen := trayMenuOpenFn
	origTimeout := trayNativeProbeTimeout
	t.Cleanup(func() {
		trayQuitting.Store(true)
		trayLoopHeartbeat.Store(origHB)
		probeNativeTrayPumpFn = origProbe
		trayMenuOpenFn = origMenuOpen
		trayNativeProbeTimeout = origTimeout
	})

	diagDumpMu.Lock()
	lastDumpTime = time.Time{}
	diagDumpMu.Unlock()
	trayQuitting.Store(false)
	trayLoopHeartbeat.Store(time.Now().UnixNano())
	trayNativeProbeTimeout = 50 * time.Millisecond

	var menuOpen atomic.Bool
	menuOpen.Store(true)
	var probeCalls atomic.Int32
	trayMenuOpenFn = func() bool { return menuOpen.Load() }
	probeNativeTrayPumpFn = func(_ time.Duration) error {
		probeCalls.Add(1)
		return errors.New("模拟原生消息泵无响应")
	}

	app := NewApp()
	ctx, cancel := context.WithCancel(context.Background())
	monDone := make(chan struct{})
	go func() {
		defer close(monDone)
		app.runTrayHeartbeatMonitor(ctx, 15*time.Millisecond, 10*time.Second)
	}()
	defer func() {
		cancel()
		<-monDone
	}()

	// 1. 菜单展开期间连续经历多个监控周期：绝不调用原生探活，绝不产生误报栈转储
	time.Sleep(80 * time.Millisecond)
	if got := probeCalls.Load(); got != 0 {
		t.Fatalf("O2 菜单展开期间应跳过原生消息泵探活，实际调用 %d 次", got)
	}
	dumpPath := filepath.Join(home, "logs", "hang-stack.txt")
	if _, err := os.Stat(dumpPath); err == nil {
		t.Fatal("O2 菜单展开期间不应误写 hang-stack.txt")
	}

	// 2. 菜单关闭后：应立即恢复原生探活并检出卡死
	menuOpen.Store(false)
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if body, err := os.ReadFile(dumpPath); err == nil && strings.Contains(string(body), "tray_native_pump_unresponsive") {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("O2 菜单关闭后未恢复原生探活并写出 tray_native_pump_unresponsive 栈转储")
}

// TestI2TrayHeartbeatMonitorProbesAfterMenuOpenGraceExpires 行为级回归 I2：
// 若托盘菜单长时间持续处于展开态（模拟菜单模态期间原生消息泵真实卡死）超过 trayMenuOpenGrace，
// 监控器仍必须恢复原生探活并写出 tray_native_pump_unresponsive 栈转储，避免无限跳过漏报。
func TestI2TrayHeartbeatMonitorProbesAfterMenuOpenGraceExpires(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)

	origHB := trayLoopHeartbeat.Load()
	origProbe := probeNativeTrayPumpFn
	origMenuOpen := trayMenuOpenFn
	origGrace := trayMenuOpenGrace
	origTimeout := trayNativeProbeTimeout
	t.Cleanup(func() {
		trayQuitting.Store(true)
		trayLoopHeartbeat.Store(origHB)
		probeNativeTrayPumpFn = origProbe
		trayMenuOpenFn = origMenuOpen
		trayMenuOpenGrace = origGrace
		trayNativeProbeTimeout = origTimeout
	})

	diagDumpMu.Lock()
	lastDumpTime = time.Time{}
	diagDumpMu.Unlock()
	trayQuitting.Store(false)
	trayLoopHeartbeat.Store(time.Now().UnixNano())
	trayNativeProbeTimeout = 50 * time.Millisecond
	trayMenuOpenGrace = 50 * time.Millisecond
	trayMenuOpenFn = func() bool { return true } // 持续报告菜单打开态
	probeNativeTrayPumpFn = func(_ time.Duration) error {
		return errors.New("模拟菜单展开期间原生消息泵死锁")
	}

	app := NewApp()
	ctx, cancel := context.WithCancel(context.Background())
	monDone := make(chan struct{})
	go func() {
		defer close(monDone)
		app.runTrayHeartbeatMonitor(ctx, 15*time.Millisecond, 10*time.Second)
	}()
	defer func() {
		cancel()
		<-monDone
	}()

	dumpPath := filepath.Join(home, "logs", "hang-stack.txt")
	deadline := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(deadline) {
		if body, err := os.ReadFile(dumpPath); err == nil && strings.Contains(string(body), "tray_native_pump_unresponsive") {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("I2 超过菜单宽限期后未恢复原生探活并写出 tray_native_pump_unresponsive 栈转储")
}

// TestI3TrayQuitWatchdogCancelledOnSlowNormalShutdown 行为级回归 I3：
// 当 runtime.Quit 正常进入 OnShutdown 但清理耗时超过首阶段 trayQuitTimeout（4s）且在宽限期内完成时，
// 看门狗应被正常取消，绝不误写 tray_quit_timeout 栈转储，也绝不强制 os.Exit(0)。
func TestI3TrayQuitWatchdogCancelledOnSlowNormalShutdown(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)

	origRuntimeQuit := trayQuitRuntimeFn
	origSystrayQuit := trayQuitSystrayFn
	origExit := trayQuitExitFn
	origTimeout := trayQuitTimeout
	origGrace := trayShutdownGrace
	origForceWait := trayForceStopWait
	t.Cleanup(func() {
		notifyTrayShutdownCompleted()
		trayQuitRuntimeFn = origRuntimeQuit
		trayQuitSystrayFn = origSystrayQuit
		trayQuitExitFn = origExit
		trayQuitTimeout = origTimeout
		trayShutdownGrace = origGrace
		trayForceStopWait = origForceWait
		trayQuitting.Store(false)
	})

	diagDumpMu.Lock()
	lastDumpTime = time.Time{}
	diagDumpMu.Unlock()
	trayQuitting.Store(false)

	var exitCalled atomic.Bool
	trayQuitTimeout = 40 * time.Millisecond
	trayShutdownGrace = 300 * time.Millisecond
	trayForceStopWait = 30 * time.Millisecond
	trayQuitSystrayFn = func() {}
	trayQuitExitFn = func(_ int) { exitCalled.Store(true) }
	trayQuitRuntimeFn = func(_ context.Context) {
		// 模拟正常进入 OnShutdown 且停内核耗时（80ms）大于首阶段 40ms 阈值
		notifyTrayShutdownEntered()
		time.Sleep(80 * time.Millisecond)
		notifyTrayShutdownCompleted()
	}

	app := NewApp()
	app.setContext(context.Background())
	app.trayQuitAsync()

	// 等待超过首阶段超时 + 正常清理完成时间，确认无误强退、无误落栈
	time.Sleep(180 * time.Millisecond)
	if exitCalled.Load() {
		t.Fatal("I3 正常慢退出在宽限期内完成，不应触发强制 os.Exit")
	}
	dumpPath := filepath.Join(home, "logs", "hang-stack.txt")
	if _, err := os.Stat(dumpPath); err == nil {
		t.Fatal("I3 正常慢退出不应误写 tray_quit_timeout 栈转储")
	}
}
