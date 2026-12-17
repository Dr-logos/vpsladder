package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	for _, blocking := range []string{"runtime.WindowShow(", "a.trayToggleProxy()", "a.trayToggleSysProxy()", "a.trayToggleAutostart()"} {
		if strings.Contains(loopBlock, blocking) {
			t.Errorf("H2 trayLoop 不应同步阻塞调用 %s，应改用异步方法", blocking)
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
