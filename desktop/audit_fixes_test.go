package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"vpsladder/internal/core"
	"vpsladder/internal/service"
)

// TestA1SetTunModeAndSetRouteModeSerializedWithTrayStop 行为级回归 A1：
// 模拟窗口切换 TUN 模式与分流模式处于“停核 → 重启”间隙时，系统托盘并发触发 StopProxy()；
// 由于 setTunMode / setRouteMode 全程持有 proxyOpMu，托盘停止绝不可插队到 stop 与 start 之间。
func TestA1SetTunModeAndSetRouteModeSerializedWithTrayStop(t *testing.T) {
	t.Run("setTunMode_串行保护停启区间", func(t *testing.T) {
		resetProxyTestState(t)
		origAdmin := isAdminFn
		t.Cleanup(func() { isAdminFn = origAdmin })
		isAdminFn = func() bool { return true }

		home := t.TempDir()
		t.Setenv("VPSLADDER_HOME", home)
		app := NewApp()

		var (
			evMu      sync.Mutex
			events    []string
			inStop    = make(chan struct{})
			relStop   = make(chan struct{})
			firstStop sync.Once
			running   = true
			curProf   = "alpha"
			curTun    = false
		)
		proxySnapshotFn = func(_ *App) *ProxyStatus {
			return &ProxyStatus{Running: running, Profile: curProf, Node: "reality", TunMode: curTun}
		}
		proxySysOnFn = func(_ *App) bool { return false }
		proxySetSysFn = func(_ *App, _ bool) error { return nil }
		proxyStopCoreFn = func(_ *App) (*ProxyStatus, error) {
			paused := false
			firstStop.Do(func() {
				paused = true
				evMu.Lock()
				events = append(events, "mode:stop")
				evMu.Unlock()
				close(inStop)
				<-relStop
			})
			if !paused {
				evMu.Lock()
				events = append(events, "tray:stop")
				evMu.Unlock()
			}
			running = false
			curProf = ""
			curTun = false
			return &ProxyStatus{Running: false}, nil
		}
		proxyStartCoreFn = func(_ *App, name string, allowTun bool) (*ProxyStatus, bool, string, error) {
			evMu.Lock()
			events = append(events, "mode:start")
			evMu.Unlock()
			running = true
			curProf = name
			curTun = allowTun && app.readSettings().TunMode
			return &ProxyStatus{Running: true, Profile: name, Node: "reality", TunMode: curTun}, curTun, core.RouteModeRule, nil
		}
		tunHealthCheck = func(_ string) error { return nil }

		modeDone := make(chan error, 1)
		go func() {
			_, err := app.setTunMode(true)
			modeDone <- err
		}()

		<-inStop
		trayDone := make(chan error, 1)
		go func() {
			_, err := app.StopProxy()
			trayDone <- err
		}()
		// 给托盘 goroutine 充分时间撞上 proxyOpMu 锁，证明其确实被阻塞等待而非插队
		time.Sleep(35 * time.Millisecond)
		close(relStop)

		if err := <-modeDone; err != nil {
			t.Fatalf("setTunMode(true) 失败: %v", err)
		}
		if err := <-trayDone; err != nil {
			t.Fatalf("并发 StopProxy 失败: %v", err)
		}

		want := []string{"mode:stop", "mode:start", "tray:stop"}
		if len(events) != len(want) || events[0] != want[0] || events[1] != want[1] || events[2] != want[2] {
			t.Fatalf("A1 setTunMode 停启区间被托盘插队: got=%v want=%v", events, want)
		}
	})

	t.Run("setRouteMode_串行保护停启区间", func(t *testing.T) {
		resetProxyTestState(t)
		home := t.TempDir()
		t.Setenv("VPSLADDER_HOME", home)
		app := NewApp()

		var (
			evMu      sync.Mutex
			events    []string
			inStop    = make(chan struct{})
			relStop   = make(chan struct{})
			firstStop sync.Once
		)
		proxyMu.Lock()
		proxyProfile = "alpha"
		currentNode = "reality"
		proxyMu.Unlock()
		proxyCoreRunningLocked = func() bool { return true }
		proxySnapshotFn = func(_ *App) *ProxyStatus {
			return &ProxyStatus{Running: true, Profile: "alpha", Node: "reality"}
		}
		proxySysOnFn = func(_ *App) bool { return false }
		proxySetSysFn = func(_ *App, _ bool) error { return nil }
		proxyStopCoreFn = func(_ *App) (*ProxyStatus, error) {
			paused := false
			firstStop.Do(func() {
				paused = true
				evMu.Lock()
				events = append(events, "route:stop")
				evMu.Unlock()
				close(inStop)
				<-relStop
			})
			if !paused {
				evMu.Lock()
				events = append(events, "tray:stop")
				evMu.Unlock()
			}
			return &ProxyStatus{Running: false}, nil
		}
		proxyStartCoreFn = func(_ *App, name string, _ bool) (*ProxyStatus, bool, string, error) {
			evMu.Lock()
			events = append(events, "route:start")
			evMu.Unlock()
			return &ProxyStatus{Running: true, Profile: name, Node: "reality"}, false, core.RouteModeGlobal, nil
		}

		routeDone := make(chan error, 1)
		go func() {
			_, err := app.setRouteMode(core.RouteModeGlobal)
			routeDone <- err
		}()

		<-inStop
		trayDone := make(chan error, 1)
		go func() {
			_, err := app.StopProxy()
			trayDone <- err
		}()
		time.Sleep(35 * time.Millisecond)
		close(relStop)

		if err := <-routeDone; err != nil {
			t.Fatalf("setRouteMode 失败: %v", err)
		}
		if err := <-trayDone; err != nil {
			t.Fatalf("并发 StopProxy 失败: %v", err)
		}

		want := []string{"route:stop", "route:start", "tray:stop"}
		if len(events) != len(want) || events[0] != want[0] || events[1] != want[1] || events[2] != want[2] {
			t.Fatalf("A1 setRouteMode 停启区间被托盘插队: got=%v want=%v", events, want)
		}
	})
}

// TestA2ManualSetSystemProxyClearsPendingRestoreFlag 行为级回归 A2：
// 1) O1 失败残留 RestoreSysProxyOnTunOff=true 后，用户手动开 -> 关系统代理，标记必须清零，后续重启不得违背用户选择再自动开启；
// 2) 开启 TUN 态（TunMode=true）下调用 SetSystemProxy(false) 释放系统代理时，不得误清 RestoreSysProxyOnTunOff。
func TestA2ManualSetSystemProxyClearsPendingRestoreFlag(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()

	// 拦截真实注册表写操作，确保单测绝不触碰宿主机 WinINET
	proxyWriteRegFn = func(_ int, _, _ string) error { return nil }

	// 场景 1：非 TUN 态下存在待恢复标记，用户手动打开 -> 手动关闭 -> 后续重启普通代理不应自动再开系统代理
	if err := app.writeSettings(settings{
		CloseAction:             closeToTray,
		RouteMode:               core.RouteModeRule,
		TunMode:                 false,
		RestoreSysProxyOnTunOff: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := app.SetSystemProxy(true); err != nil {
		t.Fatalf("手动 SetSystemProxy(true) 失败: %v", err)
	}
	if app.readSettings().RestoreSysProxyOnTunOff {
		t.Fatal("A2 用户手动开启系统代理成功后应清零 RestoreSysProxyOnTunOff")
	}
	if err := app.SetSystemProxy(false); err != nil {
		t.Fatalf("手动 SetSystemProxy(false) 失败: %v", err)
	}

	autoEnableCalled := false
	proxySetSysFn = func(_ *App, enable bool) error {
		if enable {
			autoEnableCalled = true
		}
		return nil
	}
	proxyStartCoreFn = func(_ *App, name string, _ bool) (*ProxyStatus, bool, string, error) {
		return &ProxyStatus{Running: true, Profile: name, Node: "reality", TunMode: false}, false, core.RouteModeRule, nil
	}
	proxySnapshotFn = func(_ *App) *ProxyStatus {
		return &ProxyStatus{Running: true, Profile: "alpha", Node: "reality", TunMode: false}
	}
	if _, err := app.StartProxy("alpha"); err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	if autoEnableCalled {
		t.Fatal("A2 用户已手动关闭系统代理，后续启动普通代理不得违背选择自动重新开启")
	}

	// 场景 2：非 TUN 态直接手动 SetSystemProxy(false) 也应清零待恢复标记
	if err := app.writeSettings(settings{
		CloseAction:             closeToTray,
		RouteMode:               core.RouteModeRule,
		TunMode:                 false,
		RestoreSysProxyOnTunOff: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := app.SetSystemProxy(false); err != nil {
		t.Fatalf("非 TUN 态 SetSystemProxy(false): %v", err)
	}
	if app.readSettings().RestoreSysProxyOnTunOff {
		t.Fatal("A2 非 TUN 态手动关闭系统代理后应清零 RestoreSysProxyOnTunOff")
	}

	// 场景 3：TUN 态（s.TunMode=true）下释放系统代理，绝不可误清 RestoreSysProxyOnTunOff
	if err := app.writeSettings(settings{
		CloseAction:             closeToTray,
		RouteMode:               core.RouteModeRule,
		TunMode:                 true,
		RestoreSysProxyOnTunOff: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := app.SetSystemProxy(false); err != nil {
		t.Fatalf("TUN 态 SetSystemProxy(false): %v", err)
	}
	if !app.readSettings().RestoreSysProxyOnTunOff {
		t.Fatal("A2 开启 TUN 释放系统代理期间不得误清 RestoreSysProxyOnTunOff")
	}
}

// TestA3ConcurrentAppEnsureContextAndQuittingSafe 行为级回归 A3：
// 并发调用 ensure()、setContext/getContext、quitting.Store/Load 与 SetSystemProxy/mixedPort 更新，
// 验证懒初始化仅构造单一 Service 实例且读写完全线程安全。
func TestA3ConcurrentAppEnsureContextAndQuittingSafe(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	proxyWriteRegFn = func(_ int, _, _ string) error { return nil }

	const workers = 8
	svcs := make([]*service.Service, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			svc, err := app.ensure()
			if err != nil {
				t.Errorf("ensure[%d]: %v", idx, err)
				return
			}
			svcs[idx] = svc
			app.setContext(context.Background())
			_ = app.getContext()
			app.quitting.Store(idx%2 == 0)
			_ = app.quitting.Load()
			proxyMu.Lock()
			mixedPort = defaultMixedPort + (idx % 3)
			proxyMu.Unlock()
			_ = app.SetSystemProxy(true)
		}()
	}
	wg.Wait()

	if svcs[0] == nil {
		t.Fatal("ensure 未返回有效 Service")
	}
	for i := 1; i < workers; i++ {
		if svcs[i] != svcs[0] {
			t.Fatalf("A3 并发 ensure() 产生了多个 Service 实例: [0]=%p [%d]=%p", svcs[0], i, svcs[i])
		}
	}
}

// TestA4RelaunchAsAdminStoppedPreservesPendingRestoreFlag 行为级回归 A4：
// 1) 停机态存在尚未消费的 RestoreSysProxyOnTunOff=true 时，触发 RelaunchAsAdmin(true) 不得覆盖抹掉该标记；
// 2) 运行中且本程序未接管系统代理时，RelaunchAsAdmin(true) 应显式覆写为 false 清除历史残留。
func TestA4RelaunchAsAdminStoppedPreservesPendingRestoreFlag(t *testing.T) {
	t.Run("停机态提权保留待恢复标记", func(t *testing.T) {
		resetProxyTestState(t)
		home := t.TempDir()
		t.Setenv("VPSLADDER_HOME", home)
		app := NewApp()
		if err := app.writeSettings(settings{
			CloseAction:             closeToTray,
			RouteMode:               core.RouteModeRule,
			TunMode:                 false,
			RestoreSysProxyOnTunOff: true,
		}); err != nil {
			t.Fatal(err)
		}

		proxyCoreRunningLocked = func() bool { return false }
		proxySysOnFn = func(_ *App) bool { return false }
		proxySetSysFn = func(_ *App, _ bool) error { return nil }
		proxyStopCoreFn = func(_ *App) (*ProxyStatus, error) { return &ProxyStatus{}, nil }
		relaunchElevatedFn = func(_ string, _ []string, _ string) error { return nil }

		if err := app.RelaunchAsAdmin(true); err != nil {
			t.Fatalf("RelaunchAsAdmin(true): %v", err)
		}
		got := app.readSettings()
		if !got.TunMode || !got.RestoreSysProxyOnTunOff {
			t.Fatalf("A4 停机态提权后 TunMode 与 RestoreSysProxyOnTunOff 均应为 true，实际 %+v", got)
		}
		if !app.quitting.Load() {
			t.Fatal("RelaunchAsAdmin 成功后应置位 quitting")
		}
	})

	t.Run("运行中未接管系统代理提权清除历史残留", func(t *testing.T) {
		resetProxyTestState(t)
		home := t.TempDir()
		t.Setenv("VPSLADDER_HOME", home)
		app := NewApp()
		if err := app.writeSettings(settings{
			CloseAction:             closeToTray,
			RouteMode:               core.RouteModeRule,
			TunMode:                 false,
			RestoreSysProxyOnTunOff: true,
		}); err != nil {
			t.Fatal(err)
		}

		proxyCoreRunningLocked = func() bool { return true }
		proxySysOnFn = func(_ *App) bool { return false }
		proxySetSysFn = func(_ *App, _ bool) error { return nil }
		proxyStopCoreFn = func(_ *App) (*ProxyStatus, error) { return &ProxyStatus{}, nil }
		relaunchElevatedFn = func(_ string, _ []string, _ string) error { return nil }

		if err := app.RelaunchAsAdmin(true); err != nil {
			t.Fatalf("RelaunchAsAdmin(true): %v", err)
		}
		got := app.readSettings()
		if !got.TunMode || got.RestoreSysProxyOnTunOff {
			t.Fatalf("A4 运行中未接管系统代理提权应清除残留标记，实际 %+v", got)
		}
	})
}

// TestA5SetSystemProxyDisablePreservesBackupOnWriteFailure 行为级回归 A5：
// 还原系统代理备份时若写注册表失败，必须向上返回错误且保留 proxy-backup.json；
// 仅在重试写注册表成功后才清理备份文件。
func TestA5SetSystemProxyDisablePreservesBackupOnWriteFailure(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()

	wantBackup := proxyBackup{
		Enable:   1,
		Server:   "127.0.0.1:10811",
		Override: "localhost;<local>",
	}
	writeProxyBackup(wantBackup)

	// 1. 首次写注册表失败 -> 返回错误且备份完好保留
	proxyWriteRegFn = func(_ int, _, _ string) error {
		return errors.New("模拟注册表句柄写入失败")
	}
	err := app.SetSystemProxy(false)
	if err == nil || !strings.Contains(err.Error(), "模拟注册表句柄写入失败") {
		t.Fatalf("A5 写注册表失败时必须返回错误，实际 err=%v", err)
	}
	gotBackup, ok := readProxyBackup()
	if !ok || gotBackup != wantBackup {
		t.Fatalf("A5 写注册表失败时不得删除 proxy-backup.json: ok=%v got=%+v", ok, gotBackup)
	}

	// 2. 重试写注册表成功 -> 精确还原备份值并清理备份文件
	var wroteEnable int
	var wroteServer, wroteOverride string
	proxyWriteRegFn = func(enable int, server, override string) error {
		wroteEnable, wroteServer, wroteOverride = enable, server, override
		return nil
	}
	if err := app.SetSystemProxy(false); err != nil {
		t.Fatalf("重试 SetSystemProxy(false) 失败: %v", err)
	}
	if wroteEnable != wantBackup.Enable || wroteServer != wantBackup.Server || wroteOverride != wantBackup.Override {
		t.Fatalf("还原参数与备份不符: (%d, %q, %q) != %+v", wroteEnable, wroteServer, wroteOverride, wantBackup)
	}
	if _, stillExists := readProxyBackup(); stillExists {
		t.Fatal("A5 注册表还原成功后应清理 proxy-backup.json")
	}
}
