package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"vpsladder/internal/core"
)

// TestSetTunModeRollbackRestoresSystemProxySymmetrically 验证问题 B 三种基线下的系统代理对称恢复：
// 1) 开启 TUN 前系统代理由本程序开启 -> 释放 -> TUN 回滚后自动恢复本程序系统代理；
// 2) 开启 TUN 前系统代理关闭 -> 全程不触碰系统代理；
// 3) 开启 TUN 前系统代理由其他代理（如 Hysteria 10811）接管 -> 全程不触碰系统代理。
func TestSetTunModeRollbackRestoresSystemProxySymmetrically(t *testing.T) {
	cases := []struct {
		name              string
		hadOwnSys         bool
		wantSetSysCalls   []bool
		wantErrSubstring  string
	}{
		{
			name:             "本程序原已开启系统代理_回滚后自动恢复",
			hadOwnSys:        true,
			wantSetSysCalls:  []bool{false, true},
			wantErrSubstring: "已自动恢复原系统代理",
		},
		{
			name:             "原系统代理关闭_回滚后保持关闭",
			hadOwnSys:        false,
			wantSetSysCalls:  nil,
			wantErrSubstring: "原有系统代理设置未被改动",
		},
		{
			name:             "原系统代理归其他软件如10811_回滚后不覆盖",
			hadOwnSys:        false,
			wantSetSysCalls:  nil,
			wantErrSubstring: "原有系统代理设置未被改动",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetProxyTestState(t)
			origAdmin := isAdminFn
			t.Cleanup(func() { isAdminFn = origAdmin })
			isAdminFn = func() bool { return true }

			home := t.TempDir()
			t.Setenv("VPSLADDER_HOME", home)
			app := NewApp()

			running := true
			curProf := "alpha"
			curNode := "hy2"
			curTun := false
			var setSysCalls []bool

			proxySnapshotFn = func(_ *App) *ProxyStatus {
				return &ProxyStatus{Running: running, Profile: curProf, Node: curNode, TunMode: curTun}
			}
			proxySysOnFn = func(_ *App) bool { return tc.hadOwnSys }
			proxySetSysFn = func(_ *App, enable bool) error {
				setSysCalls = append(setSysCalls, enable)
				return nil
			}
			proxyStopCoreFn = func(_ *App) (*ProxyStatus, error) {
				running = false
				curProf = ""
				curTun = false
				return &ProxyStatus{Running: false}, nil
			}
			proxyStartCoreFn = func(_ *App, name string, allowTun bool) (*ProxyStatus, bool, string, error) {
				running = true
				curProf = name
				curTun = allowTun && app.readSettings().TunMode
				return &ProxyStatus{Running: true, Profile: name, Node: curNode, TunMode: curTun}, curTun, core.RouteModeRule, nil
			}
			tunHealthCheck = func(_ string) error {
				return errors.New("海外代理通路不可达：模拟超时")
			}

			st, err := app.setTunMode(true)
			if err == nil || !strings.Contains(err.Error(), tc.wantErrSubstring) {
				t.Fatalf("期望错误含 %q，实际 err=%v", tc.wantErrSubstring, err)
			}
			if st == nil || !st.Running || st.TunMode {
				t.Fatalf("回滚后应处于普通模式运行态，实际 %+v", st)
			}
			if len(setSysCalls) != len(tc.wantSetSysCalls) {
				t.Fatalf("SetSystemProxy 调用序列 = %v，期望 %v", setSysCalls, tc.wantSetSysCalls)
			}
			for i := range setSysCalls {
				if setSysCalls[i] != tc.wantSetSysCalls[i] {
					t.Fatalf("SetSystemProxy[%d] = %v，期望 %v", i, setSysCalls[i], tc.wantSetSysCalls[i])
				}
			}
		})
	}
}

// TestSetTunModePreservesSelectedProtocolAcrossRestart 验证用户切到 reality 后再开 TUN，
// 不会被 StopProxy 清空而暗中重置回 hy2。
func TestSetTunModePreservesSelectedProtocolAcrossRestart(t *testing.T) {
	resetProxyTestState(t)
	origAdmin := isAdminFn
	t.Cleanup(func() { isAdminFn = origAdmin })
	isAdminFn = func() bool { return true }

	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()

	var observedNode string
	proxySnapshotFn = func(_ *App) *ProxyStatus {
		return &ProxyStatus{Running: true, Profile: "alpha", Node: "reality", TunMode: false}
	}
	proxySysOnFn = func(_ *App) bool { return false }
	proxySetSysFn = func(_ *App, _ bool) error { return nil }
	proxyStartCoreFn = func(_ *App, name string, allowTun bool) (*ProxyStatus, bool, string, error) {
		proxyMu.Lock()
		observedNode = currentNode
		proxyMu.Unlock()
		return &ProxyStatus{Running: true, Profile: name, Node: observedNode, TunMode: allowTun}, allowTun, core.RouteModeRule, nil
	}
	tunHealthCheck = func(_ string) error { return nil }

	if _, err := app.setTunMode(true); err != nil {
		t.Fatalf("setTunMode(true): %v", err)
	}
	if observedNode != "reality" {
		t.Fatalf("开启 TUN 时应保留原选协议 reality，实际被重置为 %q", observedNode)
	}
}

// TestRunTunHealthCheckWithRetryRecoversOnSecondAttempt 验证 2 轮重试机制：
// 首轮因冷启动/握手慢超时时，第 2 轮通过即放行不误回滚；两轮均失败才回滚。
func TestRunTunHealthCheckWithRetryRecoversOnSecondAttempt(t *testing.T) {
	attempts := 0
	_, _, err := runTunHealthCheckWithRetryCtx(context.Background(), core.RouteModeRule, 2, 5*time.Millisecond, func(_ context.Context, _ string) tunRoundResult {
		attempts++
		if attempts == 1 {
			return tunRoundResult{ProxyErr: errors.New("首轮冷启动超时")}
		}
		return tunRoundResult{}
	}, nil)
	if err != nil || attempts != 2 {
		t.Fatalf("首轮失败次轮成功应放行: attempts=%d err=%v", attempts, err)
	}

	failAttempts := 0
	_, _, err2 := runTunHealthCheckWithRetryCtx(context.Background(), core.RouteModeRule, 2, 5*time.Millisecond, func(_ context.Context, _ string) tunRoundResult {
		failAttempts++
		return tunRoundResult{ProxyErr: errors.New("持续超时")}
	}, nil)
	if err2 == nil || failAttempts != 2 || !strings.Contains(err2.Error(), "海外代理通路不可达") {
		t.Fatalf("两轮均失败应返回海外代理通路不可达: attempts=%d err=%v", failAttempts, err2)
	}
}

// TestProbeSystemStackReportsStageDetailsOnFailure 验证系统栈探测失败时包含分阶段诊断信息（阶段/总耗时/目标）。
func TestProbeSystemStackReportsStageDetailsOnFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	pErr := probeSystemStack(ctx, []string{fmt.Sprintf("http://127.0.0.1:%d/generate_204", closedPort)})
	if pErr == nil {
		t.Fatal("关闭端口应返回错误")
	}
	msg := pErr.Error()
	for _, want := range []string{"阶段=", "总耗时=", "目标="} {
		if !strings.Contains(msg, want) {
			t.Errorf("探测错误缺少诊断片段 %q: %s", want, msg)
		}
	}
}

// TestSetTunModeNormalDisableRestoresOwnSystemProxy 行为级回归 R1：
// 1) 开启 TUN 前系统代理由本程序开启 -> 开 TUN 成功（先释放）-> 正常关 TUN 回到普通模式 -> 自动对称恢复系统代理；
// 2) 开启 TUN 前系统代理关闭或归其他软件（如 10811）-> 开 TUN -> 正常关 TUN -> 全程不触碰系统代理。
func TestSetTunModeNormalDisableRestoresOwnSystemProxy(t *testing.T) {
	cases := []struct {
		name            string
		hadOwnSys       bool
		wantSetSysCalls []bool
	}{
		{
			name:            "本程序原开系统代理_开TUN后正常关TUN自动恢复",
			hadOwnSys:       true,
			wantSetSysCalls: []bool{false, true},
		},
		{
			name:            "原关闭或其他软件接管_开TUN后正常关TUN不改动",
			hadOwnSys:       false,
			wantSetSysCalls: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetProxyTestState(t)
			origAdmin := isAdminFn
			t.Cleanup(func() { isAdminFn = origAdmin })
			isAdminFn = func() bool { return true }

			home := t.TempDir()
			t.Setenv("VPSLADDER_HOME", home)
			app := NewApp()

			running := true
			curProf := "alpha"
			curNode := "reality"
			curTun := false
			sysOn := tc.hadOwnSys
			var setSysCalls []bool

			proxySnapshotFn = func(_ *App) *ProxyStatus {
				return &ProxyStatus{Running: running, Profile: curProf, Node: curNode, TunMode: curTun, SysProxy: sysOn}
			}
			proxySysOnFn = func(_ *App) bool { return sysOn }
			proxySetSysFn = func(_ *App, enable bool) error {
				sysOn = enable
				setSysCalls = append(setSysCalls, enable)
				return nil
			}
			proxyStopCoreFn = func(_ *App) (*ProxyStatus, error) {
				running = false
				curProf = ""
				curTun = false
				return &ProxyStatus{Running: false}, nil
			}
			proxyStartCoreFn = func(_ *App, name string, allowTun bool) (*ProxyStatus, bool, string, error) {
				running = true
				curProf = name
				curTun = allowTun && app.readSettings().TunMode
				return &ProxyStatus{Running: true, Profile: name, Node: curNode, TunMode: curTun}, curTun, core.RouteModeRule, nil
			}
			tunHealthCheck = func(_ string) error { return nil }

			// 1. 正常开启 TUN
			if stOn, err := app.setTunMode(true); err != nil || !stOn.TunMode {
				t.Fatalf("setTunMode(true) 应成功: st=%+v err=%v", stOn, err)
			}
			if app.readSettings().RestoreSysProxyOnTunOff != tc.hadOwnSys {
				t.Fatalf("R1 RestoreSysProxyOnTunOff 持久化值 = %v，期望 %v", app.readSettings().RestoreSysProxyOnTunOff, tc.hadOwnSys)
			}

			// 2. 正常关闭 TUN
			stOff, err := app.setTunMode(false)
			if err != nil || stOff.TunMode || !stOff.Running {
				t.Fatalf("setTunMode(false) 应正常回到普通模式: st=%+v err=%v", stOff, err)
			}
			if app.readSettings().RestoreSysProxyOnTunOff {
				t.Fatal("R1 正常关闭 TUN 后应清零 RestoreSysProxyOnTunOff 标记")
			}
			if len(setSysCalls) != len(tc.wantSetSysCalls) {
				t.Fatalf("R1 SetSystemProxy 调用序列 = %v，期望 %v", setSysCalls, tc.wantSetSysCalls)
			}
			for i := range setSysCalls {
				if setSysCalls[i] != tc.wantSetSysCalls[i] {
					t.Fatalf("R1 SetSystemProxy[%d] = %v，期望 %v", i, setSysCalls[i], tc.wantSetSysCalls[i])
				}
			}
		})
	}
}

// TestR1StoppedDisableTunPreservesFlagAndRestoresOnNextPlainStart 行为级回归 R1-残(1)：
// 运行中开 TUN（记录 RestoreSysProxyOnTunOff=true 并释放系统代理）-> 停止代理 -> 在停机态关闭 TUN：
// 1) 停机态关闭 TUN 时绝不把 WinINET 指向未监听的 2080 端口，且保留 RestoreSysProxyOnTunOff=true；
// 2) 后续以普通模式成功 StartProxy 时自动恢复本程序系统代理并清零标记。
func TestR1StoppedDisableTunPreservesFlagAndRestoresOnNextPlainStart(t *testing.T) {
	resetProxyTestState(t)
	origAdmin := isAdminFn
	t.Cleanup(func() { isAdminFn = origAdmin })
	isAdminFn = func() bool { return true }

	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()

	running := true
	curProf := "alpha"
	curTun := false
	sysOn := true
	var setSysCalls []bool

	proxySnapshotFn = func(_ *App) *ProxyStatus {
		return &ProxyStatus{Running: running, Profile: curProf, Node: "reality", TunMode: curTun, SysProxy: sysOn}
	}
	proxySysOnFn = func(_ *App) bool { return sysOn }
	proxySetSysFn = func(_ *App, enable bool) error {
		sysOn = enable
		setSysCalls = append(setSysCalls, enable)
		return nil
	}
	proxyStopCoreFn = func(_ *App) (*ProxyStatus, error) {
		running = false
		curProf = ""
		curTun = false
		return &ProxyStatus{Running: false}, nil
	}
	proxyStartCoreFn = func(_ *App, name string, allowTun bool) (*ProxyStatus, bool, string, error) {
		running = true
		curProf = name
		curTun = allowTun && app.readSettings().TunMode
		return &ProxyStatus{Running: true, Profile: name, Node: "reality", TunMode: curTun}, curTun, core.RouteModeRule, nil
	}
	tunHealthCheck = func(_ string) error { return nil }

	// 1. 运行中开启 TUN -> 释放系统代理并持久化标记
	if st, err := app.setTunMode(true); err != nil || !st.TunMode {
		t.Fatalf("setTunMode(true) 失败: st=%+v err=%v", st, err)
	}
	if !app.readSettings().RestoreSysProxyOnTunOff {
		t.Fatal("开启 TUN 后应持久化 RestoreSysProxyOnTunOff=true")
	}

	// 2. 停止代理
	if _, err := app.StopProxy(); err != nil {
		t.Fatalf("StopProxy: %v", err)
	}

	// 3. 在未运行态关闭 TUN -> 不应开启系统代理（避免指向死端口），且标记必须保留
	if st, err := app.setTunMode(false); err != nil || st.Running || st.TunMode {
		t.Fatalf("停机态 setTunMode(false) 异常: st=%+v err=%v", st, err)
	}
	if len(setSysCalls) != 1 || setSysCalls[0] != false {
		t.Fatalf("停机态关闭 TUN 不应提前开启系统代理，calls=%v", setSysCalls)
	}
	if !app.readSettings().RestoreSysProxyOnTunOff {
		t.Fatal("停机态关闭 TUN 后应保留 RestoreSysProxyOnTunOff=true，待下次普通模式启动补齐")
	}

	// 4. 后续以普通模式启动代理 -> 自动恢复本程序系统代理并清零标记
	stPlain, err := app.StartProxy("alpha")
	if err != nil || !stPlain.Running || stPlain.TunMode || !stPlain.SysProxy {
		t.Fatalf("普通模式 StartProxy 后应自动恢复系统代理: st=%+v err=%v", stPlain, err)
	}
	if len(setSysCalls) != 2 || setSysCalls[0] != false || setSysCalls[1] != true {
		t.Fatalf("SetSystemProxy 调用序列 = %v，期望 [false true]", setSysCalls)
	}
	if app.readSettings().RestoreSysProxyOnTunOff {
		t.Fatal("系统代理恢复成功后应清零 RestoreSysProxyOnTunOff")
	}
}

// TestR1DirectStartProxyTunFallbackRestoresSystemProxy 行为级回归 R1-残(2)：
// 重启或停机后设置中已持久化 TunMode=true 且 RestoreSysProxyOnTunOff=true，
// 用户直接点击 StartProxy（不经过 setTunMode）触发 TUN 自检失败回退到普通模式时，
// 同样必须自动恢复系统代理、更新错误提示并清零标记。
func TestR1DirectStartProxyTunFallbackRestoresSystemProxy(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	if err := app.writeSettings(settings{
		CloseAction:             closeToTray,
		RouteMode:               core.RouteModeRule,
		TunMode:                 true,
		RestoreSysProxyOnTunOff: true,
	}); err != nil {
		t.Fatal(err)
	}

	running := false
	curProf := ""
	curTun := false
	sysOn := false
	var setSysCalls []bool

	proxySnapshotFn = func(_ *App) *ProxyStatus {
		return &ProxyStatus{Running: running, Profile: curProf, Node: "reality", TunMode: curTun, SysProxy: sysOn}
	}
	proxySysOnFn = func(_ *App) bool { return sysOn }
	proxySetSysFn = func(_ *App, enable bool) error {
		sysOn = enable
		setSysCalls = append(setSysCalls, enable)
		return nil
	}
	proxyStopCoreFn = func(_ *App) (*ProxyStatus, error) {
		running = false
		curProf = ""
		curTun = false
		return &ProxyStatus{Running: false}, nil
	}
	proxyStartCoreFn = func(_ *App, name string, allowTun bool) (*ProxyStatus, bool, string, error) {
		running = true
		curProf = name
		curTun = allowTun && app.readSettings().TunMode
		return &ProxyStatus{Running: true, Profile: name, Node: "reality", TunMode: curTun}, curTun, core.RouteModeRule, nil
	}
	tunHealthCheck = func(_ string) error {
		return errors.New("模拟直启 TUN 自检超时")
	}

	st, err := app.StartProxy("alpha")
	if err == nil || !strings.Contains(err.Error(), "已自动恢复原系统代理") {
		t.Fatalf("直启 StartProxy TUN 回退应返回已恢复系统代理提示，实际 err=%v", err)
	}
	if st == nil || !st.Running || st.TunMode || !st.SysProxy {
		t.Fatalf("直启回退后应处于普通模式且系统代理已恢复: st=%+v", st)
	}
	if len(setSysCalls) != 1 || setSysCalls[0] != true {
		t.Fatalf("SetSystemProxy 调用序列 = %v，期望 [true]", setSysCalls)
	}
	if app.readSettings().RestoreSysProxyOnTunOff || app.readSettings().TunMode {
		t.Fatalf("回退并恢复后 TunMode 与 RestoreSysProxyOnTunOff 均应清零: %+v", app.readSettings())
	}
}

// TestR1SetTunModeDisableStartFailurePreservesFlagUntilRetrySucceeds 行为级回归 R1-残(3)：
// 关闭 TUN 重启普通模式失败时，不得提前清零 RestoreSysProxyOnTunOff 也不得把系统代理指向死端口；
// 待后续普通模式启动成功时自动补齐恢复并清零标记。
func TestR1SetTunModeDisableStartFailurePreservesFlagUntilRetrySucceeds(t *testing.T) {
	resetProxyTestState(t)
	origAdmin := isAdminFn
	t.Cleanup(func() { isAdminFn = origAdmin })
	isAdminFn = func() bool { return true }

	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	if err := app.writeSettings(settings{
		CloseAction:             closeToTray,
		RouteMode:               core.RouteModeRule,
		TunMode:                 true,
		RestoreSysProxyOnTunOff: true,
	}); err != nil {
		t.Fatal(err)
	}

	running := true
	curProf := "alpha"
	curTun := true
	sysOn := false
	failNextStart := true
	var setSysCalls []bool

	proxySnapshotFn = func(_ *App) *ProxyStatus {
		return &ProxyStatus{Running: running, Profile: curProf, Node: "reality", TunMode: curTun, SysProxy: sysOn}
	}
	proxySysOnFn = func(_ *App) bool { return sysOn }
	proxySetSysFn = func(_ *App, enable bool) error {
		sysOn = enable
		setSysCalls = append(setSysCalls, enable)
		return nil
	}
	proxyStopCoreFn = func(_ *App) (*ProxyStatus, error) {
		running = false
		curProf = ""
		curTun = false
		return &ProxyStatus{Running: false}, nil
	}
	proxyStartCoreFn = func(_ *App, name string, allowTun bool) (*ProxyStatus, bool, string, error) {
		if failNextStart {
			failNextStart = false
			return nil, false, core.RouteModeRule, errors.New("模拟普通模式启动短暂失败")
		}
		running = true
		curProf = name
		curTun = allowTun && app.readSettings().TunMode
		return &ProxyStatus{Running: true, Profile: name, Node: "reality", TunMode: curTun}, curTun, core.RouteModeRule, nil
	}

	if _, err := app.setTunMode(false); err == nil {
		t.Fatal("预期首次关闭 TUN 重启普通模式失败")
	}
	if len(setSysCalls) != 0 {
		t.Fatalf("启动失败时不应盲目打开系统代理: calls=%v", setSysCalls)
	}
	if !app.readSettings().RestoreSysProxyOnTunOff {
		t.Fatal("关闭 TUN 重启失败时必须保留 RestoreSysProxyOnTunOff=true")
	}

	// 重试普通模式启动成功 -> 自动补齐系统代理恢复并清零标记
	st, err := app.StartProxy("alpha")
	if err != nil || !st.Running || st.TunMode || !st.SysProxy {
		t.Fatalf("重试 StartProxy 成功后应恢复系统代理: st=%+v err=%v", st, err)
	}
	if len(setSysCalls) != 1 || setSysCalls[0] != true {
		t.Fatalf("SetSystemProxy 调用序列 = %v，期望 [true]", setSysCalls)
	}
	if app.readSettings().RestoreSysProxyOnTunOff {
		t.Fatal("重试恢复成功后应清零 RestoreSysProxyOnTunOff")
	}
}

// TestR1SetTunModeTrueClearsStaleRestoreFlagWhenNotOwned 行为级回归 R1-残(4)：
// 若历史异常在 settings.json 遗留了 RestoreSysProxyOnTunOff=true，但开启 TUN 前本程序并未接管系统代理，
// setTunMode(true) 必须显式将其覆写为 false，避免后续关闭 TUN 时误改系统代理。
func TestR1SetTunModeTrueClearsStaleRestoreFlagWhenNotOwned(t *testing.T) {
	resetProxyTestState(t)
	origAdmin := isAdminFn
	t.Cleanup(func() { isAdminFn = origAdmin })
	isAdminFn = func() bool { return true }

	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	if err := app.writeSettings(settings{
		CloseAction:             closeToTray,
		RouteMode:               core.RouteModeRule,
		TunMode:                 false,
		RestoreSysProxyOnTunOff: true, // 历史异常残留
	}); err != nil {
		t.Fatal(err)
	}

	running := true
	curProf := "alpha"
	curTun := false
	var setSysCalls []bool

	proxySnapshotFn = func(_ *App) *ProxyStatus {
		return &ProxyStatus{Running: running, Profile: curProf, Node: "reality", TunMode: curTun}
	}
	proxySysOnFn = func(_ *App) bool { return false } // 未接管或归其他代理软件
	proxySetSysFn = func(_ *App, enable bool) error {
		setSysCalls = append(setSysCalls, enable)
		return nil
	}
	proxyStopCoreFn = func(_ *App) (*ProxyStatus, error) {
		running = false
		curProf = ""
		curTun = false
		return &ProxyStatus{Running: false}, nil
	}
	proxyStartCoreFn = func(_ *App, name string, allowTun bool) (*ProxyStatus, bool, string, error) {
		running = true
		curProf = name
		curTun = allowTun && app.readSettings().TunMode
		return &ProxyStatus{Running: true, Profile: name, Node: "reality", TunMode: curTun}, curTun, core.RouteModeRule, nil
	}
	tunHealthCheck = func(_ string) error { return nil }

	if st, err := app.setTunMode(true); err != nil || !st.TunMode {
		t.Fatalf("setTunMode(true) 失败: st=%+v err=%v", st, err)
	}
	if app.readSettings().RestoreSysProxyOnTunOff {
		t.Fatal("hadOwnSysProxy=false 时 setTunMode(true) 必须清除残留的 RestoreSysProxyOnTunOff=true")
	}
	if st, err := app.setTunMode(false); err != nil || st.TunMode {
		t.Fatalf("setTunMode(false) 失败: st=%+v err=%v", st, err)
	}
	if len(setSysCalls) != 0 {
		t.Fatalf("原有系统代理不归本程序，全程不应调用 SetSystemProxy，实际 %v", setSysCalls)
	}
}

// TestO1PlainStartSystemProxyRestoreFailureSurfacesVisibleWarning 行为级回归 O1：
// 普通模式启动成功时若挂起的系统代理自动恢复失败（如注册表写入异常），
// 不应错误回滚已启动的内核，但必须将清晰告警写入 proxyErr 与 autoNotice 返回给界面，且保留标记供下次重试。
func TestO1PlainStartSystemProxyRestoreFailureSurfacesVisibleWarning(t *testing.T) {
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

	running := false
	curProf := ""
	proxySnapshotFn = func(_ *App) *ProxyStatus {
		proxyMu.Lock()
		errText := proxyErr
		notice := autoNotice
		noticeSeq := autoNoticeSeq
		proxyMu.Unlock()
		return &ProxyStatus{
			Running:       running,
			Profile:       curProf,
			Node:          "reality",
			TunMode:       false,
			SysProxy:      false,
			Error:         errText,
			AutoNotice:    notice,
			AutoNoticeSeq: noticeSeq,
		}
	}
	proxySetSysFn = func(_ *App, enable bool) error {
		if enable {
			return errors.New("模拟注册表访问被拒绝")
		}
		return nil
	}
	proxyStartCoreFn = func(_ *App, name string, _ bool) (*ProxyStatus, bool, string, error) {
		running = true
		curProf = name
		return &ProxyStatus{Running: true, Profile: name, Node: "reality", TunMode: false}, false, core.RouteModeRule, nil
	}

	st, err := app.StartProxy("alpha")
	if err != nil {
		t.Fatalf("普通模式核心已启动，不应返回阻断错误，实际 err=%v", err)
	}
	if st == nil || !st.Running || st.SysProxy {
		t.Fatalf("期望代理已运行且系统代理仍关闭，实际 %+v", st)
	}
	if !strings.Contains(st.Error, "原系统代理自动恢复失败") || !strings.Contains(st.Error, "模拟注册表访问被拒绝") {
		t.Fatalf("O1 st.Error 应向界面暴露恢复失败详情，实际 %q", st.Error)
	}
	if !strings.Contains(st.AutoNotice, "原系统代理自动恢复失败") || st.AutoNoticeSeq == 0 {
		t.Fatalf("O1 st.AutoNotice 应同时触发可见提示条，实际 notice=%q seq=%d", st.AutoNotice, st.AutoNoticeSeq)
	}
	if !app.readSettings().RestoreSysProxyOnTunOff {
		t.Fatal("O1 恢复失败后必须保留 RestoreSysProxyOnTunOff=true 供后续重试")
	}
}

// TestI1StoppedReenableTunPreservesPendingRestoreFlag 行为级回归 I1：
// 运行中开 TUN（标记 RestoreSysProxyOnTunOff=true）-> 停机 -> 停机态关 TUN -> 未启动普通代理前停机态再次开 TUN -> 再关 TUN -> 启动普通代理；
// 停机态重新开 TUN 不得抹掉尚未消费的待恢复标记，最终普通模式启动仍必须自动恢复本程序系统代理。
func TestI1StoppedReenableTunPreservesPendingRestoreFlag(t *testing.T) {
	resetProxyTestState(t)
	origAdmin := isAdminFn
	t.Cleanup(func() { isAdminFn = origAdmin })
	isAdminFn = func() bool { return true }

	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()

	running := true
	curProf := "alpha"
	curTun := false
	sysOn := true
	var setSysCalls []bool

	proxySnapshotFn = func(_ *App) *ProxyStatus {
		return &ProxyStatus{Running: running, Profile: curProf, Node: "reality", TunMode: curTun, SysProxy: sysOn}
	}
	proxySysOnFn = func(_ *App) bool { return sysOn }
	proxySetSysFn = func(_ *App, enable bool) error {
		sysOn = enable
		setSysCalls = append(setSysCalls, enable)
		return nil
	}
	proxyStopCoreFn = func(_ *App) (*ProxyStatus, error) {
		running = false
		curProf = ""
		curTun = false
		return &ProxyStatus{Running: false}, nil
	}
	proxyStartCoreFn = func(_ *App, name string, allowTun bool) (*ProxyStatus, bool, string, error) {
		running = true
		curProf = name
		curTun = allowTun && app.readSettings().TunMode
		return &ProxyStatus{Running: true, Profile: name, Node: "reality", TunMode: curTun}, curTun, core.RouteModeRule, nil
	}
	tunHealthCheck = func(_ string) error { return nil }

	// 1. 运行中开启 TUN -> 释放系统代理并持久化 RestoreSysProxyOnTunOff=true
	if st, err := app.setTunMode(true); err != nil || !st.TunMode {
		t.Fatalf("setTunMode(true) 失败: st=%+v err=%v", st, err)
	}
	// 2. 停止代理
	if _, err := app.StopProxy(); err != nil {
		t.Fatalf("StopProxy: %v", err)
	}
	// 3. 停机态关闭 TUN（标记保留）
	if _, err := app.setTunMode(false); err != nil {
		t.Fatalf("停机态 setTunMode(false): %v", err)
	}
	if !app.readSettings().RestoreSysProxyOnTunOff {
		t.Fatal("停机态关闭 TUN 后应保留待恢复标记")
	}
	// 4. 尚未启动普通代理时在停机态再次开启 TUN -> 不得覆盖抹掉待恢复标记
	if _, err := app.setTunMode(true); err != nil {
		t.Fatalf("停机态再次 setTunMode(true): %v", err)
	}
	if !app.readSettings().RestoreSysProxyOnTunOff {
		t.Fatal("I1 停机态再次开启 TUN 不得抹掉尚未消费的 RestoreSysProxyOnTunOff 标记")
	}
	// 5. 再次在停机态关闭 TUN 并启动普通模式 -> 自动补齐恢复本程序系统代理并清零标记
	if _, err := app.setTunMode(false); err != nil {
		t.Fatalf("再次停机态 setTunMode(false): %v", err)
	}
	st, err := app.StartProxy("alpha")
	if err != nil || !st.Running || st.TunMode || !st.SysProxy {
		t.Fatalf("I1 后续普通模式启动应自动恢复系统代理: st=%+v err=%v", st, err)
	}
	if len(setSysCalls) != 2 || setSysCalls[0] != false || setSysCalls[1] != true {
		t.Fatalf("I1 SetSystemProxy 调用序列 = %v，期望 [false true]", setSysCalls)
	}
	if app.readSettings().RestoreSysProxyOnTunOff {
		t.Fatal("I1 恢复成功后应清零 RestoreSysProxyOnTunOff")
	}
}
