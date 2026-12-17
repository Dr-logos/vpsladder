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
	err := runTunHealthCheckWithRetry(core.RouteModeRule, 2, 5*time.Millisecond, func(_ string) (error, error) {
		attempts++
		if attempts == 1 {
			return errors.New("首轮冷启动超时"), nil
		}
		return nil, nil
	})
	if err != nil || attempts != 2 {
		t.Fatalf("首轮失败次轮成功应放行: attempts=%d err=%v", attempts, err)
	}

	failAttempts := 0
	err2 := runTunHealthCheckWithRetry(core.RouteModeRule, 2, 5*time.Millisecond, func(_ string) (error, error) {
		failAttempts++
		return errors.New("持续超时"), nil
	})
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
