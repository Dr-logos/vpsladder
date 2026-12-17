package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"vpsladder/internal/clash"
	"vpsladder/internal/model"
)

// TestPreferredProtocolForPlanAndPersistence 验证按节点协议偏好解析、持久化与单协议边界保护。
func TestPreferredProtocolForPlanAndPersistence(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	seedTestProfiles(t, app)

	dualPlan := model.Plan{UseReality: true, UseHy2: true}
	hy2Only := model.Plan{UseReality: false, UseHy2: true}
	realityOnly := model.Plan{UseReality: true, UseHy2: false}

	// 无保存偏好时默认优先更稳定的 TCP REALITY
	if got := preferredProtocolForPlan(dualPlan, "alpha", nil, ""); got != "reality" {
		t.Fatalf("双协议无偏好时应默认 reality，实际 %q", got)
	}
	if got := preferredProtocolForPlan(dualPlan, "alpha", map[string]string{"alpha": "hy2"}, "reality"); got != "hy2" {
		t.Fatalf("节点专属偏好应覆盖默认，期望 hy2 实际 %q", got)
	}
	if got := preferredProtocolForPlan(hy2Only, "beta", map[string]string{"beta": "reality"}, "reality"); got != "hy2" {
		t.Fatalf("节点不支持已存偏好时应回退到其唯一协议 hy2，实际 %q", got)
	}
	if got := preferredProtocolForPlan(realityOnly, "gamma", nil, "hy2"); got != "reality" {
		t.Fatalf("单 REALITY 节点应选择 reality，实际 %q", got)
	}

	// 未运行时调用 SetProfileProtocol 持久化保存，且 StopProxy 不会抹掉持久化偏好
	st, err := app.SetProfileProtocol("alpha", "reality")
	if err != nil {
		t.Fatalf("SetProfileProtocol(alpha, reality): %v", err)
	}
	if st.Protocols["alpha"] != "reality" || st.LastProtocol != "reality" {
		t.Fatalf("SetProfileProtocol 未反映到快照: %+v", st.Protocols)
	}
	if _, err := app.StopProxy(); err != nil {
		t.Fatalf("StopProxy: %v", err)
	}
	reloaded := app.readSettings()
	if reloaded.Protocols["alpha"] != "reality" || reloaded.LastProtocol != "reality" {
		t.Fatalf("StopProxy 后持久化协议偏好丢失: %+v", reloaded)
	}

	// 单协议节点 beta（仅 hy2）拒绝设置为未启用的 reality
	if _, err := app.SetProfileProtocol("beta", "reality"); err == nil || !strings.Contains(err.Error(), "未启用") {
		t.Fatalf("对仅 hy2 节点设置 reality 应报错，实际 err=%v", err)
	}
}

// TestPostStartProtocolGuardAutoFallbackOnceAndPersists 验证 P2 启动后单次自动回退：
// 首选 hy2 超时且 reality 可达时，只回退一次至 reality、发出可见提示并持久化为节点偏好。
func TestPostStartProtocolGuardAutoFallbackOnceAndPersists(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	seedTestProfiles(t, app)

	cli := clash.NewWithSecret(19090, "dummy-secret-test")
	proxyMu.Lock()
	apiCli = cli
	proxyProfile = "alpha"
	currentNode = "hy2"
	activeNodes = []string{"hy2", "reality"}
	gen := protoSwitchGen
	proxyMu.Unlock()

	postStartGuardWait = 0
	selectCalls := 0
	postStartDelayFn = func(_ context.Context, _ *clash.Client, node string) (int, error) {
		if node == "hy2" {
			return 0, errors.New("UDP 超时")
		}
		return 382, nil
	}
	postStartSelectFn = func(_ *clash.Client, group, node string) error {
		if group != "proxy" || node != "reality" {
			t.Fatalf("意外的切换参数: group=%q node=%q", group, node)
		}
		selectCalls++
		return nil
	}

	app.runPostStartProtocolGuard(context.Background(), cli, "alpha", "hy2", gen, []string{"hy2", "reality"})

	if selectCalls != 1 {
		t.Fatalf("应精确执行 1 次自动切换，实际 %d 次", selectCalls)
	}
	st := app.ProxyStatusNow()
	if st.Node != "reality" || !strings.Contains(st.AutoNotice, "已自动切换至 VLESS-REALITY（382ms）") || st.AutoNoticeSeq == 0 {
		t.Fatalf("自动回退后运行状态/提示异常: node=%q notice=%q seq=%d", st.Node, st.AutoNotice, st.AutoNoticeSeq)
	}
	if got := app.readSettings().Protocols["alpha"]; got != "reality" {
		t.Fatalf("自动回退后应持久化新协议 reality，实际 %q", got)
	}
}

// TestPostStartProtocolGuardDoesNotOverrideManualUserSwitch 验证用户在探活期间手动切走协议后不被反向覆盖。
func TestPostStartProtocolGuardDoesNotOverrideManualUserSwitch(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()

	cli := clash.NewWithSecret(19090, "dummy-secret-test")
	proxyMu.Lock()
	apiCli = cli
	proxyProfile = "alpha"
	currentNode = "hy2"
	gen := protoSwitchGen
	proxyMu.Unlock()

	postStartGuardWait = 0
	selectCalled := false
	postStartDelayFn = func(_ context.Context, _ *clash.Client, node string) (int, error) {
		if node == "hy2" {
			// 模拟探活期间用户已手动切到了 reality
			proxyMu.Lock()
			currentNode = "reality"
			protoSwitchGen++
			proxyMu.Unlock()
			return 0, errors.New("timeout")
		}
		return 300, nil
	}
	postStartSelectFn = func(_ *clash.Client, _, _ string) error {
		selectCalled = true
		return nil
	}

	app.runPostStartProtocolGuard(context.Background(), cli, "alpha", "hy2", gen, []string{"hy2", "reality"})
	if selectCalled {
		t.Fatal("用户已手动切换协议时，探活守护不得再次覆盖切换")
	}
}

// TestPostStartProtocolGuardAbortsIfUserSwitchedDuringFallbackProbe 行为级回归 R5：
// 模拟在探测备用协议 reality（最长 5.5s）期间，用户手动切到 reality 又切回 hy2（代次递增）；
// 即使 currentNode 又回到 hy2，探活守护也必须因代次号变化而放弃自动覆盖！
func TestPostStartProtocolGuardAbortsIfUserSwitchedDuringFallbackProbe(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()

	cli := clash.NewWithSecret(19090, "dummy-secret-test")
	proxyMu.Lock()
	apiCli = cli
	proxyProfile = "alpha"
	currentNode = "hy2"
	gen := protoSwitchGen
	proxyMu.Unlock()

	postStartGuardWait = 0
	selectCalled := false
	postStartDelayFn = func(_ context.Context, _ *clash.Client, node string) (int, error) {
		if node == "hy2" {
			return 0, errors.New("timeout")
		}
		// 探测备用协议 reality 期间，用户手动来回切换使代次号递增（最终仍停在 hy2）
		proxyMu.Lock()
		protoSwitchGen += 2
		currentNode = "hy2"
		proxyMu.Unlock()
		return 350, nil
	}
	postStartSelectFn = func(_ *clash.Client, _, _ string) error {
		selectCalled = true
		return nil
	}

	app.runPostStartProtocolGuard(context.Background(), cli, "alpha", "hy2", gen, []string{"hy2", "reality"})
	if selectCalled {
		t.Fatal("R5 备用协议探测期间发生过用户手动切换（代次变更），不得再自动覆盖协议")
	}
}

// TestPostStartProtocolGuardSerializedWithManualSwitchDuringSelect 行为级回归 R5-残：
// 模拟自动回退正在执行 postStartSelectFn(cli, "proxy", "reality") 期间，用户并发调用 SwitchProxyNode("hy2")；
// 借助 protoSelectMu 串行化后，内核 selector、内存 currentNode 与持久化 settings.Protocols 必须三方完全一致，绝无状态失步。
func TestPostStartProtocolGuardSerializedWithManualSwitchDuringSelect(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	seedTestProfiles(t, app)

	cli := clash.NewWithSecret(19090, "dummy-secret-test")
	proxyMu.Lock()
	apiCli = cli
	proxyProfile = "alpha"
	currentNode = "hy2"
	activeNodes = []string{"hy2", "reality"}
	gen := protoSwitchGen
	proxyMu.Unlock()
	proxyCoreRunningLocked = func() bool { return true }

	postStartGuardWait = 0
	var (
		kernelMu     sync.Mutex
		kernelNode   = "hy2"
		selectOrder  []string
		inSelect     = make(chan struct{})
		releaseFirst = make(chan struct{})
		firstOnce    sync.Once
	)

	postStartDelayFn = func(_ context.Context, _ *clash.Client, node string) (int, error) {
		if node == "hy2" {
			return 0, errors.New("UDP 超时")
		}
		return 260, nil
	}
	postStartSelectFn = func(_ *clash.Client, _ string, node string) error {
		firstOnce.Do(func() {
			close(inSelect)
			<-releaseFirst
		})
		kernelMu.Lock()
		kernelNode = node
		selectOrder = append(selectOrder, node)
		kernelMu.Unlock()
		return nil
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		app.runPostStartProtocolGuard(context.Background(), cli, "alpha", "hy2", gen, []string{"hy2", "reality"})
	}()

	// 等待自动回退进入 postStartSelectFn 在途窗口，此时并发触发用户手动 SwitchProxyNode("hy2")
	<-inSelect
	manualDone := make(chan error, 1)
	go func() {
		_, err := app.SwitchProxyNode("hy2")
		manualDone <- err
	}()

	// 放行在途的首次 Select，验证 protoSelectMu 严格串行化两者的 Select 与落盘
	close(releaseFirst)
	wg.Wait()
	if err := <-manualDone; err != nil {
		t.Fatalf("并发 SwitchProxyNode(hy2) 失败: %v", err)
	}

	kernelMu.Lock()
	gotKernel := kernelNode
	gotOrder := append([]string(nil), selectOrder...)
	kernelMu.Unlock()

	st := app.ProxyStatusNow()
	saved := app.readSettings().Protocols["alpha"]
	if gotKernel != "hy2" || st.Node != "hy2" || saved != "hy2" {
		t.Fatalf("R5-残 并发 Select 后状态失步: kernel=%q currentNode=%q saved=%q order=%v",
			gotKernel, st.Node, saved, gotOrder)
	}
	if len(gotOrder) != 2 || gotOrder[0] != "reality" || gotOrder[1] != "hy2" {
		t.Fatalf("期望自动回退与手动切换严格串行 [reality hy2]，实际 %v", gotOrder)
	}
}

// TestUpdateSettingsConcurrentNoLostWrites 行为级回归 R7：
// 并发更新 RouteMode / LastProfile / CloseAction / Protocols，验证 settingsMu 串行化后零字段丢失。
func TestUpdateSettingsConcurrentNoLostWrites(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = app.saveProfileProtocol(fmt.Sprintf("node-%d", idx), "reality")
		}()
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = app.SetCloseAction(closeQuit)
	}()
	go func() {
		defer wg.Done()
		app.saveLastProfile("node-7")
	}()
	wg.Wait()

	got := app.readSettings()
	if got.CloseAction != closeQuit || got.LastProfile != "node-7" || len(got.Protocols) != 8 {
		t.Fatalf("R7 并发写设置出现字段丢失: close=%q last=%q protos=%d (%+v)",
			got.CloseAction, got.LastProfile, len(got.Protocols), got.Protocols)
	}
}

// TestPostStartProtocolGuardReportsNoticeWhenBothFail 验证双协议均超时时给出可见提示且不误切。
func TestPostStartProtocolGuardReportsNoticeWhenBothFail(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()

	cli := clash.NewWithSecret(19090, "dummy-secret-test")
	proxyMu.Lock()
	apiCli = cli
	proxyProfile = "alpha"
	currentNode = "hy2"
	gen := protoSwitchGen
	proxyMu.Unlock()

	postStartGuardWait = 0
	selectCalled := false
	postStartDelayFn = func(_ context.Context, _ *clash.Client, _ string) (int, error) {
		return 0, errors.New("timeout")
	}
	postStartSelectFn = func(_ *clash.Client, _, _ string) error {
		selectCalled = true
		return nil
	}

	app.runPostStartProtocolGuard(context.Background(), cli, "alpha", "hy2", gen, []string{"hy2", "reality"})
	if selectCalled {
		t.Fatal("双协议均不通时不应盲目切换")
	}
	if st := app.ProxyStatusNow(); !strings.Contains(st.AutoNotice, "探测超时") {
		t.Fatalf("双协议失败时应生成可见提示，实际 %q", st.AutoNotice)
	}
}

// TestProtocolSwitchFrontendAntiSnapBackGuards 验证前端下拉框防 1s 回弹、即选即切、停止态偏好保存与自动提示消费。
func TestProtocolSwitchFrontendAntiSnapBackGuards(t *testing.T) {
	read := func(rel string) string {
		b, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("读取 %s 失败: %v", rel, err)
		}
		return string(b)
	}
	proxyJS := read(filepath.Join("frontend", "dist", "proxy.js"))
	for _, want := range []string{
		"document.activeElement === el.nodeSel",
		"SetProfileProtocol",
		"SwitchProxyNode",
		"vpsladderProfileProtocols",
		"autoNoticeSeq",
		"el.nodeSel.addEventListener('change'",
	} {
		if !strings.Contains(proxyJS, want) {
			t.Errorf("proxy.js 缺少协议切换修复关键逻辑 %q", want)
		}
	}
	appJS := read(filepath.Join("frontend", "dist", "app.js"))
	if !strings.Contains(appJS, "window.vpsladderProfileProtocols") {
		t.Error("app.js 缺少 vpsladderProfileProtocols 导出")
	}
	html := read(filepath.Join("frontend", "dist", "index.html"))
	if strings.Contains(html, "proxySwitch") || strings.Contains(proxyJS, "proxySwitch") {
		t.Error("已改为下拉即选即切，不应再残留冗余的 proxySwitch 切换按钮")
	}
	// R8：TUN 确认文案与当前最多 2 轮（约 12 秒）实现保持一致，不再写死旧的“6 秒”
	if strings.Contains(proxyJS, "6 秒") {
		t.Error("R8 proxy.js 仍残留旧文案「6 秒」，应与 2 轮（约 12 秒）自检一致")
	}
	// R6：TUN 回退分支同样启动单次协议探活守卫
	proxyGo := read("proxy.go")
	fbIdx := strings.Index(proxyGo, "&tunFallbackError{")
	if fbIdx < 0 || !strings.Contains(proxyGo[fbIdx-200:fbIdx], "a.launchPostStartProtocolGuard()") {
		t.Error("R6 TUN 回退到普通模式分支同样应调用 a.launchPostStartProtocolGuard()")
	}
}
