package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vpsladder/internal/clash"
	"vpsladder/internal/core"
)

type fakeCoreHandle struct {
	mu          sync.Mutex
	running     bool
	startCalls  int
	stopCalls   int
	startErr    error
	ensureErr   error
	onStart     func()
	startedAt   time.Time
	lastConfig  []byte
	versionText string
}

func (f *fakeCoreHandle) Ensure() (string, error) {
	if f.ensureErr != nil {
		return "", f.ensureErr
	}
	return "fake-sing-box.exe", nil
}
func (f *fakeCoreHandle) RulePaths() (string, string) { return "", "" }
func (f *fakeCoreHandle) WriteConfig(body []byte) error {
	f.mu.Lock()
	f.lastConfig = append([]byte(nil), body...)
	f.mu.Unlock()
	return nil
}
func (f *fakeCoreHandle) Start() error {
	f.mu.Lock()
	f.startCalls++
	cb := f.onStart
	err := f.startErr
	if err == nil {
		f.running = true
		f.startedAt = time.Now()
	}
	f.mu.Unlock()
	if cb != nil {
		cb()
	}
	return err
}
func (f *fakeCoreHandle) Stop() error {
	f.mu.Lock()
	f.stopCalls++
	f.running = false
	f.mu.Unlock()
	return nil
}
func (f *fakeCoreHandle) Running() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.running
}
func (f *fakeCoreHandle) Version() string {
	if f.versionText != "" {
		return f.versionText
	}
	return "sing-box fake"
}
func (f *fakeCoreHandle) Uptime() time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.running || f.startedAt.IsZero() {
		return 0
	}
	return time.Since(f.startedAt)
}

// TestTunWatchdogRoundFallbackRecoversAndRetainsTun 验证 P1 主路径：
// 历史偏好为 hy2 + 开启 TUN + 第 1 轮国内直连通过、代理超时 -> 轮间热切 reality -> 第 2 轮通过：
// 1) 保留 TUN 不误回滚；2) 提交 currentNode=reality 并落盘偏好与提示；
// 3) R1 待恢复系统代理标记不被提前消费；4) 不再重复起启动后协议守卫。
func TestTunWatchdogRoundFallbackRecoversAndRetainsTun(t *testing.T) {
	resetProxyTestState(t)
	origAdmin := isAdminFn
	t.Cleanup(func() { isAdminFn = origAdmin })
	isAdminFn = func() bool { return true }

	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	seedTestProfiles(t, app)
	if err := app.updateSettings(func(s *settings) {
		s.TunMode = true
		s.RestoreSysProxyOnTunOff = true
		s.Protocols = map[string]string{"alpha": "hy2"}
	}); err != nil {
		t.Fatal(err)
	}

	tunSettleWait = 0
	tunRetryPause = 5 * time.Millisecond
	tunProtoSwitchSettle = 5 * time.Millisecond
	postStartGuardWait = 5 * time.Millisecond

	fakeCore := &fakeCoreHandle{}
	var selectedProto atomic.Value
	selectedProto.Store("hy2")
	var selectCalls []string
	var postGuardDelayCalls atomic.Int32
	var setSysCalls []bool

	proxyNewCoreMgrFn = func() (proxyCoreHandle, error) { return fakeCore, nil }
	proxyAPICurrentFn = func(_ *clash.Client, _ string) (string, error) {
		return selectedProto.Load().(string), nil
	}
	proxyStartSettleWait = 0
	proxyWaitAPIPollInterval = 5 * time.Millisecond
	proxySetSysFn = func(_ *App, enable bool) error {
		setSysCalls = append(setSysCalls, enable)
		return nil
	}
	postStartSelectFn = func(_ *clash.Client, _, node string) error {
		selectCalls = append(selectCalls, node)
		selectedProto.Store(node)
		return nil
	}
	postStartDelayFn = func(_ context.Context, _ *clash.Client, _ string) (int, error) {
		postGuardDelayCalls.Add(1)
		return 100, nil
	}

	rounds := 0
	tunRoundCheckFn = func(_ context.Context, _ string) tunRoundResult {
		rounds++
		if selectedProto.Load().(string) == "hy2" {
			return tunRoundResult{ProxyErr: errors.New("hy2 UDP 超时"), DirectErr: nil}
		}
		return tunRoundResult{ProxyErr: nil, DirectErr: nil}
	}

	st, err := app.StartProxy("alpha")
	if err != nil {
		t.Fatalf("轮间热切 reality 后应保留 TUN 不报错，实际 err=%v", err)
	}
	if st == nil || !st.Running || !st.TunMode || st.Node != "reality" {
		t.Fatalf("期望 Running=true TunMode=true Node=reality，实际 %+v", st)
	}
	if rounds != 2 {
		t.Fatalf("期望执行 2 轮探测，实际 %d", rounds)
	}
	if len(selectCalls) != 1 || selectCalls[0] != "reality" {
		t.Fatalf("期望轮间切换一次至 reality，实际 %v", selectCalls)
	}
	gotSet := app.readSettings()
	if gotSet.Protocols["alpha"] != "reality" {
		t.Fatalf("期望持久化偏好更新为 reality，实际 %q", gotSet.Protocols["alpha"])
	}
	if !gotSet.RestoreSysProxyOnTunOff || len(setSysCalls) != 0 {
		t.Fatalf("TUN 保留时不得消费 R1 待恢复标记或改动系统代理：flag=%v calls=%v", gotSet.RestoreSysProxyOnTunOff, setSysCalls)
	}
	if !strings.Contains(st.AutoNotice, "VLESS-REALITY") || !strings.Contains(st.AutoNotice, "TUN") {
		t.Fatalf("期望自动提示说明已切协议并保持 TUN，实际 %q", st.AutoNotice)
	}

	time.Sleep(40 * time.Millisecond)
	if postGuardDelayCalls.Load() != 0 {
		t.Fatalf("TUN 自检内已完成自动切换，不应再重复触发启动后协议守卫，实际调用 %d 次", postGuardDelayCalls.Load())
	}
	_, _ = app.StopProxy()
}

// TestTunWatchdogBothProtocolsFailDoesNotCommitPreference 验证 P1 事务回滚边界：
// 第 1 轮仅代理超时并尝试切 reality，但第 2 轮仍失败 -> 不提交失败偏好（保持原 hy2），正常回滚 TUN 并恢复 R1 系统代理。
func TestTunWatchdogBothProtocolsFailDoesNotCommitPreference(t *testing.T) {
	resetProxyTestState(t)
	origAdmin := isAdminFn
	t.Cleanup(func() { isAdminFn = origAdmin })
	isAdminFn = func() bool { return true }

	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	seedTestProfiles(t, app)
	if err := app.updateSettings(func(s *settings) {
		s.TunMode = true
		s.RestoreSysProxyOnTunOff = true
		s.Protocols = map[string]string{"alpha": "hy2"}
	}); err != nil {
		t.Fatal(err)
	}

	tunSettleWait = 0
	tunRetryPause = 5 * time.Millisecond
	tunProtoSwitchSettle = 5 * time.Millisecond
	postStartGuardWait = 10 * time.Second // 防止普通模式后置守卫在断言前改写偏好
	proxyStartSettleWait = 0
	proxyWaitAPIPollInterval = 5 * time.Millisecond

	proxyNewCoreMgrFn = func() (proxyCoreHandle, error) { return &fakeCoreHandle{}, nil }
	proxyAPICurrentFn = func(_ *clash.Client, _ string) (string, error) { return "hy2", nil }
	var setSysCalls []bool
	proxySetSysFn = func(_ *App, enable bool) error {
		setSysCalls = append(setSysCalls, enable)
		return nil
	}
	var selectCalls []string
	postStartSelectFn = func(_ *clash.Client, _, node string) error {
		selectCalls = append(selectCalls, node)
		return nil
	}
	tunRoundCheckFn = func(_ context.Context, _ string) tunRoundResult {
		return tunRoundResult{ProxyErr: errors.New("两协议均不通"), DirectErr: nil}
	}

	st, err := app.StartProxy("alpha")
	if err == nil || !isTunFallbackError(err) {
		t.Fatalf("两协议均失败应触发 TUN 回滚并返回 tunFallbackError，实际 err=%v", err)
	}
	if !strings.Contains(err.Error(), "已自动尝试切换备用协议仍不可达") {
		t.Fatalf("失败提示应如实说明已尝试备用协议，实际 %q", err.Error())
	}
	if st == nil || !st.Running || st.TunMode {
		t.Fatalf("回滚后应处于普通模式运行态，实际 %+v", st)
	}
	if len(selectCalls) != 1 || selectCalls[0] != "reality" {
		t.Fatalf("应仅在轮间尝试一次 reality，实际 %v", selectCalls)
	}
	gotSet := app.readSettings()
	if gotSet.Protocols["alpha"] != "hy2" {
		t.Fatalf("第 2 轮失败绝不可把失败协议提交到持久化偏好，期望 hy2，实际 %q", gotSet.Protocols["alpha"])
	}
	if gotSet.RestoreSysProxyOnTunOff || len(setSysCalls) != 1 || !setSysCalls[0] {
		t.Fatalf("回滚到普通模式后应按 R1 恢复系统代理并清零标记：flag=%v calls=%v", gotSet.RestoreSysProxyOnTunOff, setSysCalls)
	}
	_, _ = app.StopProxy()
}

// TestTunWatchdogDirectFailDoesNotSwitchProtocol 验证国内直连（direct）失败时不盲目切换代理协议。
func TestTunWatchdogDirectFailDoesNotSwitchProtocol(t *testing.T) {
	resetProxyTestState(t)
	origAdmin := isAdminFn
	t.Cleanup(func() { isAdminFn = origAdmin })
	isAdminFn = func() bool { return true }

	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	seedTestProfiles(t, app)
	_ = app.updateSettings(func(s *settings) {
		s.TunMode = true
		s.Protocols = map[string]string{"alpha": "hy2"}
	})

	tunSettleWait = 0
	tunRetryPause = 5 * time.Millisecond
	tunProtoSwitchSettle = 5 * time.Millisecond
	proxyStartSettleWait = 0
	proxyWaitAPIPollInterval = 5 * time.Millisecond
	postStartGuardWait = 10 * time.Second

	proxyNewCoreMgrFn = func() (proxyCoreHandle, error) { return &fakeCoreHandle{}, nil }
	proxyAPICurrentFn = func(_ *clash.Client, _ string) (string, error) { return "hy2", nil }
	selectCount := 0
	postStartSelectFn = func(_ *clash.Client, _, _ string) error {
		selectCount++
		return nil
	}
	tunRoundCheckFn = func(_ context.Context, _ string) tunRoundResult {
		return tunRoundResult{ProxyErr: nil, DirectErr: errors.New("direct i/o timeout")}
	}

	_, err := app.StartProxy("alpha")
	if err == nil || !strings.Contains(err.Error(), "国内直连出站") {
		t.Fatalf("direct 失败应直接回滚并报国内直连错误，实际 err=%v", err)
	}
	if selectCount != 0 {
		t.Fatalf("direct 失败时不应触发协议切换，实际切换 %d 次", selectCount)
	}
	_, _ = app.StopProxy()
}

// TestTunWatchdogEdgeCasesSingleProtocolSelectFailAndManualIntervention 验证单协议、切 selector 失败、用户手动介入三种边界。
func TestTunWatchdogEdgeCasesSingleProtocolSelectFailAndManualIntervention(t *testing.T) {
	t.Run("单协议节点不切换", func(t *testing.T) {
		resetProxyTestState(t)
		app := NewApp()
		cli := clash.NewWithSecret(19090, "test-secret")
		hooks := app.buildTunProtoFallbackHooks("only-hy2", "hy2", 1, cli, []string{"hy2"})
		if hooks != nil {
			t.Fatal("单协议节点不应构造轮间协议回退钩子")
		}
	})

	t.Run("selector切换失败不提交偏好", func(t *testing.T) {
		resetProxyTestState(t)
		home := t.TempDir()
		t.Setenv("VPSLADDER_HOME", home)
		app := NewApp()
		_ = app.updateSettings(func(s *settings) {
			s.Protocols = map[string]string{"alpha": "hy2"}
		})
		cli := clash.NewWithSecret(19090, "test-secret")
		proxyMu.Lock()
		proxyProfile = "alpha"
		currentNode = "hy2"
		apiCli = cli
		protoSwitchGen = 3
		activeNodes = []string{"hy2", "reality"}
		proxyMu.Unlock()

		postStartSelectFn = func(_ *clash.Client, _, _ string) error {
			return errors.New("selector unavailable")
		}
		hooks := app.buildTunProtoFallbackHooks("alpha", "hy2", 3, cli, []string{"hy2", "reality"})
		switched, attempted, err := runTunHealthCheckWithRetryCtx(
			context.Background(),
			core.RouteModeRule,
			2,
			5*time.Millisecond,
			func(_ context.Context, _ string) tunRoundResult {
				return tunRoundResult{ProxyErr: errors.New("timeout")}
			},
			hooks,
		)
		if err == nil || switched || attempted {
			t.Fatalf("selector 失败时不应标记已切换或提交：switched=%v attempted=%v err=%v", switched, attempted, err)
		}
		if app.readSettings().Protocols["alpha"] != "hy2" {
			t.Fatalf("偏好被误改写为 %q", app.readSettings().Protocols["alpha"])
		}
	})

	t.Run("探测期间用户手动介入切换后不覆盖用户选择", func(t *testing.T) {
		resetProxyTestState(t)
		home := t.TempDir()
		t.Setenv("VPSLADDER_HOME", home)
		app := NewApp()
		_ = app.updateSettings(func(s *settings) {
			s.Protocols = map[string]string{"alpha": "hy2"}
		})
		cli := clash.NewWithSecret(19090, "test-secret")
		proxyMu.Lock()
		proxyProfile = "alpha"
		currentNode = "hy2"
		apiCli = cli
		protoSwitchGen = 7
		activeNodes = []string{"hy2", "reality"}
		proxyMu.Unlock()
		proxyCoreRunningLocked = func() bool { return true }
		postStartSelectFn = func(_ *clash.Client, _, _ string) error { return nil }

		hooks := app.buildTunProtoFallbackHooks("alpha", "hy2", 7, cli, []string{"hy2", "reality"})
		round := 0
		switched, _, err := runTunHealthCheckWithRetryCtx(
			context.Background(),
			core.RouteModeRule,
			2,
			5*time.Millisecond,
			func(_ context.Context, _ string) tunRoundResult {
				round++
				if round == 1 {
					return tunRoundResult{ProxyErr: errors.New("hy2 timeout")}
				}
				// 模拟第 2 轮结束前用户手动切回 hy2（推进 protoSwitchGen）
				if _, swErr := app.SwitchProxyNode("hy2"); swErr != nil {
					t.Errorf("模拟用户手动切换失败: %v", swErr)
				}
				return tunRoundResult{}
			},
			hooks,
		)
		if err != nil {
			t.Fatalf("第 2 轮通过应返回 nil，实际 %v", err)
		}
		if switched {
			t.Fatal("用户手动介入推进代次后，自动回退不应提交或返回 protoSwitched=true")
		}
		proxyMu.Lock()
		gotNode := currentNode
		gotNotice := autoNotice
		proxyMu.Unlock()
		if gotNode != "hy2" || gotNotice != "" {
			t.Fatalf("应尊重用户手动选择 hy2 且不弹自动回退提示：node=%q notice=%q", gotNode, gotNotice)
		}
	})
}

// TestStartProxyCoreWaitAPIFailureStopsCoreAndDoesNotSwallowError 验证 P5/P2：
// clash_api 启动超时失败时必须停掉已拉起的内核、向上报错且不吞错、不发布半启动状态。
func TestStartProxyCoreWaitAPIFailureStopsCoreAndDoesNotSwallowError(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	seedTestProfiles(t, app)

	fakeCore := &fakeCoreHandle{}
	proxyNewCoreMgrFn = func() (proxyCoreHandle, error) { return fakeCore, nil }
	proxyWaitAPITimeout = 60 * time.Millisecond
	proxyWaitAPIPollInterval = 10 * time.Millisecond
	proxyStartSettleWait = 0
	proxyAPICurrentFn = func(_ *clash.Client, _ string) (string, error) {
		return "", errors.New("connection refused")
	}
	portAllocator = func(want int) int { return want + 11 }

	_, err := app.StartProxy("alpha")
	if err == nil || !strings.Contains(err.Error(), "clash_api 未就绪") {
		t.Fatalf("waitAPI 失败必须向上报错不得吞错，实际 err=%v", err)
	}
	fakeCore.mu.Lock()
	stopped := fakeCore.stopCalls
	stillRun := fakeCore.running
	fakeCore.mu.Unlock()
	if stopped == 0 || stillRun {
		t.Fatalf("waitAPI 失败必须立即停掉已启动内核：stopCalls=%d running=%v", stopped, stillRun)
	}
	proxyMu.Lock()
	gotMgr := coreMgr
	gotCli := apiCli
	gotProf := proxyProfile
	gotPort := mixedPort
	gotErr := proxyErr
	proxyMu.Unlock()
	if gotMgr != nil || gotCli != nil || gotProf != "" || gotPort != defaultMixedPort {
		t.Fatalf("waitAPI 失败不应发布半启动状态或端口：mgr=%v cli=%v prof=%q port=%d", gotMgr, gotCli, gotProf, gotPort)
	}
	if !strings.Contains(gotErr, "clash_api 未就绪") {
		t.Fatalf("proxyErr 不应被清零，实际 %q", gotErr)
	}
}

// TestStartProxyCoreUnlockedDoesNotBlockStatusAndHidesHalfStart 验证 P5 锁拆分：
// 启动耗时期间 ProxyStatusNow 不阻塞（<50ms）、SwitchProxyNode 看不到半启动态，就绪后原子提交。
func TestStartProxyCoreUnlockedDoesNotBlockStatusAndHidesHalfStart(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	seedTestProfiles(t, app)

	inWait := make(chan struct{})
	releaseAPI := make(chan struct{})
	var enteredOnce sync.Once

	fakeCore := &fakeCoreHandle{}
	proxyNewCoreMgrFn = func() (proxyCoreHandle, error) { return fakeCore, nil }
	proxyWaitAPITimeout = 2 * time.Second
	proxyWaitAPIPollInterval = 5 * time.Millisecond
	proxyStartSettleWait = 0
	postStartGuardWait = 10 * time.Second
	portAllocator = func(want int) int { return want + 7 }
	proxyAPICurrentFn = func(_ *clash.Client, _ string) (string, error) {
		enteredOnce.Do(func() { close(inWait) })
		select {
		case <-releaseAPI:
			return "reality", nil
		default:
			return "", errors.New("not ready")
		}
	}

	type startRes struct {
		st  *ProxyStatus
		err error
	}
	done := make(chan startRes, 1)
	go func() {
		st, err := app.StartProxy("alpha")
		done <- startRes{st: st, err: err}
	}()

	select {
	case <-inWait:
	case <-time.After(2 * time.Second):
		t.Fatal("等待进入 waitAPI 超时")
	}

	// 启动进行中：ProxyStatusNow 必须无阻塞快速返回，且外部看不到半启动态或提前变更的 mixedPort
	t0 := time.Now()
	midSt := app.ProxyStatusNow()
	elapsed := time.Since(t0)
	if elapsed > 100*time.Millisecond {
		t.Fatalf("启动期间 ProxyStatusNow 被阻塞过久：%v", elapsed)
	}
	if midSt.Running || midSt.MixedPort != defaultMixedPort {
		t.Fatalf("提交点前不应暴露运行态或新端口：running=%v port=%d", midSt.Running, midSt.MixedPort)
	}
	if _, swErr := app.SwitchProxyNode("hy2"); swErr == nil || !strings.Contains(swErr.Error(), "代理未启动") {
		t.Fatalf("提交点前 SwitchProxyNode 应看到未启动，实际 err=%v", swErr)
	}

	close(releaseAPI)
	res := <-done
	if res.err != nil || res.st == nil || !res.st.Running || res.st.MixedPort != defaultMixedPort+7 || res.st.Node != "reality" {
		t.Fatalf("就绪后应一次性原子提交运行态与端口：st=%+v err=%v", res.st, res.err)
	}
	_, _ = app.StopProxy()
}

// TestShutdownDuringTunWatchdogCancelsImmediatelyWithoutOrphanCore 验证 P5 退出竞态：
// TUN 自检阻塞期间用户触发退出（OnShutdown），立即取消自检、停核、释放 proxyOpMu 且不误改 TunMode 设置。
func TestShutdownDuringTunWatchdogCancelsImmediatelyWithoutOrphanCore(t *testing.T) {
	resetProxyTestState(t)
	origAdmin := isAdminFn
	t.Cleanup(func() { isAdminFn = origAdmin })
	isAdminFn = func() bool { return true }

	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	seedTestProfiles(t, app)
	if err := app.updateSettings(func(s *settings) {
		s.TunMode = true
		s.Protocols = map[string]string{"alpha": "hy2"}
	}); err != nil {
		t.Fatal(err)
	}

	tunSettleWait = 0
	tunRetryPause = 5 * time.Second
	proxyStartSettleWait = 0
	proxyWaitAPIPollInterval = 5 * time.Millisecond

	fakeCore := &fakeCoreHandle{}
	proxyNewCoreMgrFn = func() (proxyCoreHandle, error) { return fakeCore, nil }
	proxyAPICurrentFn = func(_ *clash.Client, _ string) (string, error) { return "hy2", nil }

	enteredProbe := make(chan struct{})
	tunRoundCheckFn = func(ctx context.Context, _ string) tunRoundResult {
		close(enteredProbe)
		<-ctx.Done()
		return tunRoundResult{ProxyErr: ctx.Err()}
	}

	startDone := make(chan error, 1)
	go func() {
		_, err := app.StartProxy("alpha")
		startDone <- err
	}()

	select {
	case <-enteredProbe:
	case <-time.After(2 * time.Second):
		t.Fatal("等待进入 TUN 探针超时")
	}

	t0 := time.Now()
	shutDone := make(chan struct{})
	go func() {
		app.shutdown(context.Background())
		close(shutDone)
	}()

	select {
	case <-shutDone:
	case <-time.After(2 * time.Second):
		t.Fatal("TUN 自检期间执行 shutdown 超时，可能被 proxyOpMu 长时间阻塞")
	}
	if time.Since(t0) > 1*time.Second {
		t.Fatalf("shutdown 响应过慢：%v", time.Since(t0))
	}
	select {
	case err := <-startDone:
		if !errors.Is(err, errAppQuitting) {
			t.Fatalf("退出取消应返回 errAppQuitting，实际 %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("StartProxy 未随退出取消快速返回")
	}

	fakeCore.mu.Lock()
	stillRun := fakeCore.running
	stopCalls := fakeCore.stopCalls
	startCalls := fakeCore.startCalls
	fakeCore.mu.Unlock()
	if stillRun || stopCalls == 0 || startCalls != 1 {
		t.Fatalf("退出取消应停掉内核且不再回滚重启：running=%v stopCalls=%d startCalls=%d", stillRun, stopCalls, startCalls)
	}
	if !app.readSettings().TunMode {
		t.Fatal("因退出取消的 TUN 自检不应把用户的 TunMode 设置回滚成 false")
	}
}

// TestSelfCheckCancelsSupersededRequest 验证 P4 后端取消：新一次 SelfCheck 发起时立即取消上一轮卡住的探测。
func TestSelfCheckCancelsSupersededRequest(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()

	var callNum atomic.Int32
	firstStarted := make(chan struct{})
	var firstOnce sync.Once
	var firstCanceled atomic.Bool

	selfCheckProbeFn = func(ctx context.Context, port int) PortCheck {
		if callNum.Load() == 1 {
			firstOnce.Do(func() { close(firstStarted) })
			<-ctx.Done()
			firstCanceled.Store(true)
			return PortCheck{Port: port}
		}
		return PortCheck{Port: port}
	}

	callNum.Store(1)
	firstDone := make(chan error, 1)
	go func() {
		_, err := app.SelfCheck()
		firstDone <- err
	}()

	select {
	case <-firstStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("首次 SelfCheck 未进入探测")
	}

	callNum.Store(2)
	res2, err2 := app.SelfCheck()
	if err2 != nil || res2 == nil {
		t.Fatalf("第二次 SelfCheck 应正常完成：res=%v err=%v", res2, err2)
	}
	select {
	case err1 := <-firstDone:
		if !errors.Is(err1, context.Canceled) {
			t.Fatalf("被取代的首次 SelfCheck 应返回 context.Canceled，实际 %v", err1)
		}
	case <-time.After(time.Second):
		t.Fatal("首次 SelfCheck 未被及时取消")
	}
	if !firstCanceled.Load() {
		t.Fatal("首次 SelfCheck 探测上下文未被取消")
	}
}
