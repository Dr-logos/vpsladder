package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vpsladder/internal/core"
	"vpsladder/internal/model"
)

func seedTestProfiles(t *testing.T, app *App) {
	t.Helper()
	svc, err := app.ensure()
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}
	profs := []model.Profile{
		{
			Connection: model.Connection{Name: "alpha", Host: "203.0.113.10", Port: 22, User: "root"},
			Plan: model.Plan{
				Name:       "alpha",
				Host:       "203.0.113.10",
				UseHy2:     true,
				UseReality: true,
				Hy2:        model.Hy2Config{Port: 443, Password: "pw-a"},
				Reality:    model.RealityConfig{Port: 8443, UUID: "11111111-1111-4111-8111-111111111111", PublicKey: "pub-a"},
			},
		},
		{
			Connection: model.Connection{Name: "beta", Host: "198.51.100.20", Port: 22, User: "root"},
			Plan: model.Plan{
				Name:   "beta",
				Host:   "198.51.100.20",
				UseHy2: true,
				Hy2:    model.Hy2Config{Port: 443, Password: "pw-b"},
			},
		},
		{
			Connection: model.Connection{Name: "empty", Host: "198.51.100.30", Port: 22, User: "root"},
			Plan:       model.Plan{Name: "empty", Host: "198.51.100.30"},
		},
	}
	for _, p := range profs {
		if err := svc.Store.Save(p); err != nil {
			t.Fatalf("save %s: %v", p.Connection.Name, err)
		}
	}
}

func resetProxyTestState(t *testing.T) {
	t.Helper()
	origStart := proxyStartCoreFn
	origStop := proxyStopCoreFn
	origSysOn := proxySysOnFn
	origSetSys := proxySetSysFn
	origSnap := proxySnapshotFn
	origCoreRunning := proxyCoreRunningLocked
	origWriteReg := proxyWriteRegFn
	origRelaunch := relaunchElevatedFn
	origTunCheck := tunHealthCheck
	origTunRound := tunRoundCheckFn
	origTunSettle := tunSettleWait
	origTunPause := tunRetryPause
	origTunProtoSettle := tunProtoSwitchSettle
	origTunState := latencyTunStateFn
	origLatRunner := latencyRunner
	origPSWait := postStartGuardWait
	origPSDelay := postStartDelayFn
	origPSSelect := postStartSelectFn
	origNewCoreMgr := proxyNewCoreMgrFn
	origAPICurrent := proxyAPICurrentFn
	origWaitAPITimeout := proxyWaitAPITimeout
	origWaitAPIPoll := proxyWaitAPIPollInterval
	origStartSettle := proxyStartSettleWait
	origSelfCheckProbe := selfCheckProbeFn

	proxyMu.Lock()
	origCoreMgr := coreMgr
	origAPICli := apiCli
	origProf := proxyProfile
	origLast := lastProfile
	origErr := proxyErr
	origUp, origDown := totalUp, totalDown
	origMixed, origAPI := mixedPort, apiPort
	origTun := activeTunMode
	origSavedProtos := savedProtocols
	origSavedLastProto := savedLastProtocol
	origNotice := autoNotice
	origNoticeSeq := autoNoticeSeq
	coreMgr = nil
	apiCli = nil
	proxyProfile = ""
	lastProfile = ""
	proxyErr = ""
	activeTunMode = false
	mixedPort = defaultMixedPort
	apiPort = defaultAPIPort
	savedProtocols = nil
	savedLastProtocol = ""
	autoNotice = ""
	autoNoticeSeq = 0
	proxyMu.Unlock()
	latencyProbeBusy.Store(false)

	t.Cleanup(func() {
		proxyStartCoreFn = origStart
		proxyStopCoreFn = origStop
		proxySysOnFn = origSysOn
		proxySetSysFn = origSetSys
		proxySnapshotFn = origSnap
		proxyCoreRunningLocked = origCoreRunning
		proxyWriteRegFn = origWriteReg
		relaunchElevatedFn = origRelaunch
		tunHealthCheck = origTunCheck
		tunRoundCheckFn = origTunRound
		tunSettleWait = origTunSettle
		tunRetryPause = origTunPause
		tunProtoSwitchSettle = origTunProtoSettle
		latencyTunStateFn = origTunState
		latencyRunner = origLatRunner
		postStartGuardWait = origPSWait
		postStartDelayFn = origPSDelay
		postStartSelectFn = origPSSelect
		proxyNewCoreMgrFn = origNewCoreMgr
		proxyAPICurrentFn = origAPICurrent
		proxyWaitAPITimeout = origWaitAPITimeout
		proxyWaitAPIPollInterval = origWaitAPIPoll
		proxyStartSettleWait = origStartSettle
		selfCheckProbeFn = origSelfCheckProbe
		latencyProbeBusy.Store(false)

		proxyMu.Lock()
		coreMgr = origCoreMgr
		apiCli = origAPICli
		proxyProfile = origProf
		lastProfile = origLast
		proxyErr = origErr
		totalUp, totalDown = origUp, origDown
		mixedPort, apiPort = origMixed, origAPI
		activeTunMode = origTun
		savedProtocols = origSavedProtos
		savedLastProtocol = origSavedLastProto
		autoNotice = origNotice
		autoNoticeSeq = origNoticeSeq
		proxyMu.Unlock()
	})
}

// TestProbeAllProfileLatenciesAggregationAndNoProxyMutation 验证：
// 全节点无代理测速结果聚合、部分失败不阻断全部、且绝不改动正式代理任何状态与 lastProfile。
func TestProbeAllProfileLatenciesAggregationAndNoProxyMutation(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	seedTestProfiles(t, app)
	app.saveLastProfile("beta")

	proxyMu.Lock()
	totalUp, totalDown = 1234, 5678
	mixedPort = 2080
	proxyMu.Unlock()

	startCalled := false
	proxyStartCoreFn = func(_ *App, _ string, _ bool) (*ProxyStatus, bool, string, error) {
		startCalled = true
		return nil, false, "", errors.New("不应启动正式代理")
	}
	latencyTunStateFn = func() (bool, bool, string) { return false, false, "" }
	latencyRunner = func(_ context.Context, profs []model.Profile) ([]core.ProbeResult, error) {
		if len(profs) != 3 {
			t.Fatalf("期望传入全部 3 个节点，实际 %d", len(profs))
		}
		return []core.ProbeResult{
			{Profile: "alpha", Protocol: "reality", DelayMS: -1, OK: false, Error: "超时"},
			{Profile: "alpha", Protocol: "hy2", DelayMS: 120, OK: true},
			{Profile: "beta", Protocol: "hy2", DelayMS: 245, OK: true},
			{Profile: "empty", Protocol: "", DelayMS: -1, OK: false, Error: "节点未启用任何协议"},
		}, nil
	}

	got, err := app.ProbeAllProfileLatencies()
	if err != nil {
		t.Fatalf("ProbeAllProfileLatencies: %v", err)
	}
	if startCalled {
		t.Fatal("全节点测速绝不应触发正式代理启动")
	}
	if got.TestedAt == "" || len(got.Values) != 4 {
		t.Fatalf("结果条数或时间异常: %+v", got)
	}
	// 验证排序：alpha(hy2, reality) -> beta(hy2) -> empty("")
	if got.Values[0].Profile != "alpha" || got.Values[0].Protocol != "hy2" || !got.Values[0].OK || got.Values[0].DelayMS != 120 {
		t.Fatalf("第 1 条结果异常: %+v", got.Values[0])
	}
	if got.Values[1].Profile != "alpha" || got.Values[1].Protocol != "reality" || got.Values[1].OK || got.Values[1].DelayMS != -1 {
		t.Fatalf("第 2 条超时结果异常: %+v", got.Values[1])
	}
	if got.Values[2].Profile != "beta" || got.Values[2].DelayMS != 245 || !got.Values[2].OK {
		t.Fatalf("第 3 条结果异常: %+v", got.Values[2])
	}
	if got.Values[3].Profile != "empty" || got.Values[3].Protocol != "" || got.Values[3].OK {
		t.Fatalf("第 4 条无协议节点结果异常: %+v", got.Values[3])
	}

	// 验证正式代理所有运行时状态与持久化 lastProfile 毫发无损
	proxyMu.Lock()
	defer proxyMu.Unlock()
	if coreMgr != nil || apiCli != nil || proxyProfile != "" || mixedPort != 2080 || totalUp != 1234 || totalDown != 5678 || activeTunMode {
		t.Fatalf("测速污染了正式代理状态: coreMgr=%v apiCli=%v prof=%q port=%d up=%d down=%d tun=%v",
			coreMgr, apiCli, proxyProfile, mixedPort, totalUp, totalDown, activeTunMode)
	}
	if gotLast := app.LastProfile(); gotLast != "beta" {
		t.Fatalf("测速不应改变 lastProfile，期望 beta 实际 %q", gotLast)
	}
}

// TestProbeAllProfileLatenciesSingleFlight 验证并发单飞保护：同一时刻第二次测速被立即拦截。
func TestProbeAllProfileLatenciesSingleFlight(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	seedTestProfiles(t, app)

	started := make(chan struct{})
	release := make(chan struct{})
	latencyTunStateFn = func() (bool, bool, string) { return false, false, "" }
	latencyRunner = func(_ context.Context, _ []model.Profile) ([]core.ProbeResult, error) {
		close(started)
		<-release
		return []core.ProbeResult{{Profile: "alpha", Protocol: "hy2", DelayMS: 100, OK: true}}, nil
	}

	var (
		wg    sync.WaitGroup
		res1  *AllLatencies
		err1  error
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		res1, err1 = app.ProbeAllProfileLatencies()
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("第一次测速未进入执行")
	}

	if _, err2 := app.ProbeAllProfileLatencies(); err2 == nil || !strings.Contains(err2.Error(), "正在测速") {
		t.Fatalf("并发第二次测速应返回正在测速错误，实际 err=%v", err2)
	}

	close(release)
	wg.Wait()
	if err1 != nil || res1 == nil || len(res1.Values) != 1 {
		t.Fatalf("第一次测速应正常完成: res=%+v err=%v", res1, err1)
	}
	if latencyProbeBusy.Load() {
		t.Fatal("测速结束后单飞锁未释放")
	}
}

// TestProbeLatenciesTunGuard 验证 TUN 模式开启时阻止全节点/跨节点直连测速且不篡改 TUN 设置。
func TestProbeLatenciesTunGuard(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	seedTestProfiles(t, app)
	_ = app.writeSettings(settings{TunMode: true, RouteMode: core.RouteModeRule})

	runnerCalled := false
	latencyTunStateFn = func() (bool, bool, string) { return true, true, "alpha" }
	latencyRunner = func(_ context.Context, _ []model.Profile) ([]core.ProbeResult, error) {
		runnerCalled = true
		return nil, nil
	}

	if _, err := app.ProbeAllProfileLatencies(); err == nil || !strings.Contains(err.Error(), "TUN 模式开启中") {
		t.Fatalf("TUN 开启时全节点测速应返回明确提示，实际 err=%v", err)
	}
	if _, err := app.ProbeProfileLatencies("beta"); err == nil || !strings.Contains(err.Error(), "TUN 模式开启中") {
		t.Fatalf("TUN 开启时测其它节点应返回明确提示，实际 err=%v", err)
	}
	if runnerCalled {
		t.Fatal("TUN 守卫命中后绝不应启动临时测速内核")
	}
	if !app.readSettings().TunMode {
		t.Fatal("TUN 守卫绝不应自动关闭用户的 TUN 设置")
	}
}

// TestProbeProfileLatenciesWorksWhenStopped 验证右侧「测延迟」在代理未启动时也可独立测单个节点。
func TestProbeProfileLatenciesWorksWhenStopped(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	seedTestProfiles(t, app)

	latencyTunStateFn = func() (bool, bool, string) { return false, false, "" }
	latencyRunner = func(_ context.Context, profs []model.Profile) ([]core.ProbeResult, error) {
		if len(profs) != 1 || profs[0].Connection.Name != "beta" {
			t.Fatalf("单节点测速应仅传入 beta，实际 %+v", profs)
		}
		return []core.ProbeResult{{Profile: "beta", Protocol: "hy2", DelayMS: 188, OK: true}}, nil
	}

	got, err := app.ProbeProfileLatencies("beta")
	if err != nil {
		t.Fatalf("ProbeProfileLatencies: %v", err)
	}
	if len(got.Values) != 1 || got.Values[0].DelayMS != 188 || !got.Values[0].OK {
		t.Fatalf("单节点测速结果异常: %+v", got)
	}
}

// TestF1SwitchProxyProfileTunFallbackDoesNotRollbackToPrev 行为级回归 F1：
// TUN 开启时切换到新节点 beta，TUN 自检失败但 watchdog 已以普通模式拉起 beta；
// SwitchProxyProfile 不得再错调回滚 alpha，且 lastProfile 与运行节点保持为 beta。
func TestF1SwitchProxyProfileTunFallbackDoesNotRollbackToPrev(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	app.saveLastProfile("alpha")

	running := true
	curProf := "alpha"
	curTun := true
	var startCalls []string

	proxySnapshotFn = func(_ *App) *ProxyStatus {
		return &ProxyStatus{Running: running, Profile: curProf, TunMode: curTun}
	}
	proxySysOnFn = func(_ *App) bool { return false }
	proxySetSysFn = func(_ *App, _ bool) error { return nil }
	proxyStopCoreFn = func(_ *App) (*ProxyStatus, error) {
		running = false
		curProf = ""
		return &ProxyStatus{Running: false}, nil
	}
	proxyStartCoreFn = func(_ *App, name string, allowTun bool) (*ProxyStatus, bool, string, error) {
		startCalls = append(startCalls, name+":"+map[bool]string{true: "tun", false: "plain"}[allowTun])
		running = true
		curProf = name
		curTun = allowTun
		return &ProxyStatus{Running: true, Profile: name, TunMode: allowTun}, allowTun, core.RouteModeRule, nil
	}
	tunHealthCheck = func(_ string) error {
		return errors.New("模拟 TUN 探针超时")
	}

	st, err := app.SwitchProxyProfile("beta")
	if err == nil || !strings.Contains(err.Error(), "已切换到 beta") || strings.Contains(err.Error(), "已自动回滚至 alpha") {
		t.Fatalf("F1 切换错误文案应明确告知已切至 beta 且 TUN 回退，实际 err=%v", err)
	}
	if !st.Running || st.Profile != "beta" || st.TunMode {
		t.Fatalf("F1 切换后实际运行状态应为 beta 非 TUN，实际 %+v", st)
	}
	if gotLast := app.LastProfile(); gotLast != "beta" {
		t.Fatalf("F1 lastProfile 应同步为实际运行的 beta，实际 %q", gotLast)
	}
	for _, c := range startCalls {
		if strings.HasPrefix(c, "alpha:") {
			t.Fatalf("F1 TUN 回退已成功拉起 beta，不应再回滚启动 alpha: calls=%v", startCalls)
		}
	}
}

// TestF3SwitchProxyProfileRestoresSystemProxyEvenWhenMixedPortDrifts 行为级回归 F3：
// 切换新节点失败且回滚也失败、且失败期间 mixedPort 从 2080 顺延到 2081 时，
// 仍必须调用 SetSystemProxy(false) 还原旧系统代理备份，避免残留失效端口。
func TestF3SwitchProxyProfileRestoresSystemProxyEvenWhenMixedPortDrifts(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()

	running := true
	curProf := "alpha"
	sysRestored := false

	proxySnapshotFn = func(_ *App) *ProxyStatus {
		return &ProxyStatus{Running: running, Profile: curProf, MixedPort: mixedPort}
	}
	proxySysOnFn = func(_ *App) bool { return true }
	proxySetSysFn = func(_ *App, enable bool) error {
		if !enable {
			sysRestored = true
		}
		return nil
	}
	proxyStopCoreFn = func(_ *App) (*ProxyStatus, error) {
		running = false
		curProf = ""
		return &ProxyStatus{Running: false}, nil
	}
	proxyStartCoreFn = func(_ *App, _ string, _ bool) (*ProxyStatus, bool, string, error) {
		// 模拟启动失败前端口已顺延为 2081
		proxyMu.Lock()
		mixedPort = 2081
		proxyMu.Unlock()
		return nil, false, core.RouteModeRule, errors.New("模拟新节点与回滚均启动失败")
	}

	_, err := app.SwitchProxyProfile("beta")
	if err == nil {
		t.Fatal("期望切换失败返回错误")
	}
	if !sysRestored {
		t.Fatal("F3 mixedPort 顺延后完全失败时必须直接调用 SetSystemProxy(false) 还原系统代理")
	}
}

// TestF2RestartActiveProfileAfterMutationReportsErrorAndRestoresSysProxy 行为级回归 F2：
// 覆盖部署/轮换后本地代理自动重启失败时，必须返回可见错误、写入 proxyErr 并还原系统代理。
func TestF2RestartActiveProfileAfterMutationReportsErrorAndRestoresSysProxy(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()

	running := true
	curProf := "alpha"
	sysRestored := false

	proxySnapshotFn = func(_ *App) *ProxyStatus {
		return &ProxyStatus{Running: running, Profile: curProf}
	}
	proxySysOnFn = func(_ *App) bool { return true }
	proxySetSysFn = func(_ *App, enable bool) error {
		if !enable {
			sysRestored = true
		}
		return nil
	}
	proxyStopCoreFn = func(_ *App) (*ProxyStatus, error) {
		running = false
		curProf = ""
		return &ProxyStatus{Running: false}, nil
	}
	proxyStartCoreFn = func(_ *App, _ string, _ bool) (*ProxyStatus, bool, string, error) {
		return nil, false, core.RouteModeRule, errors.New("模拟新凭据启动失败")
	}

	err := app.restartActiveProfileAfterMutation("alpha")
	if err == nil || !strings.Contains(err.Error(), "本地代理自动重启失败") {
		t.Fatalf("F2 应返回明确重启失败错误，实际 err=%v", err)
	}
	if !sysRestored {
		t.Fatal("F2 重启失败时应还原原系统代理")
	}
	if stErr := app.ProxyStatusNow().Error; !strings.Contains(stErr, "本地代理自动重启失败") {
		t.Fatalf("F2 应将失败原因写入可见 proxyErr，实际 %q", stErr)
	}
}

// TestF4StartProxyWhenAlreadyRunningDoesNotOverwriteLastProfile 行为级回归 F4：
// 核心已在运行 alpha 时若重复调用 StartProxy("beta")，不得将 lastProfile 误改为 beta。
func TestF4StartProxyWhenAlreadyRunningDoesNotOverwriteLastProfile(t *testing.T) {
	resetProxyTestState(t)
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	app.saveLastProfile("alpha")

	proxyStartCoreFn = func(_ *App, _ string, _ bool) (*ProxyStatus, bool, string, error) {
		// 模拟 startProxyCore 早退分支：返回当前已在运行的 alpha 快照
		return &ProxyStatus{Running: true, Profile: "alpha"}, false, core.RouteModeRule, nil
	}
	proxySnapshotFn = func(_ *App) *ProxyStatus {
		return &ProxyStatus{Running: true, Profile: "alpha"}
	}

	if _, err := app.StartProxy("beta"); err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	if got := app.LastProfile(); got != "alpha" {
		t.Fatalf("F4 核心已运行 alpha 时不应把 lastProfile 篡改为 %q", got)
	}
}

// TestNoProxyLatencyFrontendGuards 验证前端已切换到全节点无代理测速且不再调用 StartProxy。
func TestNoProxyLatencyFrontendGuards(t *testing.T) {
	read := func(rel string) string {
		b, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("读取 %s 失败: %v", rel, err)
		}
		return string(b)
	}

	html := read(filepath.Join("frontend", "dist", "index.html"))
	if !strings.Contains(html, "测全部节点延迟（无需启动本地代理）") {
		t.Error("index.html 顶部 ⏱ 按钮提示应为「测全部节点延迟（无需启动本地代理）」")
	}
	if strings.Contains(html, "测当前运行节点的协议延迟") {
		t.Error("index.html 不应残留旧提示「测当前运行节点的协议延迟」")
	}

	appJS := read(filepath.Join("frontend", "dist", "app.js"))
	if !strings.Contains(appJS, "ProbeAllProfileLatencies") {
		t.Error("app.js 应调用 ProbeAllProfileLatencies")
	}
	idx := strings.Index(appJS, "async function probeAllDelays()")
	if idx < 0 {
		t.Fatal("app.js 缺少 probeAllDelays")
	}
	block := appJS[idx : idx+900]
	if strings.Contains(block, "StartProxy(") {
		t.Error("app.js probeAllDelays 不应再自动启动正式代理 StartProxy")
	}
	if !strings.Contains(appJS, "surfaceLocalProxyWarnings") {
		t.Error("app.js 缺少 F2 本地代理重启警告提示")
	}

	proxyJS := read(filepath.Join("frontend", "dist", "proxy.js"))
	if !strings.Contains(proxyJS, "ProbeProfileLatencies") {
		t.Error("proxy.js 右侧测延迟按钮应改用 ProbeProfileLatencies 支持无代理测速")
	}
}
