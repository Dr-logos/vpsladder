//go:build windows

package main

import (
	"context"
	_ "embed"
	"fmt"
	"os"
	goruntime "runtime"
	"sync"
	"sync/atomic"
	"time"

	"fyne.io/systray"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
)

//go:embed assets/tray.ico
var trayIcon []byte

type trayItems struct {
	show      *systray.MenuItem
	status    *systray.MenuItem
	toggle    *systray.MenuItem
	sysProxy  *systray.MenuItem
	autostart *systray.MenuItem
	quit      *systray.MenuItem
}

// trayViewState 是托盘菜单与提示文本的不可变渲染快照，用于差量更新（H3）。
type trayViewState struct {
	statusTitle string
	toggleTitle string
	sysChecked  bool
	tooltip     string
}

var (
	tray trayItems

	trayShowBusy        atomic.Bool
	trayToggleBusy      atomic.Bool
	traySwitchProfBusy  atomic.Bool
	traySwitchProtoBusy atomic.Bool
	traySysProxyBusy    atomic.Bool
	trayTunBusy         atomic.Bool
	trayAutostartBusy   atomic.Bool
	trayRefreshBusy     atomic.Bool
	trayQuitting        atomic.Bool

	trayLoopHeartbeat atomic.Int64  // UnixNano，独立心跳看门狗检测托盘事件循环失活（G4）
	trayOSThreadID    atomic.Uint32 // 锁定后的 Win32 托盘消息泵 OS 线程 ID（G3 / G4）
	trayNativeReady   atomic.Bool   // systray onTrayReady 已就绪标志

	trayRefreshCh = make(chan struct{}, 1)

	trayCacheMu   sync.Mutex
	trayLastView  trayViewState
	trayHasCached bool

	trayCooldownMu       sync.Mutex
	trayLastToggleAt     time.Time
	trayLastSwitchProfAt time.Time
	trayLastSwitchProtoAt time.Time
	trayLastSysProxyAt   time.Time
	trayLastTunAt        time.Time
	trayLastAutostartAt  time.Time

	trayQuitMu            sync.Mutex
	trayShutdownEnteredCh chan struct{}
	trayShutdownDoneCh    chan struct{}

	// 以下钩子仅用于单元测试模拟主线程阻塞退出、原生消息泵失活与自定义右键面板回退。
	trayQuitRuntimeFn        = func(ctx context.Context) { runtime.Quit(ctx) }
	trayQuitSystrayFn        = func() { systray.Quit() }
	trayQuitExitFn           = os.Exit
	trayQuitTimeout          = 4 * time.Second
	trayShutdownGrace        = 8 * time.Second
	trayForceStopWait        = 1500 * time.Millisecond
	probeNativeTrayPumpFn    = defaultProbeNativeTrayPump
	trayMenuOpenFn           = defaultTrayMenuOpen
	trayNativeProbeTimeout   = 3 * time.Second
	trayMenuOpenGrace        = 10 * time.Second
	traySetSecondaryTappedFn = systray.SetOnSecondaryTapped
	startTrayPopupFn         = func(a *App) error { return trayPopup.Start(a) }
	toggleTrayPopupFn        = func(a *App) bool { return trayPopup.Toggle(a) }
	closeTrayPopupFn         = func() { trayPopup.Close() }
	forceNativeTrayMenuFn    = forceNativeTrayMenuFlag
	trayEmitEventFn          = func(ctx context.Context, name string, data ...any) { runtime.EventsEmit(ctx, name, data...) }
	trayShowWindowFn         = func(ctx context.Context) {
		runtime.WindowUnminimise(ctx)
		runtime.WindowShow(ctx)
	}
)

// startTray 在锁定 OS 线程的独立 goroutine 里运行 Win32 托盘消息泵（H1）：
// Win32 CreateWindowExW / GetMessageW 与创建线程强绑定，缺少 LockOSThread 会导致
// Go 调度器迁移 goroutine 后托盘左右键永久失灵。
func (a *App) startTray() {
	go func() {
		goruntime.LockOSThread()
		defer goruntime.UnlockOSThread()
		trayOSThreadID.Store(windows.GetCurrentThreadId())
		defer func() {
			trayNativeReady.Store(false)
			trayOSThreadID.Store(0)
		}()
		defer func() {
			if r := recover(); r != nil {
				aiEvent("error", "tray_panic", map[string]any{"panic": fmt.Sprint(r)})
			}
		}()
		systray.Run(a.onTrayReady, func() {})
	}()
}

func (a *App) onTrayReady() {
	systray.SetIcon(trayIcon)
	systray.SetTitle("vpsladder")
	systray.SetTooltip("vpsladder · 未连接")
	// 左键单击托盘图标直接异步唤起主窗口（绝不阻塞 wndProc）
	systray.SetOnTapped(func() {
		a.trayShowWindowAsync()
	})

	// 原生菜单项始终注册：默认右键由自定义深色 Win32 面板接管，若面板创建失败或启用回退选项则自动切回原生菜单
	tray.show = systray.AddMenuItem("显示窗口", "打开主界面")
	tray.status = systray.AddMenuItem("未连接", "")
	tray.status.Disable()
	systray.AddSeparator()
	tray.toggle = systray.AddMenuItem("启动代理", "")
	tray.sysProxy = systray.AddMenuItemCheckbox("系统代理", "接管 Windows 系统代理", false)
	tray.autostart = systray.AddMenuItemCheckbox("开机自启", "登录后自动在托盘运行", autostartEnabled())
	systray.AddSeparator()
	tray.quit = systray.AddMenuItem("退出", "退出并停止代理")

	a.setupTraySecondaryAction()

	trayCacheMu.Lock()
	trayLastView = trayViewState{
		statusTitle: "未连接",
		toggleTitle: "启动代理",
		sysChecked:  false,
		tooltip:     "vpsladder · 未连接",
	}
	trayHasCached = true
	trayCacheMu.Unlock()

	trayNativeReady.Store(true)
	trayLoopHeartbeat.Store(time.Now().UnixNano())
	go a.trayLoop()
	go a.runTrayHeartbeatMonitor(context.Background(), 10*time.Second, 25*time.Second)
}

// setupTraySecondaryAction 绑定托盘右键自定义深色面板；若配置/参数要求原生菜单或窗口初始化失败，自动回退原生菜单。
func (a *App) setupTraySecondaryAction() bool {
	if forceNativeTrayMenuFn() || a.readSettings().NativeTrayMenu {
		traySetSecondaryTappedFn(nil)
		return false
	}
	if err := startTrayPopupFn(a); err != nil {
		aiEvent("warn", "tray_popup_fallback_native", map[string]any{"error": err.Error()})
		traySetSecondaryTappedFn(nil)
		return false
	}
	traySetSecondaryTappedFn(func() {
		a.trayTogglePopupAsync()
	})
	return true
}

func (a *App) trayTogglePopupAsync() {
	if !toggleTrayPopupFn(a) {
		aiEvent("warn", "tray_popup_runtime_fallback_native", nil)
		traySetSecondaryTappedFn(nil)
	}
}

func (a *App) snapshotTrayPopupView() trayPopupView {
	st := a.ProxyStatusNow()
	var (
		profileNames []string
		availProtos  []string
		targetProto  string
	)
	targetProf := ""
	if st != nil {
		if st.Running && st.Profile != "" {
			targetProf = st.Profile
		} else if st.LastProfile != "" {
			targetProf = st.LastProfile
		}
	}
	if svc, err := a.ensure(); err == nil {
		if list, err := svc.List(); err == nil {
			profileNames = make([]string, 0, len(list))
			for _, p := range list {
				profileNames = append(profileNames, p.Connection.Name)
			}
			if targetProf == "" && len(profileNames) > 0 {
				targetProf = profileNames[0]
			}
			set := a.readSettings()
			for _, p := range list {
				if p.Connection.Name != targetProf {
					continue
				}
				if p.Plan.UseReality {
					availProtos = append(availProtos, "reality")
				}
				if p.Plan.UseHy2 {
					availProtos = append(availProtos, "hy2")
				}
				if st != nil && st.Running && st.Node != "" {
					targetProto = st.Node
				} else {
					targetProto = preferredProtocolForPlan(p.Plan, targetProf, set.Protocols, set.LastProtocol)
				}
				break
			}
		}
	}
	if len(availProtos) == 0 && st != nil && st.Running && len(st.Nodes) > 0 {
		availProtos = append([]string(nil), st.Nodes...)
		targetProto = st.Node
	}
	tunPending := (st != nil && st.TunPending) || (a.TunMode() && !isAdminFn())
	return buildTrayPopupView(st, autostartEnabled(), targetProf, profileNames, availProtos, targetProto, tunPending)
}

func (a *App) trayTriggerSwitchProfile() {
	now := time.Now()
	trayCooldownMu.Lock()
	if !trayCooldownAllow(trayLastSwitchProfAt, now, trayActionCooldown) {
		trayCooldownMu.Unlock()
		return
	}
	trayLastSwitchProfAt = now
	trayCooldownMu.Unlock()
	a.traySwitchProfileAsync()
}

func (a *App) trayTriggerSwitchProto() {
	now := time.Now()
	trayCooldownMu.Lock()
	if !trayCooldownAllow(trayLastSwitchProtoAt, now, trayActionCooldown) {
		trayCooldownMu.Unlock()
		return
	}
	trayLastSwitchProtoAt = now
	trayCooldownMu.Unlock()
	a.traySwitchProtoAsync()
}

func (a *App) trayTriggerToggleTun() {
	now := time.Now()
	trayCooldownMu.Lock()
	if !trayCooldownAllow(trayLastTunAt, now, trayActionCooldown) {
		trayCooldownMu.Unlock()
		return
	}
	trayLastTunAt = now
	trayCooldownMu.Unlock()
	a.trayToggleTunAsync()
}

func (a *App) traySwitchProfileAsync() {
	if !traySwitchProfBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer traySwitchProfBusy.Store(false)
		a.traySwitchProfile()
		requestTrayRefresh()
	}()
}

func (a *App) traySwitchProtoAsync() {
	if !traySwitchProtoBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer traySwitchProtoBusy.Store(false)
		a.traySwitchProto()
		requestTrayRefresh()
	}()
}

func (a *App) trayToggleTunAsync() {
	if !trayTunBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer trayTunBusy.Store(false)
		a.trayToggleTun()
		requestTrayRefresh()
	}()
}

func (a *App) traySwitchProfile() {
	svc, err := a.ensure()
	if err != nil {
		return
	}
	list, err := svc.List()
	if err != nil || len(list) < 2 {
		return
	}
	names := make([]string, 0, len(list))
	for _, p := range list {
		names = append(names, p.Connection.Name)
	}
	st := a.ProxyStatusNow()
	cur := ""
	running := false
	if st != nil {
		running = st.Running
		if running && st.Profile != "" {
			cur = st.Profile
		} else if st.LastProfile != "" {
			cur = st.LastProfile
		}
	}
	nextName := nextProfileInCycle(names, cur)
	if nextName == "" {
		return
	}
	if running {
		_, _ = a.SwitchProxyProfile(nextName)
		return
	}
	a.saveLastProfile(nextName)
	if ctx := a.getContext(); ctx != nil {
		trayEmitEventFn(ctx, "tray:profile-selected", nextName)
	}
}

func (a *App) traySwitchProto() {
	st := a.ProxyStatusNow()
	if st != nil && st.Running {
		other := nextProtocolForTray(st.Nodes, st.Node)
		if other == "" {
			return
		}
		_, _ = a.SwitchProxyNode(other)
		return
	}
	target := a.resolvePreferredProfile()
	if target == "" {
		return
	}
	svc, err := a.ensure()
	if err != nil {
		return
	}
	p, err := svc.Get(target)
	if err != nil {
		return
	}
	var avail []string
	if p.Plan.UseReality {
		avail = append(avail, "reality")
	}
	if p.Plan.UseHy2 {
		avail = append(avail, "hy2")
	}
	set := a.readSettings()
	cur := preferredProtocolForPlan(p.Plan, target, set.Protocols, set.LastProtocol)
	other := nextProtocolForTray(avail, cur)
	if other == "" {
		return
	}
	_, _ = a.SetProfileProtocol(target, other)
}

func (a *App) trayToggleTun() {
	st := a.ProxyStatusNow()
	tunActive := st != nil && st.TunMode
	tunPending := (st != nil && st.TunPending) || (a.TunMode() && !isAdminFn())
	// R1：以运行态 TunMode 与 TunPending 为准；当持久化 TunMode=true 但当前非管理员（待提权）时，
	// 点击应引导提权开启而不是静默把 settings.TunMode 清掉。
	want := !tunActive || tunPending
	if want {
		// 待提权、前三次风险确认未完成或非管理员需要 UAC 提权时，唤起主窗口走完整弹窗确认/提权流程
		if tunPending || a.TunNoticeCount() < maxTunNoticeCount || !isAdminFn() {
			a.trayShowWindowAsync()
			if ctx := a.getContext(); ctx != nil {
				trayEmitEventFn(ctx, "tray:request-tun-on")
			}
			return
		}
	}
	_, _ = a.SetTunMode(want)
}

func (a *App) trayTriggerToggleProxy() {
	now := time.Now()
	trayCooldownMu.Lock()
	if !trayCooldownAllow(trayLastToggleAt, now, trayActionCooldown) {
		trayCooldownMu.Unlock()
		return
	}
	trayLastToggleAt = now
	trayCooldownMu.Unlock()
	a.trayToggleProxyAsync()
}

func (a *App) trayTriggerToggleSysProxy() {
	now := time.Now()
	trayCooldownMu.Lock()
	if !trayCooldownAllow(trayLastSysProxyAt, now, trayActionCooldown) {
		trayCooldownMu.Unlock()
		return
	}
	trayLastSysProxyAt = now
	trayCooldownMu.Unlock()
	a.trayToggleSysProxyAsync()
}

func (a *App) trayTriggerToggleAutostart() {
	now := time.Now()
	trayCooldownMu.Lock()
	if !trayCooldownAllow(trayLastAutostartAt, now, trayActionCooldown) {
		trayCooldownMu.Unlock()
		return
	}
	trayLastAutostartAt = now
	trayCooldownMu.Unlock()
	a.trayToggleAutostartAsync()
}

const (
	trayActionCooldown  = 1500 * time.Millisecond
	trayRefreshInterval = 3 * time.Second
)

func trayCooldownAllow(last, now time.Time, cooldown time.Duration) bool {
	return last.IsZero() || now.Sub(last) >= cooldown
}

func requestTrayRefresh() {
	select {
	case trayRefreshCh <- struct{}{}:
	default:
	}
}

// trayLoop 仅做纯非阻塞事件分发（H2/G2）：所有菜单回调与定时刷新均派发到独立单飞 goroutine，
// 绝不在此 goroutine 内等待 proxyMu、proxyOpMu、注册表或 Wails 主线程。
func (a *App) trayLoop() {
	ticker := time.NewTicker(trayRefreshInterval)
	defer ticker.Stop()
	for {
		trayLoopHeartbeat.Store(time.Now().UnixNano())
		select {
		case <-tray.show.ClickedCh:
			a.trayShowWindowAsync()
		case <-tray.toggle.ClickedCh:
			a.trayTriggerToggleProxy()
		case <-tray.sysProxy.ClickedCh:
			a.trayTriggerToggleSysProxy()
		case <-tray.autostart.ClickedCh:
			a.trayTriggerToggleAutostart()
		case <-tray.quit.ClickedCh:
			a.trayQuitAsync()
			return
		case <-trayRefreshCh:
			a.trayRefreshAsync()
		case <-ticker.C:
			a.trayRefreshAsync()
		}
	}
}

// runTrayHeartbeatMonitor 独立监测 trayLoop 心跳与 Win32 原生 systray 消息泵活性（G4 / O2 / I2）：
// 即使未点击菜单，若 Go 分发循环停滞或 Win32 托盘窗口（SystrayClass）对 WM_NULL 无响应，均自动留栈诊断；
// 右键菜单正常展开宽限期（trayMenuOpenGrace）内跳过探活避免误报，超过宽限期仍恢复探活以捕获菜单态卡死。
func (a *App) runTrayHeartbeatMonitor(ctx context.Context, checkInterval, stallThreshold time.Duration) {
	t := time.NewTicker(checkInterval)
	defer t.Stop()
	var menuOpenSince time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if trayQuitting.Load() {
			return
		}
		if last := trayLoopHeartbeat.Load(); last != 0 && time.Since(time.Unix(0, last)) > stallThreshold {
			writeHangStackDump("tray_loop_heartbeat_stalled")
		}
		if trayQuitting.Load() || ctx.Err() != nil {
			return
		}
		// O2 / I2：菜单短暂展开期间跳过原生 WM_NULL 探活防误报；若菜单持续展开超过宽限期仍执行探活，避免掩盖菜单态卡死。
		if trayMenuOpenFn() {
			if menuOpenSince.IsZero() {
				menuOpenSince = time.Now()
			}
			if time.Since(menuOpenSince) < trayMenuOpenGrace {
				continue
			}
		} else {
			menuOpenSince = time.Time{}
		}
		if err := probeNativeTrayPumpFn(trayNativeProbeTimeout); err != nil {
			if trayQuitting.Load() || ctx.Err() != nil {
				return
			}
			aiEvent("warn", "tray_native_pump_unresponsive", map[string]any{"error": err.Error()})
			writeHangStackDump("tray_native_pump_unresponsive")
		}
	}
}

func (a *App) trayShowWindowAsync() {
	ctx := a.getContext()
	if ctx == nil || !trayShowBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer trayShowBusy.Store(false)
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() { _ = recover() }()
			trayShowWindowFn(ctx)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			writeHangStackDump("tray_show_window_timeout")
		}
	}()
}

func (a *App) trayToggleProxyAsync() {
	if !trayToggleBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer trayToggleBusy.Store(false)
		defer requestTrayRefresh()
		a.trayToggleProxy()
	}()
}

func (a *App) trayToggleSysProxyAsync() {
	if !traySysProxyBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer traySysProxyBusy.Store(false)
		defer requestTrayRefresh()
		a.trayToggleSysProxy()
	}()
}

func (a *App) trayToggleAutostartAsync() {
	if !trayAutostartBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer trayAutostartBusy.Store(false)
		a.trayToggleAutostart()
	}()
}

func (a *App) trayRefreshAsync() {
	if !trayRefreshBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer trayRefreshBusy.Store(false)
		a.trayRefresh()
	}()
}

func beginTrayQuitWatchdog() (enteredCh, doneCh chan struct{}) {
	trayQuitMu.Lock()
	defer trayQuitMu.Unlock()
	enteredCh = make(chan struct{})
	doneCh = make(chan struct{})
	trayShutdownEnteredCh = enteredCh
	trayShutdownDoneCh = doneCh
	return enteredCh, doneCh
}

func notifyTrayShutdownEntered() {
	trayQuitMu.Lock()
	ch := trayShutdownEnteredCh
	trayShutdownEnteredCh = nil
	trayQuitMu.Unlock()
	if ch != nil {
		close(ch)
	}
}

func notifyTrayShutdownCompleted() {
	trayQuitMu.Lock()
	entered := trayShutdownEnteredCh
	trayShutdownEnteredCh = nil
	done := trayShutdownDoneCh
	trayShutdownDoneCh = nil
	trayQuitMu.Unlock()
	if entered != nil {
		close(entered)
	}
	if done != nil {
		close(done)
	}
}

// trayQuitAsync 安全退出（G1 / I3）：先启动两阶段独立看门狗再异步调用 runtime.Quit：
// 1) 若主线程/WebView2 卡死导致 trayQuitTimeout 内未进入 OnShutdown，自动留栈、带超时清理并强制退出；
// 2) 若正常进入 OnShutdown，自动切换为更充裕的 trayShutdownGrace，正常清理完成即取消看门狗不误强退；
// 3) 仅当 OnShutdown 自身死锁超过 trayShutdownGrace 时才触发兜底强退。
func (a *App) trayQuitAsync() {
	if !trayQuitting.CompareAndSwap(false, true) {
		return
	}
	a.quitting.Store(true)
	a.cancelLifecycle()
	enteredCh, doneCh := beginTrayQuitWatchdog()

	// 1. 先起独立计时看门狗，从点击退出的瞬间开始计时（不依赖 runtime.Quit 是否返回）
	go func() {
		trigger := ""
		timer := time.NewTimer(trayQuitTimeout)
		defer timer.Stop()
		select {
		case <-doneCh:
			return
		case <-enteredCh:
			// 已确认主线程活跃并进入 OnShutdown，给予正常停内核/还原系统代理的宽限期，完成后直接取消看门狗
			graceTimer := time.NewTimer(trayShutdownGrace)
			defer graceTimer.Stop()
			select {
			case <-doneCh:
				return
			case <-graceTimer.C:
				trigger = "tray_quit_shutdown_timeout"
			}
		case <-timer.C:
			trigger = "tray_quit_timeout"
		}
		writeHangStackDump(trigger)
		cleanDone := make(chan struct{})
		go func() {
			defer close(cleanDone)
			a.restoreSystemProxyIfOwned()
			_, _ = a.StopProxy()
		}()
		select {
		case <-cleanDone:
		case <-time.After(trayForceStopWait):
		}
		trayQuitExitFn(0)
	}()

	// 2. 异步通知 Wails 主循环退出（即使主线程卡死也不阻塞本函数）
	if ctx := a.getContext(); ctx != nil {
		go func() {
			defer func() { _ = recover() }()
			trayQuitRuntimeFn(ctx)
		}()
	}

	// 3. 立即关闭自定义托盘弹出面板并退出 systray 消息泵
	closeTrayPopupFn()
	trayQuitSystrayFn()
}

func (a *App) trayToggleProxy() {
	st := a.ProxyStatusNow()
	if st != nil && st.Running {
		a.Disconnect()
		return
	}
	name := a.resolvePreferredProfile()
	if name == "" {
		return
	}
	_, _ = a.StartProxy(name)
}

func (a *App) trayToggleSysProxy() {
	st := a.ProxyStatusNow()
	if st == nil || !st.Running {
		trayCacheMu.Lock()
		changed := !trayHasCached || trayLastView.sysChecked
		trayLastView.sysChecked = false
		trayCacheMu.Unlock()
		if changed && tray.sysProxy != nil {
			tray.sysProxy.Uncheck()
		}
		return
	}
	_ = a.SetSystemProxy(!st.SysProxy)
}

func buildTrayViewState(st *ProxyStatus) trayViewState {
	if st == nil || !st.Running {
		tip := "vpsladder · 未连接"
		if st != nil && st.Error != "" {
			tip = "vpsladder · 连接异常"
		}
		return trayViewState{
			statusTitle: "未连接",
			toggleTitle: "启动代理",
			sysChecked:  false,
			tooltip:     tip,
		}
	}
	title := fmt.Sprintf("↓ %s/s  ↑ %s/s", humanBytes(st.Down), humanBytes(st.Up))
	modeLabel := "智能分流"
	if st.RouteMode == "global" {
		modeLabel = "全局"
	}
	if st.TunMode {
		modeLabel += " · TUN"
	}
	label := st.Node
	if st.Profile != "" {
		label = fmt.Sprintf("%s (%s)", st.Profile, st.Node)
	}
	return trayViewState{
		statusTitle: title,
		toggleTitle: "停止代理",
		sysChecked:  st.SysProxy,
		tooltip:     fmt.Sprintf("vpsladder · %s\n%s · %s", title, label, modeLabel),
	}
}

// trayRefresh 仅在菜单未展开且文案、勾选或提示发生实际变化时才调用 Win32 systray 更新接口，
// 显著降低跨线程更新菜单句柄的频率与竞争风险（H3 / G3）。
func (a *App) trayRefresh() {
	defer func() { _ = recover() }()
	if tray.status == nil {
		return
	}
	if trayMenuOpenFn() {
		return
	}
	start := time.Now()
	st := a.ProxyStatusNow()
	next := buildTrayViewState(st)

	trayCacheMu.Lock()
	prev := trayLastView
	had := trayHasCached
	trayLastView = next
	trayHasCached = true
	trayCacheMu.Unlock()

	if !had || prev.statusTitle != next.statusTitle {
		tray.status.SetTitle(next.statusTitle)
	}
	if !had || prev.toggleTitle != next.toggleTitle {
		tray.toggle.SetTitle(next.toggleTitle)
	}
	if !had || prev.sysChecked != next.sysChecked {
		if next.sysChecked {
			tray.sysProxy.Check()
		} else {
			tray.sysProxy.Uncheck()
		}
	}
	if !had || prev.tooltip != next.tooltip {
		systray.SetTooltip(next.tooltip)
	}
	if trayPopup.isVisible() {
		trayPopup.RefreshView(a.snapshotTrayPopupView())
	}
	logSlowOp("tray_refresh", start, time.Second, nil)
}

func humanBytes(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	case n < 1024*1024*1024:
		return fmt.Sprintf("%.2f MB", float64(n)/1048576)
	default:
		return fmt.Sprintf("%.2f GB", float64(n)/1073741824)
	}
}

func (a *App) trayToggleAutostart() {
	want := !autostartEnabled()
	if err := setAutostart(want); err != nil {
		return
	}
	if tray.autostart != nil {
		if want {
			tray.autostart.Check()
		} else {
			tray.autostart.Uncheck()
		}
	}
}
