package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"vpsladder/internal/clash"
	"vpsladder/internal/core"
	"vpsladder/internal/creds"
)

// proxyCoreHandle 抽象本地内核管理器最小生命周期，方便无锁启动、waitAPI 失败清理与退出取消的确定性单测。
type proxyCoreHandle interface {
	Ensure() (string, error)
	RulePaths() (geosite, geoip string)
	WriteConfig(body []byte) error
	Start() error
	Stop() error
	Running() bool
	Version() string
	Uptime() time.Duration
}

var errAppQuitting = errors.New("程序正在退出，已取消代理启动")

// ---- 本地代理运行时状态 ----
var (
	proxyOpMu     sync.Mutex // 串行化启停/切换/模式重启等长生命周期操作，防并发竞态（UX-09）；锁序：proxyOpMu -> protoSelectMu -> proxyMu -> settingsMu
	protoSelectMu sync.Mutex // R5：串行化 clash_api Select 与协议状态/偏好落盘，杜绝手动切换与自动回退竞态
	proxyMu       sync.Mutex
	coreMgr       proxyCoreHandle
	apiCli        *clash.Client
	proxyProfile string
	lastProfile  string
	proxyErr     string

	curUp, curDown     int64
	totalUp, totalDown int64
	connCount          int
	currentNode        string
	downSamples        []int64

	stopTraffic context.CancelFunc

	connList []ConnItem

	activeRouteMode   = core.RouteModeRule
	activeTunMode     = false
	activeTunPending  = false
	activeNodes       []string
	savedProtocols    map[string]string
	savedLastProtocol string
	autoNotice        string
	autoNoticeSeq     int
	protoSwitchGen    uint64 // R5：单调递增协议代次号，彻底消除自动回退与用户手动切换间的窄竞态
	trafficCtx        context.Context
)

const (
	systemProxyOverride = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;192.168.*;<local>"
	defaultMixedPort    = 2080
	defaultAPIPort      = 9090
)

var (
	mixedPort     = defaultMixedPort
	apiPort       = defaultAPIPort
	portAllocator = freePort

	// 以下内部回调默认指向真实实现，仅在单元测试中用于构造确定性故障与回退场景（F1–F4）。
	proxyStartCoreFn = func(a *App, name string, allowTun bool) (*ProxyStatus, bool, string, error) {
		return a.startProxyCore(name, allowTun)
	}
	proxyStopCoreFn = func(a *App) (*ProxyStatus, error) {
		return a.stopProxyLockedOp()
	}
	proxySysOnFn = func(a *App) bool {
		return a.SystemProxyOn()
	}
	proxySetSysFn = func(a *App, enable bool) error {
		return a.SetSystemProxy(enable)
	}
	proxySnapshotFn = func(a *App) *ProxyStatus {
		return a.ProxyStatusNow()
	}
	proxyCoreRunningLocked = func() bool {
		return coreMgr != nil && coreMgr.Running()
	}
	proxyWriteRegFn    = writeProxyRegistry
	relaunchElevatedFn = relaunchElevated
	isAdminFn          = isAdmin
	proxyNewCoreMgrFn  = func() (proxyCoreHandle, error) { return core.New("") }
	proxyAPICurrentFn  = func(cli *clash.Client, group string) (string, error) {
		if cli == nil {
			return "", fmt.Errorf("clash_api 未就绪")
		}
		return cli.Current(group)
	}
	proxyWaitAPITimeout      = 6 * time.Second
	proxyWaitAPIPollInterval = 150 * time.Millisecond
	proxyStartSettleWait     = 700 * time.Millisecond

	// P2 启动后单次协议探活与自动回退钩子（测试可替换）
	postStartGuardWait = 600 * time.Millisecond
	postStartDelayFn   = func(ctx context.Context, cli *clash.Client, node string) (int, error) {
		if cli == nil {
			return 0, fmt.Errorf("clash_api 未就绪")
		}
		return cli.DelayContext(ctx, node, "")
	}
	postStartSelectFn = func(cli *clash.Client, group, node string) error {
		if cli == nil {
			return fmt.Errorf("clash_api 未就绪")
		}
		return cli.Select(group, node)
	}
)

// tunFallbackError 表示 TUN 自检失败后，watchdog 已将同一节点成功以普通模式重新拉起（F1 / R1）。
type tunFallbackError struct {
	profile            string
	cause              error
	hadPendingRestore  bool
	sysProxyRestored   bool
	sysProxyRestoreErr error
}

func (e *tunFallbackError) Error() string {
	if e.sysProxyRestored {
		return fmt.Sprintf("%v（已自动恢复原系统代理）", e.cause)
	}
	if e.sysProxyRestoreErr != nil {
		return fmt.Sprintf("%v（原系统代理自动恢复失败，请手动重新打开「系统代理」：%v）", e.cause, e.sysProxyRestoreErr)
	}
	return e.cause.Error()
}
func (e *tunFallbackError) Unwrap() error { return e.cause }

func isTunFallbackError(err error) bool {
	var target *tunFallbackError
	return errors.As(err, &target)
}

func tunFallbackSysProxyRestored(err error) bool {
	var target *tunFallbackError
	return errors.As(err, &target) && target.sysProxyRestored
}

// consumePendingSysProxyRestoreIfPlainRunning 集中处理所有 TUN 退出/回退后的本程序系统代理对称恢复（R1）：
// 仅在代理已确认以非 TUN 普通模式运行时执行恢复，并仅在恢复成功后清除持久化标记；
// 若代理尚未启动或重启失败，保留标记待下次普通模式成功启动时自动补齐，绝不将系统代理指向未监听端口。
func (a *App) consumePendingSysProxyRestoreIfPlainRunning(st *ProxyStatus) (hadPending, restored bool, err error) {
	if st == nil || !st.Running || st.TunMode {
		return false, false, nil
	}
	if !a.readSettings().RestoreSysProxyOnTunOff {
		return false, false, nil
	}
	if setErr := proxySetSysFn(a, true); setErr != nil {
		aiEvent("warn", "sys_proxy_restore_after_tun_failed", map[string]any{"profile": st.Profile, "error": setErr.Error()})
		return true, false, setErr
	}
	_ = a.updateSettings(func(s *settings) {
		s.RestoreSysProxyOnTunOff = false
	})
	aiEvent("info", "sys_proxy_restored_after_tun", map[string]any{"profile": st.Profile})
	return true, true, nil
}

// ProxyStatus 是给前端的运行状态快照。
type ProxyStatus struct {
	Running       bool              `json:"running"`
	Version       string            `json:"version"`
	MixedPort     int               `json:"mixedPort"`
	Up            int64             `json:"up"`
	Down          int64             `json:"down"`
	TotalUp       int64             `json:"totalUp"`
	TotalDown     int64             `json:"totalDown"`
	Connections   int               `json:"connections"`
	Node          string            `json:"node"`
	Nodes         []string          `json:"nodes,omitempty"`
	Protocols     map[string]string `json:"protocols,omitempty"`
	LastProtocol  string            `json:"lastProtocol,omitempty"`
	AutoNotice    string            `json:"autoNotice,omitempty"`
	AutoNoticeSeq int               `json:"autoNoticeSeq,omitempty"`
	Uptime        string            `json:"uptime"`
	Profile       string            `json:"profile"`
	LastProfile   string            `json:"lastProfile,omitempty"`
	Error         string            `json:"error"`
	Samples       []int64           `json:"samples"`
	SysProxy      bool              `json:"sysProxy"`
	RouteMode     string            `json:"routeMode"`
	TunMode       bool              `json:"tunMode"`
	TunPending    bool              `json:"tunPending"`
	IsAdmin       bool              `json:"isAdmin"`
	ConnList      []ConnItem        `json:"connList"`
}

// StartProxy 用已保存节点启动本地代理内核。
// 若启用了 TUN 模式，启动后立即执行最多 2 轮（约 12 秒）系统栈连通性自检，异常则自动关闭 TUN 并回滚到普通模式。
func (a *App) StartProxy(name string) (*ProxyStatus, error) {
	start := time.Now()
	proxyOpMu.Lock()
	defer proxyOpMu.Unlock()
	st, err := a.startProxyLockedOp(name)
	logSlowOp("start_proxy", start, 15*time.Second, map[string]any{"profile": name})
	return st, err
}

func (a *App) startProxyLockedOp(name string) (*ProxyStatus, error) {
	st, tunStarted, routeMode, err := proxyStartCoreFn(a, name, true)
	if err != nil {
		aiEvent("error", "proxy_start_failed", map[string]any{"profile": name, "error": err.Error()})
		return nil, err
	}
	if tunStarted {
		wantNode := ""
		if st != nil {
			wantNode = st.Node
		}
		proxyMu.Lock()
		sessProf := proxyProfile
		sessInitNode := currentNode
		sessGen := protoSwitchGen
		sessCli := apiCli
		sessNodes := append([]string(nil), activeNodes...)
		proxyMu.Unlock()
		if sessProf == "" && st != nil {
			sessProf = st.Profile
		}
		if sessInitNode == "" {
			sessInitNode = wantNode
		}
		if len(sessNodes) == 0 && st != nil {
			sessNodes = append([]string(nil), st.Nodes...)
		}
		hooks := a.buildTunProtoFallbackHooks(sessProf, sessInitNode, sessGen, sessCli, sessNodes)

		protoSwitched, err := a.runTunWatchdogWithHooks(
			a.lifecycleContext(),
			routeMode,
			tunHealthCheck,
			hooks,
			func() { _, _ = proxyStopCoreFn(a) },
			func() {
				if wantNode != "" {
					proxyMu.Lock()
					currentNode = wantNode
					proxyMu.Unlock()
				}
				_, _, _, _ = proxyStartCoreFn(a, name, false)
			},
		)
		if err != nil {
			if errors.Is(err, errAppQuitting) || a.quitting.Load() {
				return nil, errAppQuitting
			}
			// F1 / R1 / R6：检查回退重启后实际是否已在普通模式下正常运行，统一消费系统代理恢复标记并启动单次协议探活守护
			cur := proxySnapshotFn(a)
			if cur != nil && cur.Running && cur.Profile != "" {
				a.saveLastProfile(cur.Profile)
				hadPending, restored, restoreErr := a.consumePendingSysProxyRestoreIfPlainRunning(cur)
				a.launchPostStartProtocolGuard()
				fbErr := &tunFallbackError{
					profile:            cur.Profile,
					cause:              err,
					hadPendingRestore:  hadPending,
					sysProxyRestored:   restored,
					sysProxyRestoreErr: restoreErr,
				}
				if hadPending {
					proxyMu.Lock()
					proxyErr = fbErr.Error()
					proxyMu.Unlock()
				}
				if restored || hadPending {
					cur = proxySnapshotFn(a)
				}
				return cur, fbErr
			}
			return cur, err
		}
		cur := proxySnapshotFn(a)
		if cur != nil && cur.Profile != "" {
			a.saveLastProfile(cur.Profile)
		}
		aiEvent("info", "proxy_started", map[string]any{"profile": cur.Profile, "protocol": cur.Node, "tun": true, "routeMode": routeMode, "protoSwitchedInTun": protoSwitched})
		// 若 TUN 自检期间已完成一次协议自动切换并保留 TUN，本次启动不再重复起后置守卫，确保单次启动最多自动回退一次
		if !protoSwitched {
			a.launchPostStartProtocolGuard()
		}
		return cur, nil
	}
	// F4：按实际运行的 st.Profile 记录 lastProfile，避免核心已运行其它节点时错写请求参数 name
	actualProf := ""
	actualProto := ""
	if st != nil && st.Profile != "" {
		actualProf = st.Profile
		actualProto = st.Node
	}
	if actualProf != "" {
		a.saveLastProfile(actualProf)
	}
	cur := proxySnapshotFn(a)
	// R1 / O1：非 TUN 普通模式启动成功后，若存在未消费的系统代理对称恢复标记（如停机态关闭 TUN 或上次重启失败），在此统一补齐；
	// 若恢复系统代理失败，不阻断已运行的代理内核，但把可见警告写入 proxyErr 与 autoNotice 明确告知用户手动开启「系统代理」。
	if _, restored, restoreErr := a.consumePendingSysProxyRestoreIfPlainRunning(cur); restored {
		cur = proxySnapshotFn(a)
	} else if restoreErr != nil {
		msg := fmt.Sprintf("代理已启动，但原系统代理自动恢复失败，请手动打开「系统代理」：%v", restoreErr)
		proxyMu.Lock()
		proxyErr = msg
		autoNotice = msg
		autoNoticeSeq++
		proxyMu.Unlock()
		cur = proxySnapshotFn(a)
	}
	aiEvent("info", "proxy_started", map[string]any{"profile": actualProf, "protocol": actualProto, "tun": false, "routeMode": routeMode})
	a.launchPostStartProtocolGuard()
	return cur, nil
}

// buildTunProtoFallbackHooks 构造 TUN 自检轮间协议切换事务钩子：
// - 第 1 轮直连正常仅代理超时时，校验仍处于本次启动会话且用户未手动切走后，仅热切 clash_api selector；
// - 仅在第 2 轮复测通过后，才再次校验会话代次并提交 currentNode、protoSwitchGen、autoNotice 与持久化偏好；
// - 第 2 轮失败则不提交，原偏好保持不变，避免把同样不通的协议写入配置。
func (a *App) buildTunProtoFallbackHooks(prof, initNode string, gen uint64, cli *clash.Client, nodes []string) *tunProtoFallbackHooks {
	if prof == "" || initNode == "" || cli == nil || len(nodes) < 2 {
		return nil
	}
	other := ""
	for _, n := range nodes {
		if n != initNode {
			other = n
			break
		}
	}
	if other == "" {
		return nil
	}
	isSameSession := func() bool {
		proxyMu.Lock()
		defer proxyMu.Unlock()
		return proxyProfile == prof && currentNode == initNode && apiCli == cli && protoSwitchGen == gen
	}
	return &tunProtoFallbackHooks{
		OnProxyOnlyFail: func() (bool, string, string) {
			protoSelectMu.Lock()
			if !isSameSession() {
				protoSelectMu.Unlock()
				return false, "", ""
			}
			selErr := postStartSelectFn(cli, "proxy", other)
			protoSelectMu.Unlock()
			if selErr != nil {
				aiEvent("warn", "tun_proto_switch_failed", map[string]any{
					"profile": prof,
					"from":    initNode,
					"to":      other,
					"error":   selErr.Error(),
				})
				return false, "", ""
			}
			return true, initNode, other
		},
		OnRecovered: func(fromP, toP string) bool {
			protoSelectMu.Lock()
			if !isSameSession() {
				protoSelectMu.Unlock()
				return false
			}
			notice := fmt.Sprintf("TUN 启动时 %s 不可达，已自动切换至 %s 并保持 TUN 运行", protoDisplayName(fromP), protoDisplayName(toP))
			committed := false
			proxyMu.Lock()
			if proxyProfile == prof && currentNode == initNode && apiCli == cli && protoSwitchGen == gen {
				currentNode = toP
				protoSwitchGen++
				autoNotice = notice
				autoNoticeSeq++
				committed = true
			}
			proxyMu.Unlock()
			if committed {
				_ = a.saveProfileProtocol(prof, toP)
			}
			protoSelectMu.Unlock()
			if committed {
				aiEvent("warn", "tun_proto_autofallback", map[string]any{
					"profile": prof,
					"from":    fromP,
					"to":      toP,
				})
			}
			return committed
		},
	}
}

// launchPostStartProtocolGuard 在代理稳定启动后异步执行一次轻量协议探活：
// 若首选协议（如 Hysteria2 UDP）超时且备用协议（如 VLESS-REALITY）可达，自动热切至备用协议并持久化偏好。
// 每次启动最多回退一次，绝不来回抖动；停机时随 trafficCtx 立即取消。
func (a *App) launchPostStartProtocolGuard() {
	proxyMu.Lock()
	ctx := trafficCtx
	cli := apiCli
	prof := proxyProfile
	initNode := currentNode
	gen := protoSwitchGen
	nodes := append([]string(nil), activeNodes...)
	running := coreMgr != nil && coreMgr.Running()
	proxyMu.Unlock()
	if !running || ctx == nil || cli == nil || prof == "" || initNode == "" || len(nodes) < 2 {
		return
	}
	go a.runPostStartProtocolGuard(ctx, cli, prof, initNode, gen, nodes)
}

func (a *App) runPostStartProtocolGuard(ctx context.Context, cli *clash.Client, prof, initNode string, gen uint64, nodes []string) {
	if postStartGuardWait > 0 {
		select {
		case <-ctx.Done():
			return
		case <-time.After(postStartGuardWait):
		}
	}
	if ctx.Err() != nil {
		return
	}
	other := ""
	for _, n := range nodes {
		if n != initNode {
			other = n
			break
		}
	}
	if other == "" {
		return
	}

	probeCtx, cancel := context.WithTimeout(ctx, 5500*time.Millisecond)
	ms, err := postStartDelayFn(probeCtx, cli, initNode)
	cancel()
	if err == nil && ms > 0 {
		return
	}
	if ctx.Err() != nil {
		return
	}

	// R5：首次校验当前仍处于本次启动代次且用户未手动切走
	isSameSession := func() bool {
		proxyMu.Lock()
		defer proxyMu.Unlock()
		return proxyProfile == prof && currentNode == initNode && apiCli == cli && protoSwitchGen == gen
	}
	if !isSameSession() {
		return
	}

	fbCtx, fbCancel := context.WithTimeout(ctx, 5500*time.Millisecond)
	fbMS, fbErr := postStartDelayFn(fbCtx, cli, other)
	fbCancel()
	if ctx.Err() != nil {
		return
	}

	// R5：探测备用协议最多耗时 5.5s；切换阶段与 SwitchProxyNode 共用 protoSelectMu 串行化，
	// 杜绝校验后、HTTP Select 在途或写偏好期间与用户手动切换发生竞态导致内核与状态失步。
	if fbErr == nil && fbMS > 0 {
		protoSelectMu.Lock()
		if !isSameSession() {
			protoSelectMu.Unlock()
			return
		}
		selErr := postStartSelectFn(cli, "proxy", other)
		if selErr == nil {
			notice := fmt.Sprintf("%s 探测超时，已自动切换至 %s（%dms）", protoDisplayName(initNode), protoDisplayName(other), fbMS)
			committed := false
			proxyMu.Lock()
			if proxyProfile == prof && currentNode == initNode && apiCli == cli && protoSwitchGen == gen {
				currentNode = other
				protoSwitchGen++
				autoNotice = notice
				autoNoticeSeq++
				committed = true
			}
			proxyMu.Unlock()
			if committed {
				_ = a.saveProfileProtocol(prof, other)
			}
			protoSelectMu.Unlock()
			if !committed {
				return
			}
			aiEvent("warn", "proxy_proto_autofallback", map[string]any{
				"profile": prof,
				"from":    initNode,
				"to":      other,
				"delayMs": fbMS,
			})
			return
		}
		protoSelectMu.Unlock()
	}

	notice := fmt.Sprintf("当前协议 %s 探测超时，建议切换为 %s 或检查网络", protoDisplayName(initNode), protoDisplayName(other))
	proxyMu.Lock()
	if proxyProfile == prof && currentNode == initNode && apiCli == cli && protoSwitchGen == gen {
		autoNotice = notice
		autoNoticeSeq++
	}
	proxyMu.Unlock()
	aiEvent("warn", "proxy_proto_probe_failed", map[string]any{
		"profile":          prof,
		"protocol":         initNode,
		"fallbackProtocol": other,
	})
}

// SwitchProxyProfile 在代理运行中一键平滑切换到另一台已保存节点（UX-09）：
// 保留既有系统代理与 TUN 开关，不触发多余 WinINET 闪烁；若新节点启动失败自动回滚回旧节点。
func (a *App) SwitchProxyProfile(name string) (*ProxyStatus, error) {
	start := time.Now()
	defer func() {
		logSlowOp("switch_proxy_profile", start, 15*time.Second, map[string]any{"profile": name})
	}()
	proxyOpMu.Lock()
	defer proxyOpMu.Unlock()

	curBefore := proxySnapshotFn(a)
	running := curBefore != nil && curBefore.Running
	prevProf := ""
	if curBefore != nil {
		prevProf = curBefore.Profile
	}

	if !running {
		return a.startProxyLockedOp(name)
	}
	if prevProf == name {
		return curBefore, nil
	}

	wasSys := proxySysOnFn(a)
	// 仅停内核而不还原系统代理，尽量保持切换过程不触发无谓注册表抖动
	_, _ = proxyStopCoreFn(a)

	st, err := a.startProxyLockedOp(name)
	if err == nil {
		if wasSys && st != nil && !st.TunMode {
			_ = proxySetSysFn(a, true)
			st = proxySnapshotFn(a)
		}
		return st, nil
	}
	// F1：新节点已以非 TUN 正常运行（仅 TUN 自检回退），直接按新节点生效并提示用户，不再强行回滚旧节点
	if isTunFallbackError(err) {
		if wasSys && !tunFallbackSysProxyRestored(err) {
			_ = proxySetSysFn(a, true)
		}
		return proxySnapshotFn(a), fmt.Errorf("已切换到 %s（%v）", name, err)
	}

	// 新节点确实未能启动：尝试自动回滚到原节点，若回滚也失败则安全释放系统代理避免断网
	if prevProf != "" {
		prevSt, rbErr := a.startProxyLockedOp(prevProf)
		if rbErr == nil || isTunFallbackError(rbErr) {
			if wasSys && prevSt != nil && !prevSt.TunMode && !tunFallbackSysProxyRestored(rbErr) {
				_ = proxySetSysFn(a, true)
			}
			return proxySnapshotFn(a), fmt.Errorf("切换到 %s 失败（已自动回滚至 %s）：%w", name, prevProf, err)
		}
	}
	if wasSys {
		// F3：已确认原系统代理由本程序接管，即使启动失败期间 mixedPort 曾顺延，也直接按备份还原
		_ = proxySetSysFn(a, false)
	}
	return proxySnapshotFn(a), fmt.Errorf("切换到 %s 失败：%w", name, err)
}

func (a *App) isProfileRunning(name string) bool {
	if name == "" {
		return false
	}
	proxyMu.Lock()
	defer proxyMu.Unlock()
	return coreMgr != nil && coreMgr.Running() && proxyProfile == name
}

// restartActiveProfileAfterMutation 在覆盖部署或轮换主凭据更新了当前运行节点后，
// 自动用最新凭据/端口平滑重启本地内核，并保留既有系统代理与 TUN 状态（UX-13 / UX-14 / F1–F3）。
func (a *App) restartActiveProfileAfterMutation(name string) error {
	proxyOpMu.Lock()
	defer proxyOpMu.Unlock()

	curBefore := proxySnapshotFn(a)
	if curBefore == nil || !curBefore.Running || curBefore.Profile != name {
		return nil
	}
	wasSys := proxySysOnFn(a)
	_, _ = proxyStopCoreFn(a)
	st, err := a.startProxyLockedOp(name)
	if err == nil {
		if wasSys && st != nil && !st.TunMode {
			_ = proxySetSysFn(a, true)
		}
		return nil
	}
	if isTunFallbackError(err) {
		if wasSys && !tunFallbackSysProxyRestored(err) {
			_ = proxySetSysFn(a, true)
		}
		warn := fmt.Errorf("远端已更新，本地代理已切回普通模式（%v）", err)
		proxyMu.Lock()
		proxyErr = warn.Error()
		proxyMu.Unlock()
		aiEvent("warn", "proxy_restart_after_mutation_tun_fallback", map[string]any{"profile": name, "error": err.Error()})
		return warn
	}
	if wasSys {
		// F3：直接按备份还原自有系统代理，防止 mixedPort 顺延后无法还原
		_ = proxySetSysFn(a, false)
	}
	msg := fmt.Errorf("远端已更新，但本地代理自动重启失败，请手动点击「启动」：%w", err)
	proxyMu.Lock()
	proxyErr = msg.Error()
	proxyMu.Unlock()
	aiEvent("error", "proxy_restart_after_mutation_failed", map[string]any{"profile": name, "error": err.Error()})
	return msg
}

func (a *App) startProxyCore(name string, allowTun bool) (*ProxyStatus, bool, string, error) {
	if a.quitting.Load() {
		return nil, false, "", errAppQuitting
	}
	svc, err := a.ensure()
	if err != nil {
		return nil, false, "", err
	}
	p, err := svc.Get(name)
	if err != nil {
		return nil, false, "", err
	}

	// 1. 短锁校验：若内核已在运行直接返回快照，同时读取待继承的偏好协议（如 SetTunMode/SetRouteMode 重启前写入）
	proxyMu.Lock()
	if coreMgr != nil && coreMgr.Running() {
		st := snapshotLocked()
		rm := activeRouteMode
		proxyMu.Unlock()
		return st, false, rm, nil
	}
	savedCurr := currentNode
	proxyMu.Unlock()

	lifeCtx := a.lifecycleContext()
	if lifeCtx.Err() != nil || a.quitting.Load() {
		return nil, false, "", errAppQuitting
	}

	// 2. 无锁准备与拉起：全程使用局部变量，不阻塞 ProxyStatusNow，且在 API 就绪前绝不对外暴露半启动状态或新端口
	mPort, aPort := allocateProxyPorts(portAllocator)

	mgr, err := proxyNewCoreMgrFn()
	if err != nil {
		return nil, false, "", err
	}
	if _, err := mgr.Ensure(); err != nil {
		proxyMu.Lock()
		proxyErr = err.Error()
		proxyMu.Unlock()
		return nil, false, "", err
	}
	gsPath, giPath := mgr.RulePaths()
	set := a.readSettings()
	routeMode := core.NormalizeRouteMode(set.RouteMode)
	enableTun := allowTun && set.TunMode && isAdminFn()

	apiSecret, err := creds.Password(24)
	if err != nil {
		return nil, false, "", fmt.Errorf("生成本地 API 鉴权令牌失败：%w", err)
	}
	preferNode := savedCurr
	if !validProtocol(preferNode) || !planSupportsProtocol(p.Plan, preferNode) {
		preferNode = preferredProtocolForPlan(p.Plan, p.Connection.Name, set.Protocols, set.LastProtocol)
	}
	var excludeHostIPs []string
	if enableTun {
		// 解析域名/已保存公网 IP 并加入 TUN route_exclude_address，避免域名节点出站回环
		excludeHostIPs = collectProfileIPs(p, lookupHostIPs)
	}
	cfg, err := core.BuildConfig(p.Plan, core.Options{
		MixedPort:      mPort,
		APIPort:        aPort,
		APISecret:      apiSecret,
		Default:        preferNode,
		RouteMode:      routeMode,
		GeoSitePath:    gsPath,
		GeoIPPath:      giPath,
		EnableTUN:      enableTun,
		ExcludeHostIPs: excludeHostIPs,
	})
	if err != nil {
		return nil, false, "", err
	}
	if err := mgr.WriteConfig(cfg); err != nil {
		return nil, false, "", err
	}
	if lifeCtx.Err() != nil || a.quitting.Load() {
		return nil, false, "", errAppQuitting
	}
	if err := mgr.Start(); err != nil {
		proxyMu.Lock()
		proxyErr = err.Error()
		proxyMu.Unlock()
		return nil, false, "", err
	}

	cli := clash.NewWithSecret(aPort, apiSecret)

	// clash_api 起来要几百毫秒，等它就绪再提交运行态；若超时或进程提前退出则立即停掉内核并向上报错，绝不吞错。
	if err := waitAPIWithCtx(lifeCtx, mgr, cli, aPort, proxyWaitAPITimeout); err != nil {
		_ = mgr.Stop()
		if errors.Is(err, context.Canceled) || a.quitting.Load() {
			return nil, false, "", errAppQuitting
		}
		proxyMu.Lock()
		proxyErr = err.Error()
		proxyMu.Unlock()
		return nil, false, "", err
	}
	resolvedNode := preferNode
	if node, err := proxyAPICurrentFn(cli, "proxy"); err == nil && node != "" {
		resolvedNode = node
	}

	var nodes []string
	if p.Plan.UseHy2 {
		nodes = append(nodes, "hy2")
	}
	if p.Plan.UseReality {
		nodes = append(nodes, "reality")
	}

	var tunDiag map[string]any
	if enableTun {
		tunDiag = collectTunNetworkDiag()
		tunDiag["profile"] = p.Connection.Name
		tunDiag["protocol"] = resolvedNode
		tunDiag["routeMode"] = routeMode
		tunDiag["ipv4Only"] = !p.Plan.ListenIPv6
		tunDiag["excludeIPs"] = len(excludeHostIPs)
	}

	if proxyStartSettleWait > 0 {
		select {
		case <-lifeCtx.Done():
			_ = mgr.Stop()
			return nil, false, "", errAppQuitting
		case <-time.After(proxyStartSettleWait):
		}
	}
	if lifeCtx.Err() != nil || a.quitting.Load() {
		_ = mgr.Stop()
		return nil, false, "", errAppQuitting
	}

	// 3. 单一原子提交点：短锁一次性发布端口、内核、API 与运行态，杜绝 SwitchProxyNode / SetSystemProxy 看到半启动状态
	ctx, cancel := context.WithCancel(context.Background())
	proxyMu.Lock()
	if a.quitting.Load() {
		proxyMu.Unlock()
		cancel()
		_ = mgr.Stop()
		return nil, false, "", errAppQuitting
	}
	mixedPort = mPort
	apiPort = aPort
	coreMgr = mgr
	apiCli = cli
	activeRouteMode = routeMode
	activeTunMode = enableTun
	currentNode = resolvedNode
	proxyProfile = p.Connection.Name
	activeNodes = nodes
	proxyErr = ""
	autoNotice = ""
	protoSwitchGen++
	curUp, curDown, connCount = 0, 0, 0
	connList = nil
	downSamples = nil
	stopTraffic = cancel
	trafficCtx = ctx
	snap := snapshotLocked()
	proxyMu.Unlock()

	go runTrafficLoop(ctx, cli)
	go runConnLoop(ctx, cli)
	if enableTun && tunDiag != nil {
		aiEvent("info", "tun_start_diag", tunDiag)
	}

	return snap, enableTun, routeMode, nil
}

// StopProxy 停止本地代理内核并彻底清理运行时状态（UX-11）。
func (a *App) StopProxy() (*ProxyStatus, error) {
	start := time.Now()
	proxyOpMu.Lock()
	defer proxyOpMu.Unlock()
	st, err := proxyStopCoreFn(a)
	logSlowOp("stop_proxy", start, 5*time.Second, nil)
	return st, err
}

func (a *App) stopProxyLockedOp() (*ProxyStatus, error) {
	proxyMu.Lock()
	if stopTraffic != nil {
		stopTraffic()
		stopTraffic = nil
	}
	trafficCtx = nil
	mgr := coreMgr
	coreMgr = nil
	apiCli = nil
	prof := proxyProfile
	proxyProfile = ""
	currentNode = ""
	activeNodes = nil
	autoNotice = ""
	protoSwitchGen++
	connList = nil
	downSamples = nil
	curUp, curDown, connCount = 0, 0, 0
	proxyMu.Unlock()

	if mgr != nil {
		_ = mgr.Stop()
	}
	proxyMu.Lock()
	st := snapshotLocked()
	proxyMu.Unlock()
	flushTraffic()
	aiEvent("info", "proxy_stopped", map[string]any{"profile": prof, "hadCore": mgr != nil})
	return st, nil
}

// ProxyStatusNow 返回当前状态（注册表查询在释放 proxyMu 后执行，避免持锁阻塞状态刷新）。
func (a *App) ProxyStatusNow() *ProxyStatus {
	start := time.Now()
	proxyMu.Lock()
	st := snapshotLocked()
	mp := mixedPort
	proxyMu.Unlock()
	if reg, err := readProxyRegistry(); err == nil {
		st.SysProxy = reg.Enable == 1 && reg.Server == fmt.Sprintf("127.0.0.1:%d", mp)
	}
	logSlowOp("proxy_status_now", start, time.Second, nil)
	return st
}

func snapshotLocked() *ProxyStatus {
	st := &ProxyStatus{
		MixedPort:     mixedPort,
		Up:            curUp,
		Down:          curDown,
		TotalUp:       totalUp,
		TotalDown:     totalDown,
		Connections:   connCount,
		Node:          currentNode,
		LastProtocol:  savedLastProtocol,
		AutoNotice:    autoNotice,
		AutoNoticeSeq: autoNoticeSeq,
		ConnList:      connList,
		Profile:       proxyProfile,
		LastProfile:   lastProfile,
		Error:         proxyErr,
		RouteMode:     activeRouteMode,
		TunMode:       activeTunMode,
		TunPending:    activeTunPending,
		IsAdmin:       isAdmin(),
	}
	if len(savedProtocols) > 0 {
		cp := make(map[string]string, len(savedProtocols))
		for k, v := range savedProtocols {
			cp[k] = v
		}
		st.Protocols = cp
	}
	if len(activeNodes) > 0 {
		cp := make([]string, len(activeNodes))
		copy(cp, activeNodes)
		st.Nodes = cp
	}
	// 快照一份曲线，避免前端拿到正在被追加的切片
	if n := len(downSamples); n > 0 {
		cp := make([]int64, n)
		copy(cp, downSamples)
		st.Samples = cp
	}
	if coreMgr != nil && coreMgr.Running() {
		st.Running = true
		st.Version = coreMgr.Version()
		st.Uptime = fmtDur(coreMgr.Uptime())
	}
	return st
}

func fmtDur(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	if h > 0 {
		return fmt.Sprintf("%d:%02d:%02d", h, m, s)
	}
	return fmt.Sprintf("%02d:%02d", m, s)
}

// waitAPIWithCtx 轮询 clash_api 直到可用；支持随应用退出取消并在内核提前退出时快速失败。
func waitAPIWithCtx(ctx context.Context, mgr proxyCoreHandle, cli *clash.Client, port int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	poll := proxyWaitAPIPollInterval
	if poll <= 0 {
		poll = 20 * time.Millisecond
	}
	for {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if mgr != nil && !mgr.Running() {
			return fmt.Errorf("本地代理内核提前退出，clash_api 未就绪（端口 %d）", port)
		}
		if _, err := proxyAPICurrentFn(cli, "proxy"); err == nil {
			return nil
		}
		if !time.Now().Before(deadline) {
			break
		}
		wait := poll
		if rem := time.Until(deadline); rem < wait {
			wait = rem
		}
		if wait <= 0 {
			break
		}
		if ctx != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		} else {
			time.Sleep(wait)
		}
	}
	return fmt.Errorf("clash_api 未就绪（端口 %d）", port)
}

func runTrafficLoop(ctx context.Context, cli *clash.Client) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	go streamTraffic(ctx, cli)

	proxyMu.Lock()
	lastSavedUp, lastSavedDown := totalUp, totalDown
	proxyMu.Unlock()
	ticks := 0

	saveIfDirty := func() {
		proxyMu.Lock()
		up, down := totalUp, totalDown
		proxyMu.Unlock()
		if up == lastSavedUp && down == lastSavedDown {
			return
		}
		if path, err := trafficStatsPath(); err == nil {
			if err := saveTrafficStats(path, up, down); err == nil {
				lastSavedUp, lastSavedDown = up, down
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			saveIfDirty()
			return
		case <-ticker.C:
			proxyMu.Lock()
			downSamples = append(downSamples, curDown)
			if len(downSamples) > 90 {
				downSamples = downSamples[len(downSamples)-90:]
			}
			proxyMu.Unlock()
			ticks++
			if ticks >= 10 {
				ticks = 0
				saveIfDirty()
			}
		}
	}
}

// streamTraffic 断开就重连，直到 ctx 结束。
func streamTraffic(ctx context.Context, cli *clash.Client) {
	fails := 0
	for {
		if ctx.Err() != nil {
			return
		}
		err := cli.Stream(ctx, func(s clash.Sample) {
			fails = 0
			proxyMu.Lock()
			curUp, curDown = s.Up, s.Down
			totalUp += s.Up
			totalDown += s.Down
			if proxyErr != "" {
				proxyErr = ""
			}
			proxyMu.Unlock()
		})
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			fails++
			if fails >= 10 {
				proxyMu.Lock()
				proxyErr = "速率通道断开：" + err.Error()
				proxyMu.Unlock()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func runConnLoop(ctx context.Context, cli *clash.Client) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			conns, err := cli.Connections()
			proxyMu.Lock()
			if err == nil {
				connCount = len(conns)
				items := make([]ConnItem, 0, 12)
				for i, c := range conns {
					if i >= 12 {
						break
					}
					items = append(items, ConnItem{Host: c.Host, Up: c.Up, Down: c.Down})
				}
				connList = items
			}
			proxyMu.Unlock()
		}
	}
}

// SwitchProxyNode 运行中经 clash_api 无缝热切换出站协议（hy2 / reality），并持久化为当前节点偏好。
// R5：与自动回退守卫共用 protoSelectMu 串行化，确保内核 selector、currentNode 与落盘偏好始终一致。
func (a *App) SwitchProxyNode(node string) (*ProxyStatus, error) {
	if !validProtocol(node) {
		return nil, fmt.Errorf("未知节点 %q", node)
	}
	protoSelectMu.Lock()
	proxyMu.Lock()
	cli := apiCli
	prof := proxyProfile
	nodes := append([]string(nil), activeNodes...)
	running := proxyCoreRunningLocked()
	proxyMu.Unlock()
	if !running || cli == nil {
		protoSelectMu.Unlock()
		return nil, fmt.Errorf("代理未启动")
	}
	if len(nodes) > 0 {
		supported := false
		for _, n := range nodes {
			if n == node {
				supported = true
				break
			}
		}
		if !supported {
			protoSelectMu.Unlock()
			return nil, fmt.Errorf("当前节点未启用 %s 协议", protoDisplayName(node))
		}
	}
	if err := postStartSelectFn(cli, "proxy", node); err != nil {
		protoSelectMu.Unlock()
		aiEvent("error", "proxy_node_switch_failed", map[string]any{"profile": prof, "protocol": node, "error": err.Error()})
		return nil, err
	}
	committed := false
	proxyMu.Lock()
	if apiCli == cli && proxyProfile == prof {
		currentNode = node
		protoSwitchGen++
		autoNotice = ""
		committed = true
	}
	proxyMu.Unlock()
	if committed && prof != "" {
		_ = a.saveProfileProtocol(prof, node)
	}
	protoSelectMu.Unlock()
	if committed {
		aiEvent("info", "proxy_node_switched", map[string]any{"profile": prof, "protocol": node})
	}
	return a.ProxyStatusNow(), nil
}

// ProbeDelay 测一次节点延迟。
func (a *App) ProbeDelay(node string) (int, error) {
	proxyMu.Lock()
	cli := apiCli
	running := coreMgr != nil && coreMgr.Running()
	proxyMu.Unlock()
	if !running || cli == nil {
		return 0, fmt.Errorf("代理未启动")
	}
	return cli.Delay(node, "")
}

// Disconnect 断开：全程持有 proxyOpMu 串行化系统代理还原与内核停止，防止与模式切换交错（A1）。
func (a *App) Disconnect() *ProxyStatus {
	start := time.Now()
	proxyOpMu.Lock()
	defer proxyOpMu.Unlock()
	a.restoreSystemProxyIfOwned()
	st, _ := proxyStopCoreFn(a)
	logSlowOp("disconnect", start, 5*time.Second, nil)
	return st
}

// restoreSystemProxyIfOwned 仅在系统代理当前指向本程序端口时执行还原。
func (a *App) restoreSystemProxyIfOwned() {
	restoreIfOwned(a.SystemProxyOn, func() error {
		return a.SetSystemProxy(false)
	})
}

func restoreIfOwned(isOwned func() bool, disable func() error) {
	if isOwned != nil && isOwned() && disable != nil {
		_ = disable()
	}
}

// ---- 系统代理开关（WinINET）----

// SystemProxyOn 判断系统代理是否已指向本地混合端口。
func (a *App) SystemProxyOn() bool {
	proxyMu.Lock()
	port := mixedPort
	proxyMu.Unlock()
	reg, err := readProxyRegistry()
	if err != nil {
		return false
	}
	return reg.Enable == 1 && reg.Server == fmt.Sprintf("127.0.0.1:%d", port)
}

// SetSystemProxy 打开/关闭系统代理（A2 / A3 / A5）：
// - 在 proxyMu 下读取 mixedPort，消除与 startProxyCore 的数据竞争（A3）；
// - 还原备份时仅在注册表写入成功后清理 proxy-backup.json，失败则向上返回错误并保留备份（A5）；
// - 手动开启成功或非 TUN 设置态下关闭成功后，清零 RestoreSysProxyOnTunOff，防止后续重启违背用户选择回潮（A2）。
func (a *App) SetSystemProxy(enable bool) error {
	if enable {
		proxyMu.Lock()
		port := mixedPort
		proxyMu.Unlock()
		// 第一次接管前，把系统原来的代理设置存一份，断开时还原
		if _, ok := readProxyBackup(); !ok {
			if reg, err := readProxyRegistry(); err == nil {
				writeProxyBackup(proxyBackup{
					Enable:   reg.Enable,
					Server:   reg.Server,
					Override: readProxyOverride(),
				})
			}
		}
		if err := proxyWriteRegFn(1, fmt.Sprintf("127.0.0.1:%d", port), systemProxyOverride); err != nil {
			return err
		}
		a.clearPendingSysProxyRestoreIfNeeded(true)
		return nil
	}
	if b, ok := readProxyBackup(); ok {
		if err := proxyWriteRegFn(b.Enable, b.Server, b.Override); err != nil {
			return err
		}
		clearProxyBackup()
	} else {
		if err := proxyWriteRegFn(0, "", ""); err != nil {
			return err
		}
	}
	a.clearPendingSysProxyRestoreIfNeeded(false)
	return nil
}

func (a *App) clearPendingSysProxyRestoreIfNeeded(enabled bool) {
	if !a.readSettings().RestoreSysProxyOnTunOff {
		return
	}
	_ = a.updateSettings(func(s *settings) {
		if !s.RestoreSysProxyOnTunOff {
			return
		}
		// 开启 TUN 释放系统代理前已先落盘 s.TunMode=true，此处仅在开启成功或非 TUN 态关闭成功时清零
		if enabled || !s.TunMode {
			s.RestoreSysProxyOnTunOff = false
		}
	})
}

// looksLikeOurProxy 判断当前 Windows 系统代理注册表项是否像本程序写入的残留设置。
func looksLikeOurProxy(enable int, server, override string) bool {
	if enable != 1 || override != systemProxyOverride {
		return false
	}
	const prefix = "127.0.0.1:"
	if !strings.HasPrefix(server, prefix) {
		return false
	}
	portStr := strings.TrimPrefix(server, prefix)
	if portStr == "" || strings.TrimSpace(portStr) != portStr {
		return false
	}
	port, err := strconv.Atoi(portStr)
	return err == nil && port >= 1 && port <= 65535
}

// staleProxyAction 依据是否存在备份与当前注册表特征决定启动时的清理动作。
func staleProxyAction(hasBackup bool, enable int, server, override string) string {
	ours := looksLikeOurProxy(enable, server, override)
	switch {
	case hasBackup && ours:
		return "restore"
	case !hasBackup && ours:
		return "disable"
	case hasBackup && !ours:
		return "clear_backup"
	default:
		return "noop"
	}
}

// cleanupStaleSystemProxy 在启动时清理上次强杀/崩溃遗留的本程序系统代理设置，不触碰其他代理软件配置。
func (a *App) cleanupStaleSystemProxy() {
	_, hasBackup := readProxyBackup()
	reg, err := readProxyRegistry()
	if err != nil {
		return
	}
	override := readProxyOverride()
	switch staleProxyAction(hasBackup, reg.Enable, reg.Server, override) {
	case "restore":
		_ = a.SetSystemProxy(false)
		aiEvent("info", "stale_proxy_cleaned", map[string]any{"action": "restore", "server": reg.Server})
	case "disable":
		_ = writeProxyRegistry(0, "", "")
		aiEvent("info", "stale_proxy_cleaned", map[string]any{"action": "disable", "server": reg.Server})
	case "clear_backup":
		clearProxyBackup()
		aiEvent("info", "stale_proxy_cleaned", map[string]any{"action": "clear_backup"})
	}
}

func readProxyRegistry() (proxyReg, error) {
	out, err := runRegQuery()
	if err != nil {
		return proxyReg{}, err
	}
	return out, nil
}

// proxyReg 是系统代理的注册表快照（实现见 proxy_reg_windows.go）
type proxyReg struct {
	Enable int
	Server string
}

// ConnItem 是一条活动连接的摘要。
type ConnItem struct {
	Host string `json:"host"`
	Up   int64  `json:"up"`
	Down int64  `json:"down"`
}

// allocateProxyPorts 每次启动优先从默认端口（2080 / 9090）重新探测，避免顺延后永久漂移（UX-12）。
func allocateProxyPorts(alloc func(int) int) (int, int) {
	if alloc == nil {
		alloc = freePort
	}
	mp := alloc(defaultMixedPort)
	ap := alloc(defaultAPIPort)
	if ap == mp {
		ap = alloc(ap + 1)
	}
	return mp, ap
}

// freePort 从 want 开始找一个可用端口（最多试 20 个）。
func freePort(want int) int {
	for p := want; p < want+20; p++ {
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			_ = l.Close()
			return p
		}
	}
	return want
}

// SetRouteMode 切换分流模式（rule 智能分流 / global 全局代理），运行中自动重启内核生效。
func (a *App) SetRouteMode(mode string) (*ProxyStatus, error) {
	st, err := a.setRouteMode(mode)
	if err != nil {
		aiEvent("error", "route_mode", map[string]any{"mode": mode, "error": err.Error()})
	} else {
		aiEvent("info", "route_mode", map[string]any{"mode": mode})
	}
	return st, err
}

func (a *App) setRouteMode(mode string) (*ProxyStatus, error) {
	proxyOpMu.Lock()
	defer proxyOpMu.Unlock()

	mode = core.NormalizeRouteMode(mode)
	if err := a.updateSettings(func(s *settings) {
		s.RouteMode = mode
	}); err != nil {
		return nil, err
	}

	proxyMu.Lock()
	activeRouteMode = mode
	running := proxyCoreRunningLocked()
	prof := proxyProfile
	prevNode := currentNode
	proxyMu.Unlock()

	if !running || prof == "" {
		return proxySnapshotFn(a), nil
	}
	wasSys := proxySysOnFn(a)
	_, _ = proxyStopCoreFn(a)
	if prevNode != "" {
		proxyMu.Lock()
		currentNode = prevNode
		proxyMu.Unlock()
	}
	st, err := a.startProxyLockedOp(prof)
	if err != nil {
		if wasSys {
			if isTunFallbackError(err) {
				if !tunFallbackSysProxyRestored(err) {
					_ = proxySetSysFn(a, true)
				}
			} else {
				_ = proxySetSysFn(a, false)
			}
		}
		return proxySnapshotFn(a), err
	}
	if wasSys && !st.TunMode {
		_ = proxySetSysFn(a, true)
		st = proxySnapshotFn(a)
	}
	return st, nil
}

// SetTunMode 开关 Windows TUN 虚拟网卡模式；未提权时返回 NEED_ADMIN 前缀错误由前端引导提权。
func (a *App) SetTunMode(enable bool) (*ProxyStatus, error) {
	st, err := a.setTunMode(enable)
	if err != nil {
		aiEvent("error", "tun_mode", map[string]any{"enable": enable, "error": err.Error()})
	} else {
		aiEvent("info", "tun_mode", map[string]any{"enable": enable})
	}
	return st, err
}

func (a *App) setTunMode(enable bool) (*ProxyStatus, error) {
	if enable && !isAdminFn() {
		return nil, fmt.Errorf("NEED_ADMIN:TUN 模式需要管理员权限以创建虚拟网卡（wintun）")
	}

	// A1：全程持有 proxyOpMu 覆盖模式切换与停启区间，防止系统托盘启停插队交错
	proxyOpMu.Lock()
	defer proxyOpMu.Unlock()

	curBefore := proxySnapshotFn(a)
	running := curBefore != nil && curBefore.Running
	prof := ""
	prevNode := ""
	if curBefore != nil {
		prof = curBefore.Profile
		prevNode = curBefore.Node
	}

	hadOwnSysProxy := false
	if enable {
		// 记录开启 TUN 前系统代理是否由本程序接管并持久化到设置（R1 / I1）：
		// - 运行中开启 TUN 时以当前实时状态为准显式覆写，清除历史异常残留的 true；
		// - 停机态重新开启 TUN 时保留尚未消费的待恢复标记，避免“停机→关 TUN→未启动→再开 TUN”丢失恢复意图。
		hadOwnSysProxy = proxySysOnFn(a)
		if err := a.updateSettings(func(s *settings) {
			s.TunMode = true
			if running {
				s.RestoreSysProxyOnTunOff = hadOwnSysProxy
			} else {
				s.RestoreSysProxyOnTunOff = s.RestoreSysProxyOnTunOff || hadOwnSysProxy
			}
		}); err != nil {
			return nil, err
		}
		if hadOwnSysProxy {
			_ = proxySetSysFn(a, false)
		}
	} else {
		// R1：关闭 TUN 时仅关闭 TunMode，不提前清除 RestoreSysProxyOnTunOff；
		// 由 startProxyLockedOp 在确认普通模式成功运行且系统代理恢复成功后再清零（未运行或重启失败时保留标记，
		// 既避免把系统代理指向未监听的 2080 端口，也确保下次普通模式启动时自动补齐恢复）。
		if err := a.updateSettings(func(s *settings) {
			s.TunMode = false
		}); err != nil {
			return nil, err
		}
	}

	proxyMu.Lock()
	activeTunMode = enable
	activeTunPending = false
	proxyMu.Unlock()

	if !running || prof == "" {
		return proxySnapshotFn(a), nil
	}
	_, _ = proxyStopCoreFn(a)
	// 保留用户在切换 TUN 前已选定的出站协议（例如从 Hysteria2 切到 VLESS-REALITY 后再开 TUN）
	if prevNode != "" {
		proxyMu.Lock()
		currentNode = prevNode
		proxyMu.Unlock()
	}
	st, err := a.startProxyLockedOp(prof)
	if err != nil && enable {
		// R1：系统代理对称恢复已在 startProxyLockedOp 集中处理；若无待恢复标记且已回到普通模式，明确告知未改动原系统代理
		var fbErr *tunFallbackError
		if errors.As(err, &fbErr) {
			if !fbErr.hadPendingRestore && st != nil && st.Running && !st.TunMode {
				msg := fmt.Sprintf("%v（原有系统代理设置未被改动）", fbErr.cause)
				proxyMu.Lock()
				proxyErr = msg
				proxyMu.Unlock()
				return st, fmt.Errorf("%s", msg)
			}
			return st, fbErr
		}
		return st, err
	}
	return st, err
}

// RelaunchAsAdmin 以管理员身份重启程序（支持重启后默认开启 TUN 模式）。
func (a *App) RelaunchAsAdmin(enableTun bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	proxyMu.Lock()
	wasRunning := proxyCoreRunningLocked()
	prof := proxyProfile
	proxyMu.Unlock()
	wasSys := proxySysOnFn(a)

	var prevTun, prevRestore bool
	if enableTun {
		if err := a.updateSettings(func(s *settings) {
			prevTun = s.TunMode
			prevRestore = s.RestoreSysProxyOnTunOff
			s.TunMode = true
			// A4：与 I1 对齐——运行中提权以当前系统代理状态覆写，停机态提权则保留尚未消费的待恢复标记
			if wasRunning {
				s.RestoreSysProxyOnTunOff = wasSys
			} else {
				s.RestoreSysProxyOnTunOff = s.RestoreSysProxyOnTunOff || wasSys
			}
		}); err != nil {
			return err
		}
	}

	if wasSys {
		_ = proxySetSysFn(a, false)
	}
	_, _ = a.StopProxy()

	cwd, _ := os.Getwd()
	if cwd == "" {
		cwd = filepath.Dir(exe)
	}
	// 保持单实例锁直到 ShellExecuteW 成功：UAC 停留期间杜绝无锁裸奔，取消 UAC 无需 re-acquire；
	// 取消时自动恢复原本运行中的代理与系统代理状态；新提权进程带 --handoff 重试等待旧实例释放锁后接棒（C11）。
	if err := relaunchElevatedFn(exe, os.Args[1:], cwd); err != nil {
		if enableTun {
			_ = a.updateSettings(func(s *settings) {
				s.TunMode = prevTun
				s.RestoreSysProxyOnTunOff = prevRestore
			})
		}
		if wasRunning && prof != "" {
			if _, startErr := a.StartProxy(prof); startErr == nil && wasSys {
				_ = proxySetSysFn(a, true)
			}
		}
		return err
	}

	releaseSingleInstance()
	a.quitting.Store(true)
	a.cancelLifecycle()
	if ctx := a.getContext(); ctx != nil {
		runtime.Quit(ctx)
	}
	return nil
}

// ResetTraffic 清零累计流量并同步落盘。
func (a *App) ResetTraffic() *ProxyStatus {
	proxyMu.Lock()
	totalUp, totalDown = 0, 0
	st := snapshotLocked()
	proxyMu.Unlock()
	flushTraffic()
	return st
}

// ProbeAllDelays 测当前运行节点配置里所有协议（hy2 / reality）的延迟。
func (a *App) ProbeAllDelays() (map[string]int, error) {
	proxyMu.Lock()
	cli := apiCli
	running := coreMgr != nil && coreMgr.Running()
	proxyMu.Unlock()
	if !running || cli == nil {
		return nil, fmt.Errorf("代理未启动")
	}
	names, err := cli.NodeNames()
	if err != nil {
		return nil, err
	}
	out := make(map[string]int, len(names))
	for _, n := range names {
		if ms, err := cli.Delay(n, ""); err == nil {
			out[n] = ms
		} else {
			out[n] = -1 // -1 表示测不通
		}
	}
	return out, nil
}
