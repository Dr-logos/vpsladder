package main

import (
	"context"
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

// ---- 本地代理运行时状态 ----
var (
	proxyOpMu    sync.Mutex // 串行化启停/切换/模式重启等长生命周期操作，防并发竞态（UX-09）
	proxyMu      sync.Mutex
	coreMgr      *core.Manager
	apiCli       *clash.Client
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

	activeRouteMode  = core.RouteModeRule
	activeTunMode    = false
	activeTunPending = false
	activeNodes      []string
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
)

// ProxyStatus 是给前端的运行状态快照。
type ProxyStatus struct {
	Running     bool       `json:"running"`
	Version     string     `json:"version"`
	MixedPort   int        `json:"mixedPort"`
	Up          int64      `json:"up"`
	Down        int64      `json:"down"`
	TotalUp     int64      `json:"totalUp"`
	TotalDown   int64      `json:"totalDown"`
	Connections int        `json:"connections"`
	Node        string     `json:"node"`
	Nodes       []string   `json:"nodes,omitempty"`
	Uptime      string     `json:"uptime"`
	Profile     string     `json:"profile"`
	LastProfile string     `json:"lastProfile,omitempty"`
	Error       string     `json:"error"`
	Samples     []int64    `json:"samples"`
	SysProxy    bool       `json:"sysProxy"`
	RouteMode   string     `json:"routeMode"`
	TunMode     bool       `json:"tunMode"`
	TunPending  bool       `json:"tunPending"`
	IsAdmin     bool       `json:"isAdmin"`
	ConnList    []ConnItem `json:"connList"`
}

// StartProxy 用已保存节点启动本地代理内核。
// 若启用了 TUN 模式，启动后立即执行 6 秒系统栈连通性自检，异常则自动关闭 TUN 并回滚到普通模式。
func (a *App) StartProxy(name string) (*ProxyStatus, error) {
	proxyOpMu.Lock()
	defer proxyOpMu.Unlock()
	return a.startProxyLockedOp(name)
}

func (a *App) startProxyLockedOp(name string) (*ProxyStatus, error) {
	_, tunStarted, routeMode, err := a.startProxyCore(name, true)
	if err != nil {
		aiEvent("error", "proxy_start_failed", map[string]any{"profile": name, "error": err.Error()})
		return nil, err
	}
	if tunStarted {
		if err := a.runTunWatchdog(
			routeMode,
			tunHealthCheck,
			func() { _, _ = a.stopProxyLockedOp() },
			func() { _, _, _, _ = a.startProxyCore(name, false) },
		); err != nil {
			return a.ProxyStatusNow(), err
		}
		a.saveLastProfile(name)
		aiEvent("info", "proxy_started", map[string]any{"profile": name, "tun": true, "routeMode": routeMode})
		return a.ProxyStatusNow(), nil
	}
	a.saveLastProfile(name)
	aiEvent("info", "proxy_started", map[string]any{"profile": name, "tun": false, "routeMode": routeMode})
	return a.ProxyStatusNow(), nil
}

// SwitchProxyProfile 在代理运行中一键平滑切换到另一台已保存节点（UX-09）：
// 保留既有系统代理与 TUN 开关，不触发多余 WinINET 闪烁；若新节点启动失败自动回滚回旧节点。
func (a *App) SwitchProxyProfile(name string) (*ProxyStatus, error) {
	proxyOpMu.Lock()
	defer proxyOpMu.Unlock()

	proxyMu.Lock()
	running := coreMgr != nil && coreMgr.Running()
	prevProf := proxyProfile
	proxyMu.Unlock()

	if !running {
		return a.startProxyLockedOp(name)
	}
	if prevProf == name {
		return a.ProxyStatusNow(), nil
	}

	wasSys := a.SystemProxyOn()
	// 仅停内核而不还原系统代理，尽量保持切换过程不触发无谓注册表抖动
	_, _ = a.stopProxyLockedOp()

	st, err := a.startProxyLockedOp(name)
	if err == nil {
		if wasSys && !st.TunMode {
			_ = a.SetSystemProxy(true)
			st = a.ProxyStatusNow()
		}
		return st, nil
	}

	// 新节点启动失败：尝试自动回滚到原节点，若回滚也失败则安全释放系统代理避免断网
	if prevProf != "" {
		if prevSt, rbErr := a.startProxyLockedOp(prevProf); rbErr == nil {
			if wasSys && !prevSt.TunMode {
				_ = a.SetSystemProxy(true)
			}
			return a.ProxyStatusNow(), fmt.Errorf("切换到 %s 失败（已自动回滚至 %s）：%w", name, prevProf, err)
		}
	}
	if wasSys {
		a.restoreSystemProxyIfOwned()
	}
	return a.ProxyStatusNow(), fmt.Errorf("切换到 %s 失败：%w", name, err)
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
// 自动用最新凭据/端口平滑重启本地内核，并保留既有系统代理与 TUN 状态（UX-13 / UX-14）。
func (a *App) restartActiveProfileAfterMutation(name string) {
	proxyOpMu.Lock()
	defer proxyOpMu.Unlock()

	proxyMu.Lock()
	running := coreMgr != nil && coreMgr.Running() && proxyProfile == name
	proxyMu.Unlock()
	if !running {
		return
	}
	wasSys := a.SystemProxyOn()
	_, _ = a.stopProxyLockedOp()
	st, err := a.startProxyLockedOp(name)
	if err != nil {
		if wasSys {
			a.restoreSystemProxyIfOwned()
		}
		return
	}
	if wasSys && !st.TunMode {
		_ = a.SetSystemProxy(true)
	}
}

func (a *App) startProxyCore(name string, allowTun bool) (*ProxyStatus, bool, string, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, false, "", err
	}
	p, err := svc.Get(name)
	if err != nil {
		return nil, false, "", err
	}

	proxyMu.Lock()
	defer proxyMu.Unlock()

	if coreMgr != nil && coreMgr.Running() {
		return snapshotLocked(), false, activeRouteMode, nil
	}

	// 每次启动优先从默认端口（2080 / 9090）重新分配，端口释放后自动恢复（UX-12）
	mixedPort, apiPort = allocateProxyPorts(portAllocator)

	mgr, err := core.New("")
	if err != nil {
		return nil, false, "", err
	}
	if _, err := mgr.Ensure(); err != nil {
		proxyErr = err.Error()
		return nil, false, "", err
	}
	gsPath, giPath := mgr.RulePaths()
	set := a.readSettings()
	routeMode := core.NormalizeRouteMode(set.RouteMode)
	enableTun := allowTun && set.TunMode && isAdmin()

	apiSecret, err := creds.Password(24)
	if err != nil {
		return nil, false, "", fmt.Errorf("生成本地 API 鉴权令牌失败：%w", err)
	}
	preferNode := currentNode
	cfg, err := core.BuildConfig(p.Plan, core.Options{
		MixedPort:   mixedPort,
		APIPort:     apiPort,
		APISecret:   apiSecret,
		Default:     preferNode,
		RouteMode:   routeMode,
		GeoSitePath: gsPath,
		GeoIPPath:   giPath,
		EnableTUN:   enableTun,
	})
	if err != nil {
		return nil, false, "", err
	}
	if err := mgr.WriteConfig(cfg); err != nil {
		return nil, false, "", err
	}
	if err := mgr.Start(); err != nil {
		proxyErr = err.Error()
		return nil, false, "", err
	}

	cli := clash.NewWithSecret(apiPort, apiSecret)
	coreMgr = mgr
	apiCli = cli
	activeRouteMode = routeMode
	activeTunMode = enableTun

	// clash_api 起来要几百毫秒，等它就绪再读当前节点
	if err := waitAPI(cli, 6*time.Second); err != nil {
		proxyErr = err.Error()
	}
	if node, err := cli.Current("proxy"); err == nil {
		currentNode = node
	}
	proxyProfile = p.Connection.Name
	activeNodes = nil
	if p.Plan.UseHy2 {
		activeNodes = append(activeNodes, "hy2")
	}
	if p.Plan.UseReality {
		activeNodes = append(activeNodes, "reality")
	}
	proxyErr = ""
	curUp, curDown, connCount = 0, 0, 0
	connList = nil
	downSamples = nil

	ctx, cancel := context.WithCancel(context.Background())
	stopTraffic = cancel
	go runTrafficLoop(ctx, cli)
	go runConnLoop(ctx, cli)

	time.Sleep(700 * time.Millisecond)
	return snapshotLocked(), enableTun, routeMode, nil
}

// StopProxy 停止本地代理内核并彻底清理运行时状态（UX-11）。
func (a *App) StopProxy() (*ProxyStatus, error) {
	proxyOpMu.Lock()
	defer proxyOpMu.Unlock()
	return a.stopProxyLockedOp()
}

func (a *App) stopProxyLockedOp() (*ProxyStatus, error) {
	proxyMu.Lock()
	if stopTraffic != nil {
		stopTraffic()
		stopTraffic = nil
	}
	mgr := coreMgr
	coreMgr = nil
	apiCli = nil
	prof := proxyProfile
	proxyProfile = ""
	currentNode = ""
	activeNodes = nil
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

// ProxyStatusNow 返回当前状态。
func (a *App) ProxyStatusNow() *ProxyStatus {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	return snapshotLocked()
}

func snapshotLocked() *ProxyStatus {
	st := &ProxyStatus{
		MixedPort:   mixedPort,
		Up:          curUp,
		Down:        curDown,
		TotalUp:     totalUp,
		TotalDown:   totalDown,
		Connections: connCount,
		Node:        currentNode,
		ConnList:    connList,
		Profile:     proxyProfile,
		LastProfile: lastProfile,
		Error:       proxyErr,
		RouteMode:   activeRouteMode,
		TunMode:     activeTunMode,
		TunPending:  activeTunPending,
		IsAdmin:     isAdmin(),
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
	if reg, err := readProxyRegistry(); err == nil {
		st.SysProxy = reg.Enable == 1 && reg.Server == fmt.Sprintf("127.0.0.1:%d", mixedPort)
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

// waitAPI 轮询 clash_api 直到可用。
func waitAPI(cli *clash.Client, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := cli.Current("proxy"); err == nil {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("clash_api 未就绪（端口 %d）", apiPort)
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

// SwitchProxyNode 切换当前出站节点（hy2 / reality）。
func (a *App) SwitchProxyNode(node string) (*ProxyStatus, error) {
	proxyMu.Lock()
	cli := apiCli
	running := coreMgr != nil && coreMgr.Running()
	proxyMu.Unlock()
	if !running || cli == nil {
		return nil, fmt.Errorf("代理未启动")
	}
	if node != "hy2" && node != "reality" {
		return nil, fmt.Errorf("未知节点 %q", node)
	}
	if err := cli.Select("proxy", node); err != nil {
		return nil, err
	}
	proxyMu.Lock()
	currentNode = node
	st := snapshotLocked()
	proxyMu.Unlock()
	return st, nil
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

// Disconnect 断开：如系统代理由本程序接管则先还原，再停内核。
func (a *App) Disconnect() *ProxyStatus {
	a.restoreSystemProxyIfOwned()
	st, _ := a.StopProxy()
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

// SetSystemProxy 打开/关闭系统代理。
func (a *App) SetSystemProxy(enable bool) error {
	if enable {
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
		return writeProxyRegistry(1, fmt.Sprintf("127.0.0.1:%d", mixedPort), systemProxyOverride)
	}
	if b, ok := readProxyBackup(); ok {
		_ = writeProxyRegistry(b.Enable, b.Server, b.Override)
		clearProxyBackup()
		return nil
	}
	return writeProxyRegistry(0, "", "")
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
	mode = core.NormalizeRouteMode(mode)
	s := a.readSettings()
	s.RouteMode = mode
	if err := a.writeSettings(s); err != nil {
		return nil, err
	}

	proxyMu.Lock()
	activeRouteMode = mode
	running := coreMgr != nil && coreMgr.Running()
	prof := proxyProfile
	proxyMu.Unlock()

	if !running || prof == "" {
		return a.ProxyStatusNow(), nil
	}
	wasSys := a.SystemProxyOn()
	_, _ = a.StopProxy()
	st, err := a.StartProxy(prof)
	if err != nil {
		return nil, err
	}
	if wasSys {
		_ = a.SetSystemProxy(true)
		st = a.ProxyStatusNow()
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
	if enable && !isAdmin() {
		return nil, fmt.Errorf("NEED_ADMIN:TUN 模式需要管理员权限以创建虚拟网卡（wintun）")
	}
	s := a.readSettings()
	s.TunMode = enable
	if err := a.writeSettings(s); err != nil {
		return nil, err
	}

	proxyMu.Lock()
	activeTunMode = enable
	activeTunPending = false
	running := coreMgr != nil && coreMgr.Running()
	prof := proxyProfile
	proxyMu.Unlock()

	if enable {
		// TUN 已从系统底层接管流量，如当前开了自有 WinINET 系统代理则先释放避免双层代理
		a.restoreSystemProxyIfOwned()
	}
	if !running || prof == "" {
		return a.ProxyStatusNow(), nil
	}
	_, _ = a.StopProxy()
	return a.StartProxy(prof)
}

// RelaunchAsAdmin 以管理员身份重启程序（支持重启后默认开启 TUN 模式）。
func (a *App) RelaunchAsAdmin(enableTun bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	s := a.readSettings()
	prevTun := s.TunMode
	if enableTun {
		s.TunMode = true
		if err := a.writeSettings(s); err != nil {
			return err
		}
	}

	proxyMu.Lock()
	wasRunning := coreMgr != nil && coreMgr.Running()
	prof := proxyProfile
	proxyMu.Unlock()
	wasSys := a.SystemProxyOn()

	a.restoreSystemProxyIfOwned()
	_, _ = a.StopProxy()

	cwd, _ := os.Getwd()
	if cwd == "" {
		cwd = filepath.Dir(exe)
	}
	// 保持单实例锁直到 ShellExecuteW 成功：UAC 停留期间杜绝无锁裸奔，取消 UAC 无需 re-acquire；
	// 取消时自动恢复原本运行中的代理与系统代理状态；新提权进程带 --handoff 重试等待旧实例释放锁后接棒（C11）。
	if err := relaunchElevated(exe, os.Args[1:], cwd); err != nil {
		if enableTun {
			s.TunMode = prevTun
			_ = a.writeSettings(s)
		}
		if wasRunning && prof != "" {
			if _, startErr := a.StartProxy(prof); startErr == nil && wasSys {
				_ = a.SetSystemProxy(true)
			}
		}
		return err
	}

	releaseSingleInstance()
	a.quitting = true
	if a.ctx != nil {
		runtime.Quit(a.ctx)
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
