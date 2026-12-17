package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"vpsladder/internal/core"
	"vpsladder/internal/model"
)

// 关闭窗口时的行为
const (
	closeToTray       = "tray"
	closeQuit         = "quit"
	maxTunNoticeCount = 3
)

func clampTunNoticeCount(n int) int {
	if n < 0 {
		return 0
	}
	if n > maxTunNoticeCount {
		return maxTunNoticeCount
	}
	return n
}

// settingsMu 串行化 settings.json 的读-改-写，防止异步协议自动回退与用户操作并发覆盖字段（R7）。
var settingsMu sync.Mutex

type settings struct {
	CloseAction             string            `json:"closeAction"`                       // tray | quit
	RouteMode               string            `json:"routeMode"`                         // rule（默认智能分流）| global（全局代理）
	TunMode                 bool              `json:"tunMode"`                           // TUN 虚拟网卡模式（需管理员）
	TunNoticeCount          int               `json:"tunNoticeCount,omitempty"`          // 已确认的 TUN 风险提示次数（0–3）
	NativeTrayMenu          bool              `json:"nativeTrayMenu,omitempty"`          // 可选回退：true 时恢复 Windows 原生托盘右键菜单
	RestoreSysProxyOnTunOff bool              `json:"restoreSysProxyOnTunOff,omitempty"` // R1：开启 TUN 前是否由本程序接管系统代理，关闭/回滚 TUN 后对称恢复
	LastProfile             string            `json:"lastProfile,omitempty"`             // 上次启动使用的节点名（UX-07）
	Protocols               map[string]string `json:"protocols,omitempty"`               // 按节点保存首选协议：profileName -> "reality" | "hy2"
	LastProtocol            string            `json:"lastProtocol,omitempty"`            // 全局兜底协议偏好
}

func (a *App) settingsPath() (string, error) {
	svc, err := a.ensure()
	if err != nil {
		return "", err
	}
	return filepath.Join(svc.Store.Root, "settings.json"), nil
}

func (a *App) readSettingsUnlocked() settings {
	s := settings{
		CloseAction: closeToTray,
		RouteMode:   core.RouteModeRule,
	}
	path, err := a.settingsPath()
	if err != nil {
		return s
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return s
	}
	_ = json.Unmarshal(body, &s)
	if s.CloseAction != closeQuit {
		s.CloseAction = closeToTray
	}
	s.RouteMode = core.NormalizeRouteMode(s.RouteMode)
	s.TunNoticeCount = clampTunNoticeCount(s.TunNoticeCount)
	return s
}

func (a *App) writeSettingsUnlocked(s settings) error {
	s.RouteMode = core.NormalizeRouteMode(s.RouteMode)
	s.TunNoticeCount = clampTunNoticeCount(s.TunNoticeCount)
	path, err := a.settingsPath()
	if err != nil {
		return err
	}
	body, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return os.WriteFile(path, body, 0o600)
	}
	return nil
}

func (a *App) readSettings() settings {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	return a.readSettingsUnlocked()
}

func (a *App) writeSettings(s settings) error {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	return a.writeSettingsUnlocked(s)
}

// updateSettings 在 settingsMu 互斥锁下执行原子读-改-写（R7）。
func (a *App) updateSettings(mut func(*settings)) error {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	s := a.readSettingsUnlocked()
	mut(&s)
	return a.writeSettingsUnlocked(s)
}

// CloseAction 返回关闭窗口时的行为：tray（默认）或 quit。
func (a *App) CloseAction() string { return a.readSettings().CloseAction }

// SetCloseAction 设置关闭窗口时的行为。
func (a *App) SetCloseAction(action string) error {
	if action != closeQuit {
		action = closeToTray
	}
	return a.updateSettings(func(s *settings) {
		s.CloseAction = action
	})
}

// RouteMode 返回当前保存的分流模式（rule / global）。
func (a *App) RouteMode() string { return a.readSettings().RouteMode }

// TunMode 返回当前保存的 TUN 模式开关。
func (a *App) TunMode() bool { return a.readSettings().TunMode }

// TunNoticeCount 返回用户已确认的 TUN 风险提示次数（范围 0–3）。
func (a *App) TunNoticeCount() int { return a.readSettings().TunNoticeCount }

// ConfirmTunNotice 记录一次 TUN 风险提示确认（上限封顶为 3）；仅持有 settingsMu，不与 proxyOpMu 形成锁环。
func (a *App) ConfirmTunNotice() (int, error) {
	var next int
	err := a.updateSettings(func(s *settings) {
		s.TunNoticeCount = clampTunNoticeCount(s.TunNoticeCount + 1)
		next = s.TunNoticeCount
	})
	if err != nil {
		return 0, err
	}
	return next, nil
}

// IsAdmin 返回当前进程是否已具备管理员权限。
func (a *App) IsAdmin() bool { return isAdmin() }

// LastProfile 返回上次成功启动代理时记录的节点名。
func (a *App) LastProfile() string { return a.readSettings().LastProfile }

// validProtocol 校验协议标识是否合法。
func validProtocol(proto string) bool {
	return proto == "reality" || proto == "hy2"
}

// planSupportsProtocol 判断节点配置是否启用了指定协议。
func planSupportsProtocol(p model.Plan, proto string) bool {
	switch proto {
	case "reality":
		return p.UseReality
	case "hy2":
		return p.UseHy2
	default:
		return false
	}
}

// preferredProtocolForPlan 按「该节点已保存偏好 → 全局上次偏好 → REALITY 优先 → Hysteria2」解析启动默认协议。
func preferredProtocolForPlan(p model.Plan, profName string, saved map[string]string, lastProto string) string {
	if profName != "" && saved != nil {
		if want := saved[profName]; validProtocol(want) && planSupportsProtocol(p, want) {
			return want
		}
	}
	if validProtocol(lastProto) && planSupportsProtocol(p, lastProto) {
		return lastProto
	}
	if p.UseReality {
		return "reality"
	}
	if p.UseHy2 {
		return "hy2"
	}
	return ""
}

func (a *App) saveProfileProtocol(profName, proto string) error {
	if !validProtocol(proto) {
		return fmt.Errorf("未知协议 %q", proto)
	}
	var changed bool
	err := a.updateSettings(func(s *settings) {
		if s.Protocols == nil {
			s.Protocols = make(map[string]string)
		}
		if s.LastProtocol != proto {
			s.LastProtocol = proto
			changed = true
		}
		if profName != "" && s.Protocols[profName] != proto {
			s.Protocols[profName] = proto
			changed = true
		}
	})
	proxyMu.Lock()
	if savedProtocols == nil {
		savedProtocols = make(map[string]string)
	}
	if profName != "" {
		savedProtocols[profName] = proto
	}
	savedLastProtocol = proto
	proxyMu.Unlock()
	if !changed {
		return nil
	}
	return err
}

// SetProfileProtocol 设置指定节点的首选协议并持久化：
// - 若该节点当前正在运行，立即经 clash_api 无缝热切换（无需停止代理）；
// - 若当前未运行（或运行的是其它节点），仅保存偏好供该节点下次启动时自动生效。
func (a *App) SetProfileProtocol(name, proto string) (*ProxyStatus, error) {
	if !validProtocol(proto) {
		return nil, fmt.Errorf("未知协议 %q", proto)
	}
	if name == "" {
		return nil, fmt.Errorf("请先选择一个节点")
	}
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	p, err := svc.Get(name)
	if err != nil {
		return nil, err
	}
	if !planSupportsProtocol(p.Plan, proto) {
		return nil, fmt.Errorf("节点 %s 未启用 %s 协议", name, protoDisplayName(proto))
	}
	if a.isProfileRunning(name) {
		return a.SwitchProxyNode(proto)
	}
	if err := a.saveProfileProtocol(name, proto); err != nil {
		return nil, err
	}
	aiEvent("info", "profile_protocol_saved", map[string]any{"profile": name, "protocol": proto, "running": false})
	return a.ProxyStatusNow(), nil
}

func protoDisplayName(proto string) string {
	switch proto {
	case "reality":
		return "VLESS-REALITY"
	case "hy2":
		return "Hysteria2"
	default:
		return proto
	}
}

func (a *App) saveLastProfile(name string) {
	if name == "" {
		return
	}
	proxyMu.Lock()
	lastProfile = name
	proxyMu.Unlock()
	_ = a.updateSettings(func(s *settings) {
		s.LastProfile = name
	})
}

// preferredProfileName 按「当前运行节点 → 上次使用节点 → 列表首个节点」选择默认目标节点。
func preferredProfileName(profs []model.Profile, runningProfile, lastProfile string) string {
	has := func(target string) bool {
		if target == "" {
			return false
		}
		for _, p := range profs {
			if p.Connection.Name == target {
				return true
			}
		}
		return false
	}
	if has(runningProfile) {
		return runningProfile
	}
	if has(lastProfile) {
		return lastProfile
	}
	if len(profs) > 0 {
		return profs[0].Connection.Name
	}
	return ""
}

func (a *App) resolvePreferredProfile() string {
	svc, err := a.ensure()
	if err != nil {
		return ""
	}
	profs, err := svc.List()
	if err != nil || len(profs) == 0 {
		return ""
	}
	proxyMu.Lock()
	running := ""
	if coreMgr != nil && coreMgr.Running() {
		running = proxyProfile
	}
	proxyMu.Unlock()
	return preferredProfileName(profs, running, a.readSettings().LastProfile)
}
