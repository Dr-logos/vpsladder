package main

import (
	"encoding/json"
	"os"
	"path/filepath"

	"vpsladder/internal/core"
)

// 关闭窗口时的行为
const (
	closeToTray = "tray"
	closeQuit   = "quit"
)

type settings struct {
	CloseAction string `json:"closeAction"` // tray | quit
	RouteMode   string `json:"routeMode"`   // rule（默认智能分流）| global（全局代理）
	TunMode     bool   `json:"tunMode"`     // TUN 虚拟网卡模式（需管理员）
}

func (a *App) settingsPath() (string, error) {
	svc, err := a.ensure()
	if err != nil {
		return "", err
	}
	return filepath.Join(svc.Store.Root, "settings.json"), nil
}

func (a *App) readSettings() settings {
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
	return s
}

func (a *App) writeSettings(s settings) error {
	s.RouteMode = core.NormalizeRouteMode(s.RouteMode)
	path, err := a.settingsPath()
	if err != nil {
		return err
	}
	body, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, body, 0o600)
}

// CloseAction 返回关闭窗口时的行为：tray（默认）或 quit。
func (a *App) CloseAction() string { return a.readSettings().CloseAction }

// SetCloseAction 设置关闭窗口时的行为。
func (a *App) SetCloseAction(action string) error {
	if action != closeQuit {
		action = closeToTray
	}
	s := a.readSettings()
	s.CloseAction = action
	return a.writeSettings(s)
}

// RouteMode 返回当前保存的分流模式（rule / global）。
func (a *App) RouteMode() string { return a.readSettings().RouteMode }

// TunMode 返回当前保存的 TUN 模式开关。
func (a *App) TunMode() bool { return a.readSettings().TunMode }

// IsAdmin 返回当前进程是否已具备管理员权限。
func (a *App) IsAdmin() bool { return isAdmin() }
