//go:build windows

package main

import (
	_ "embed"
	"fmt"
	"time"

	"fyne.io/systray"
	"github.com/wailsapp/wails/v2/pkg/runtime"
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

var tray trayItems

// startTray 在独立 goroutine 里跑托盘消息循环，失败不影响主窗口。
func (a *App) startTray() {
	go func() {
		defer func() { _ = recover() }()
		systray.Run(a.onTrayReady, func() {})
	}()
}

func (a *App) onTrayReady() {
	systray.SetIcon(trayIcon)
	systray.SetTitle("vpsladder")
	systray.SetTooltip("vpsladder · 未连接")

	tray.show = systray.AddMenuItem("显示窗口", "打开主界面")
	tray.status = systray.AddMenuItem("未连接", "")
	tray.status.Disable()
	systray.AddSeparator()
	tray.toggle = systray.AddMenuItem("启动代理", "")
	tray.sysProxy = systray.AddMenuItemCheckbox("系统代理", "接管 Windows 系统代理", false)
	tray.autostart = systray.AddMenuItemCheckbox("开机自启", "登录后自动在托盘运行", autostartEnabled())
	systray.AddSeparator()
	tray.quit = systray.AddMenuItem("退出", "退出并停止代理")

	go a.trayLoop()
}

const trayActionCooldown = 1500 * time.Millisecond

func trayCooldownAllow(last, now time.Time, cooldown time.Duration) bool {
	return last.IsZero() || now.Sub(last) >= cooldown
}

func (a *App) trayLoop() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var (
		lastToggle    time.Time
		lastSysProxy  time.Time
		lastAutostart time.Time
	)
	for {
		select {
		case <-tray.show.ClickedCh:
			if a.ctx != nil {
				runtime.WindowShow(a.ctx)
			}
		case <-tray.toggle.ClickedCh:
			if !trayCooldownAllow(lastToggle, time.Now(), trayActionCooldown) {
				continue
			}
			a.trayToggleProxy()
			a.trayRefresh()
			lastToggle = time.Now()
		case <-tray.sysProxy.ClickedCh:
			if !trayCooldownAllow(lastSysProxy, time.Now(), trayActionCooldown) {
				continue
			}
			a.trayToggleSysProxy()
			a.trayRefresh()
			lastSysProxy = time.Now()
		case <-tray.autostart.ClickedCh:
			if !trayCooldownAllow(lastAutostart, time.Now(), trayActionCooldown) {
				continue
			}
			a.trayToggleAutostart()
			lastAutostart = time.Now()
		case <-tray.quit.ClickedCh:
			a.quitting = true
			if a.ctx != nil {
				runtime.Quit(a.ctx)
			}
			systray.Quit()
			return
		case <-ticker.C:
			a.trayRefresh()
		}
	}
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
		tray.sysProxy.Uncheck()
		return
	}
	_ = a.SetSystemProxy(!st.SysProxy)
}

func (a *App) trayRefresh() {
	defer func() { _ = recover() }()
	if tray.status == nil {
		return
	}
	st := a.ProxyStatusNow()
	if st == nil || !st.Running {
		tray.status.SetTitle("未连接")
		tray.toggle.SetTitle("启动代理")
		tray.sysProxy.Uncheck()
		systray.SetTooltip("vpsladder · 未连接")
		return
	}
	title := fmt.Sprintf("↓ %s/s  ↑ %s/s", humanBytes(st.Down), humanBytes(st.Up))
	tray.status.SetTitle(title)
	tray.toggle.SetTitle("停止代理")
	if st.SysProxy {
		tray.sysProxy.Check()
	} else {
		tray.sysProxy.Uncheck()
	}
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
	systray.SetTooltip(fmt.Sprintf("vpsladder · %s\n%s · %s", title, label, modeLabel))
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
	if want {
		tray.autostart.Check()
	} else {
		tray.autostart.Uncheck()
	}
}
