//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"vpsladder/internal/store"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const ieRegPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

func runRegQuery() (proxyReg, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, ieRegPath, registry.QUERY_VALUE)
	if err != nil {
		return proxyReg{}, err
	}
	defer k.Close()
	enable, _, _ := k.GetIntegerValue("ProxyEnable")
	server, _, _ := k.GetStringValue("ProxyServer")
	return proxyReg{Enable: int(enable), Server: server}, nil
}

func writeProxyRegistry(enable int, server, override string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, ieRegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.SetDWordValue("ProxyEnable", uint32(enable)); err != nil {
		return err
	}
	if server != "" {
		if err := k.SetStringValue("ProxyServer", server); err != nil {
			return err
		}
	}
	if override != "" {
		if err := k.SetStringValue("ProxyOverride", override); err != nil {
			return err
		}
	}
	notifyProxyChanged()
	return nil
}

// notifyProxyChanged 让 WinINET 立刻重读设置，否则要等程序重启才生效。
// SEC-01: 使用 windows.NewLazySystemDLL 强制从 System32 加载 wininet.dll，防范 CWE-427 侧加载劫持。
func notifyProxyChanged() {
	const (
		internetOptionSettingsChanged = 39
		internetOptionRefresh         = 37
	)
	wininet := windows.NewLazySystemDLL("wininet.dll")
	setOption := wininet.NewProc("InternetSetOptionW")
	_, _, _ = setOption.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = setOption.Call(0, internetOptionRefresh, 0, 0)
}

// ---- 系统代理原始设置备份 ----

type proxyBackup struct {
	Enable   int    `json:"enable"`
	Server   string `json:"server"`
	Override string `json:"override"`
}

func proxyBackupPath() string {
	if root, err := store.ResolveRoot(); err == nil {
		return filepath.Join(root, "proxy-backup.json")
	}
	return filepath.Join(os.Getenv("LOCALAPPDATA"), "vpsladder", "proxy-backup.json")
}

func readProxyBackup() (proxyBackup, bool) {
	var b proxyBackup
	body, err := os.ReadFile(proxyBackupPath())
	if err != nil {
		return b, false
	}
	if json.Unmarshal(body, &b) != nil {
		return b, false
	}
	return b, true
}

func writeProxyBackup(b proxyBackup) {
	path := proxyBackupPath()
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	body, _ := json.Marshal(b)
	_ = os.WriteFile(path, body, 0o600)
}

func clearProxyBackup() { _ = os.Remove(proxyBackupPath()) }

func readProxyOverride() string {
	k, err := registry.OpenKey(registry.CURRENT_USER, ieRegPath, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, _ := k.GetStringValue("ProxyOverride")
	return v
}
