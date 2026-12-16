//go:build windows

package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows/registry"
)

const (
	autostartName = "vpsladder"
	runKeyPath    = `Software\Microsoft\Windows\CurrentVersion\Run`
)

// autostartEnabled 读取 HKCU\Run 里是否登记了本程序。
func autostartEnabled() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetStringValue(autostartName)
	return err == nil && v != ""
}

// setAutostart 写入或删除开机自启项。
func setAutostart(enable bool) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if enable {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		return k.SetStringValue(autostartName, fmt.Sprintf(`"%s" --minimized`, exe))
	}
	if err := k.DeleteValue(autostartName); err != nil && err != registry.ErrNotExist {
		return err
	}
	return nil
}
