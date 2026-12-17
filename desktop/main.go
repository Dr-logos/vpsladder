// vpsladder 桌面端入口。
package main

import (
	"embed"
	"os"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
)

//go:embed all:frontend/dist
var assets embed.FS

const (
	handoffFlag        = "--handoff"
	nativeTrayMenuFlag = "--native-tray-menu"
)

func startHidden() bool {
	for _, a := range os.Args[1:] {
		if a == "--minimized" {
			return true
		}
	}
	return false
}

func forceNativeTrayMenuFlag() bool {
	for _, a := range os.Args[1:] {
		if a == nativeTrayMenuFlag {
			return true
		}
	}
	return false
}

// filterRelaunchArgs 跨 UAC 提权或自重启边界时仅按白名单透传已知参数（SEC-10 / C11）。
func filterRelaunchArgs(args []string, addHandoff bool) []string {
	hasMin := false
	hasHandoff := addHandoff
	hasNativeTray := false
	for _, a := range args {
		switch a {
		case "--minimized":
			hasMin = true
		case handoffFlag:
			hasHandoff = true
		case nativeTrayMenuFlag:
			hasNativeTray = true
		}
	}
	var out []string
	if hasMin {
		out = append(out, "--minimized")
	}
	if hasNativeTray {
		out = append(out, nativeTrayMenuFlag)
	}
	if hasHandoff {
		out = append(out, handoffFlag)
	}
	return out
}

func main() {
	if !acquireSingleInstance() {
		return
	}

	app := NewApp()
	app.startTray()
	err := wails.Run(&options.App{
		Title:            "vpsladder",
		StartHidden:      startHidden(),
		Width:            1100,
		Height:           680,
		MinWidth:         960,
		MinHeight:        600,
		DisableResize:    false,
		Frameless:        false,
		BackgroundColour: &options.RGBA{R: 10, G: 13, B: 20, A: 1},
		AssetServer:      &assetserver.Options{Assets: assets},
		OnStartup:        app.startup,
		OnBeforeClose:    app.beforeClose,
		OnShutdown:       app.shutdown,
		Bind:             []any{app},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			DisableWindowIcon:    false,
			Theme:                windows.Dark,
		},
	})
	if err != nil {
		println("vpsladder 启动失败:", err.Error())
	}
}
