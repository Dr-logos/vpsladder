//go:build windows

// Package console 处理 Windows 控制台编码，避免中文乱码。
package console

import "golang.org/x/sys/windows"

// Init 把控制台输入输出切到 UTF-8。
func Init() {
	_ = windows.SetConsoleOutputCP(65001)
	_ = windows.SetConsoleCP(65001)
}
