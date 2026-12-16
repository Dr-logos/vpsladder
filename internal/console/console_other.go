//go:build !windows

// Package console 在非 Windows 平台上无需处理编码。
package console

// Init 是空操作。
func Init() {}
