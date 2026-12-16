//go:build !windows

package main

import "fmt"

func isAdmin() bool { return false }

func relaunchElevated(_ string, _ []string, _ string) error {
	return fmt.Errorf("当前平台不支持图形化 UAC 提权")
}
