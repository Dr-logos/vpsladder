package main

import (
	"os"
	"testing"
)

// TestMain 强制为整个 desktop 测试进程设置隔离的临时 VPSLADDER_HOME，
// 防止任意单测在未显式调用 t.Setenv 时向真实用户数据目录的 events.jsonl / settings.json 写入测试数据。
func TestMain(m *testing.M) {
	tmpHome, err := os.MkdirTemp("", "vpsladder-desktop-test-*")
	if err == nil {
		_ = os.Setenv("VPSLADDER_HOME", tmpHome)
	}
	code := m.Run()
	if tmpHome != "" {
		_ = os.RemoveAll(tmpHome)
	}
	os.Exit(code)
}
