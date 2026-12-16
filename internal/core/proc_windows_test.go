//go:build windows

package core

import (
	"os"
	"syscall"
	"testing"
)

func hiddenAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}

// TestIsSingBoxProcessRejectsNonSingBox 验证不会把测试进程或非法 PID 误判为 sing-box.exe。
func TestIsSingBoxProcessRejectsNonSingBox(t *testing.T) {
	if isSingBoxProcess(0) || isSingBoxProcess(-1) {
		t.Fatal("非法 PID 不应被判定为 sing-box.exe")
	}
	if isSingBoxProcess(os.Getpid()) {
		t.Fatal("当前 go test 进程不应被判定为 sing-box.exe")
	}
}
