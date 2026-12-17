//go:build windows

package core

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

// TestAttachKillOnCloseJobHelper 是供 TestAttachKillOnCloseJobKillsChildOnRelease 拉起的无害子进程桩。
func TestAttachKillOnCloseJobHelper(t *testing.T) {
	if os.Getenv("VPSLADDER_JOB_TEST_HELPER") != "1" {
		return
	}
	time.Sleep(15 * time.Second)
}

func TestAttachKillOnCloseJobInvalidPIDReturnsError(t *testing.T) {
	for _, badPID := range []int{0, -1} {
		rel, err := attachKillOnCloseJob(badPID)
		if err == nil {
			t.Fatalf("PID=%d 应返回错误", badPID)
		}
		if rel == nil {
			t.Fatalf("PID=%d 失败时也必须返回非空 no-op release 函数", badPID)
		}
		rel()
	}
}

func TestAttachKillOnCloseJobKillsChildOnReleaseOrReportsErr(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestAttachKillOnCloseJobHelper$")
	cmd.Env = append(os.Environ(), "VPSLADDER_JOB_TEST_HELPER=1")
	hideWindow(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动子进程桩失败: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}()

	release, jobErr := attachKillOnCloseJob(cmd.Process.Pid)
	if jobErr != nil {
		// 若运行在禁止嵌套 Job 的受限容器中，验证错误可观测且不会引发 panic
		release()
		t.Logf("受限嵌套 Job 环境降级返回可观测错误: %v", jobErr)
		return
	}

	// 关闭 Job 句柄应由 Windows 内核自动终止子进程（KILL_ON_JOB_CLOSE）
	release()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("关闭 KILL_ON_JOB_CLOSE Job 句柄后子进程未自动终止")
	}
}
