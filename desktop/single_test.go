//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// 两个句柄先后创建同一个名字：第二次必须拿到 ERROR_ALREADY_EXISTS（单实例判定依赖这个）。
func TestSingleInstanceMutexAlreadyExists(t *testing.T) {
	name := fmt.Sprintf("Local\\vpsladder-test-%d", os.Getpid())
	h, err := createAppMutex(name)
	if err != nil {
		t.Fatalf("第一次 createAppMutex 失败: %v", err)
	}
	defer windows.CloseHandle(h)

	h2, err := createAppMutex(name)
	if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		t.Fatalf("第二次创建应返回 ERROR_ALREADY_EXISTS，实际 %v", err)
	}
	if h2 == 0 {
		t.Fatal("ERROR_ALREADY_EXISTS 时应返回有效句柄")
	}
	_ = windows.CloseHandle(h2)
}

// 安全描述符必须能正常解析（含 Medium 完整性标签）；解析失败会退回默认描述符，
// 那样“管理员实例 + 普通双击”的老问题就会复现。
func TestAppMutexSDDLParses(t *testing.T) {
	sddl := appMutexSDDL()
	t.Logf("SDDL = %s", sddl)
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("SDDL 解析失败: %v", err)
	}
	if sd == nil {
		t.Fatal("SDDL 解析结果为空")
	}
	if s := sd.String(); s == "" {
		t.Fatal("安全描述符转回 SDDL 为空")
	}
}

// 用户目录下的锁文件是“每用户单实例”的主依据，必须真的独占：第二个句柄拿不到锁，
// 释放后要能重新拿到。
func TestInstanceLockFileIsExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "instance.lock")

	f, ok, err := tryLockFile(path)
	if err != nil || !ok {
		t.Fatalf("第一次加锁应成功: ok=%v err=%v", ok, err)
	}
	if f2, ok2, err2 := tryLockFile(path); err2 != nil || ok2 || f2 != nil {
		t.Fatalf("第二次加锁应被拒绝: f=%v ok=%v err=%v", f2, ok2, err2)
	}

	unlockAndCloseFile(f)

	f3, ok3, err3 := tryLockFile(path)
	if err3 != nil || !ok3 {
		t.Fatalf("解锁后应能重新加锁: ok=%v err=%v", ok3, err3)
	}
	unlockAndCloseFile(f3)
}

// 验证 --handoff 交接重试：旧实例延迟释放后新实例成功接棒，普通启动不等待直接失败（C11）。
func TestAcquireWithRetryHandoff(t *testing.T) {
	// 1. 普通启动（handoff=false）立即失败，仅尝试 1 次
	var calls int32
	if acquireWithRetry(func() bool {
		atomic.AddInt32(&calls, 1)
		return false
	}, false, time.Second, 10*time.Millisecond) {
		t.Fatal("非 handoff 失败时不应返回 true")
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("非 handoff 应只尝试 1 次，实际 %d", got)
	}

	// 2. handoff 模式下第 3 次释放后成功接棒
	atomic.StoreInt32(&calls, 0)
	if !acquireWithRetry(func() bool {
		return atomic.AddInt32(&calls, 1) >= 3
	}, true, 500*time.Millisecond, 10*time.Millisecond) {
		t.Fatal("handoff 模式下旧实例释放后应成功接棒")
	}

	// 3. handoff 超时仍未释放时返回 false
	if acquireWithRetry(func() bool { return false }, true, 40*time.Millisecond, 10*time.Millisecond) {
		t.Fatal("handoff 超时后应返回 false")
	}
}

// 验证 releaseSingleInstance 线程安全、LIFO 释放且幂等可重入（C10）。
func TestReleaseSingleInstanceLIFOAndIdempotent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "instance.lock")
	f, ok, err := tryLockFile(path)
	if err != nil || !ok {
		t.Fatalf("tryLockFile: ok=%v err=%v", ok, err)
	}
	name := fmt.Sprintf("Local\\vpsladder-lifo-test-%d", os.Getpid())
	h, err := createAppMutex(name)
	if err != nil {
		unlockAndCloseFile(f)
		t.Fatalf("createAppMutex: %v", err)
	}

	singleMu.Lock()
	instanceLockFile = f
	mutexHandle = h
	singleMu.Unlock()

	releaseSingleInstance()
	// 重复调用必须安全幂等
	releaseSingleInstance()

	// 释放后两把锁都必须可重新获取
	f2, ok2, err2 := tryLockFile(path)
	if err2 != nil || !ok2 {
		t.Fatalf("释放后锁文件应可重新获取: ok=%v err=%v", ok2, err2)
	}
	unlockAndCloseFile(f2)

	h2, err2 := createAppMutex(name)
	if err2 != nil {
		if h2 != 0 {
			_ = windows.CloseHandle(h2)
		}
		t.Fatalf("释放后互斥量应可重新创建（无 ERROR_ALREADY_EXISTS）: %v", err2)
	}
	_ = windows.CloseHandle(h2)
}

// 验证 sameExecutable 使用 PROCESS_QUERY_LIMITED_INFORMATION + os.SameFile 正确匹配当前进程（C8）。
func TestSameExecutableMatchesCurrentProcess(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(exe)
	if err != nil {
		t.Fatal(err)
	}
	if !sameExecutable(exe, info, uint32(os.Getpid())) {
		t.Fatalf("sameExecutable 未匹配当前测试进程 PID=%d exe=%s", os.Getpid(), exe)
	}
	if sameExecutable(exe, info, 0) {
		t.Fatal("PID=0 不应匹配")
	}
}

// 验证跨 UAC / 重启参数白名单仅放行 --minimized 与 --handoff（SEC-10 / C11）。
func TestFilterRelaunchArgsAllowlist(t *testing.T) {
	got := filterRelaunchArgs([]string{"--evil", "--minimized", "foo bar", "--minimized"}, true)
	want := []string{"--minimized", "--handoff"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filterRelaunchArgs = %v，期望 %v", got, want)
	}
	got2 := filterRelaunchArgs([]string{"--unknown"}, false)
	if len(got2) != 0 {
		t.Fatalf("未知参数应全部过滤，实际 %v", got2)
	}
}
