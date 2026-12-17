//go:build windows

package core

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// CREATE_NO_WINDOW：子进程不分配控制台窗口。
// 只设 HideWindow 不够——GUI 程序调起控制台程序时仍会先闪一个黑框。
const (
	createNoWindow                 = 0x08000000
	processQueryLimitedInformation = 0x1000
)

var (
	// SEC-01: 强制仅从 System32 加载系统 DLL，消除 CWE-427 侧加载风险
	modKernel32                 = windows.NewLazySystemDLL("kernel32.dll")
	procOpenProcess             = modKernel32.NewProc("OpenProcess")
	procQueryFullProcessImgName = modKernel32.NewProc("QueryFullProcessImageNameW")
	procCloseHandle             = modKernel32.NewProc("CloseHandle")
)

func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
}

// isSingBoxProcess 确认指定 PID 对应的映像确为 sing-box.exe，防止 PID 复用误杀无关进程。
func isSingBoxProcess(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if h == 0 {
		return false
	}
	defer procCloseHandle.Call(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r1, _, _ := procQueryFullProcessImgName.Call(
		h,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 0 || size == 0 {
		return false
	}
	name := strings.ToLower(filepath.Base(syscall.UTF16ToString(buf[:size])))
	return name == "sing-box.exe"
}

// CoreProcessAlive 报告 pid 对应的进程是否确为 sing-box.exe（供 AI 状态接口使用）。
func CoreProcessAlive(pid int) bool { return isSingBoxProcess(pid) }

// attachKillOnCloseJob 将临时测速子进程绑定到带 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE 的 Windows Job Object（R2）：
// 即使主程序被任务管理器强杀或崩溃，操作系统内核关闭句柄时也会自动终止临时 sing-box.exe，杜绝孤儿进程残留。
// 若运行在受限嵌套 Job 环境中导致绑定失败，返回非 nil error 供上层记录脱敏告警日志并优雅回退至显式 Kill + 启动清理。
func attachKillOnCloseJob(pid int) (func(), error) {
	noop := func() {}
	if pid <= 0 {
		return noop, fmt.Errorf("无效进程 PID：%d", pid)
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return noop, fmt.Errorf("CreateJobObject 失败：%w", err)
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		_ = windows.CloseHandle(job)
		return noop, fmt.Errorf("SetInformationJobObject 失败：%w", err)
	}
	hProc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return noop, fmt.Errorf("OpenProcess 失败：%w", err)
	}
	defer windows.CloseHandle(hProc)
	if err := windows.AssignProcessToJobObject(job, hProc); err != nil {
		_ = windows.CloseHandle(job)
		return noop, fmt.Errorf("AssignProcessToJobObject 失败：%w", err)
	}
	return func() {
		_ = windows.CloseHandle(job)
	}, nil
}
