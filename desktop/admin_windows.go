//go:build windows

package main

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// isAdmin 返回当前进程是否具备 Windows 管理员（提权）权限。
func isAdmin() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// relaunchElevated 通过 Windows UAC（ShellExecuteW "runas"）以管理员身份重新拉起程序。
func relaunchElevated(exe string, args []string, cwd string) error {
	shell32 := windows.NewLazySystemDLL("shell32.dll")
	procShellExecute := shell32.NewProc("ShellExecuteW")

	verbPtr, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	exePtr, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	argParts := filterRelaunchArgs(args, true)
	argsPtr, err := syscall.UTF16PtrFromString(composeElevatedArgs(argParts))
	if err != nil {
		return err
	}
	cwdPtr, err := syscall.UTF16PtrFromString(cwd)
	if err != nil {
		return err
	}

	const swShowNormal = 1
	r1, _, callErr := procShellExecute.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(exePtr)),
		uintptr(unsafe.Pointer(argsPtr)),
		uintptr(unsafe.Pointer(cwdPtr)),
		swShowNormal,
	)
	if r1 <= 32 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return fmt.Errorf("未获得管理员权限或用户已取消提权：%w", callErr)
		}
		return fmt.Errorf("以管理员身份重启失败（错误码 %d）", r1)
	}
	return nil
}

// composeElevatedArgs 使用 Windows 标准命令行转义规则拼接提权重启参数，避免空格与引号参数拆分风险。
func composeElevatedArgs(args []string) string {
	return windows.ComposeCommandLine(args)
}
