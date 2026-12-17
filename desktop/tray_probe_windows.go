//go:build windows

package main

import (
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmNull          = 0x0000
	smtoBlock       = 0x0001
	smtoAbortIfHung = 0x0002

	guiInMenuMode    = 0x00000004
	guiPopupMenuMode = 0x00000010

	systrayWindowClass = "SystrayClass"
)

var (
	// SEC-01：仅从 System32 加载 user32.dll，杜绝 DLL 侧加载风险。
	modUser32Tray                = windows.NewLazySystemDLL("user32.dll")
	procFindWindowExW            = modUser32Tray.NewProc("FindWindowExW")
	procGetWindowThreadProcessId = modUser32Tray.NewProc("GetWindowThreadProcessId")
	procSendMessageTimeoutW      = modUser32Tray.NewProc("SendMessageTimeoutW")
	procGetGUIThreadInfo         = modUser32Tray.NewProc("GetGUIThreadInfo")
)

type winRect struct {
	Left, Top, Right, Bottom int32
}

type guiThreadInfo struct {
	cbSize        uint32
	flags         uint32
	hwndActive    uintptr
	hwndFocus     uintptr
	hwndCapture   uintptr
	hwndMenuOwner uintptr
	hwndMoveSize  uintptr
	hwndCaret     uintptr
	rcCaret       winRect
}

// findWindowByClassOnThread 在当前进程中定位绑定于指定 OS 线程的顶层隐藏窗口（如 fyne.io/systray 的 SystrayClass），
// 使用 FindWindowExW 迭代而不注册 Go 回调，避免重复调用消耗全局 syscall 回调槽位。
func findWindowByClassOnThread(className string, tid uint32) uintptr {
	if tid == 0 || className == "" {
		return 0
	}
	clsPtr, err := windows.UTF16PtrFromString(className)
	if err != nil {
		return 0
	}
	selfPID := windows.GetCurrentProcessId()
	var cur uintptr
	for i := 0; i < 64; i++ {
		next, _, _ := procFindWindowExW.Call(0, cur, uintptr(unsafe.Pointer(clsPtr)), 0)
		if next == 0 {
			return 0
		}
		var pid uint32
		winTID, _, _ := procGetWindowThreadProcessId.Call(next, uintptr(unsafe.Pointer(&pid)))
		if uint32(winTID) == tid && pid == selfPID {
			return next
		}
		cur = next
	}
	return 0
}

// probeWin32WindowResponsive 通过 SendMessageTimeoutW(WM_NULL, SMTO_BLOCK|SMTO_ABORTIFHUNG) 直接探测
// 目标 Win32 窗口所属线程的原生 GetMessageW 消息泵是否仍在正常派发消息（G4）。
func probeWin32WindowResponsive(hwnd uintptr, timeoutMs uint32) error {
	if hwnd == 0 {
		return fmt.Errorf("无效托盘窗口句柄")
	}
	if timeoutMs == 0 {
		timeoutMs = 3000
	}
	var res uintptr
	r1, _, callErr := procSendMessageTimeoutW.Call(
		hwnd,
		wmNull,
		0,
		0,
		smtoBlock|smtoAbortIfHung,
		uintptr(timeoutMs),
		uintptr(unsafe.Pointer(&res)),
	)
	if r1 == 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return fmt.Errorf("托盘原生消息泵无响应：%v", callErr)
		}
		return fmt.Errorf("托盘原生消息泵无响应（超时 %dms）", timeoutMs)
	}
	return nil
}

// isTrayMenuOpenOnThread 通过 GetGUIThreadInfo 检测托盘线程当前是否正处于 Win32 弹出菜单模态循环中（G3）。
func isTrayMenuOpenOnThread(tid uint32) bool {
	if tid == 0 {
		return false
	}
	var info guiThreadInfo
	info.cbSize = uint32(unsafe.Sizeof(info))
	r1, _, _ := procGetGUIThreadInfo.Call(uintptr(tid), uintptr(unsafe.Pointer(&info)))
	if r1 == 0 {
		return false
	}
	return (info.flags&(guiInMenuMode|guiPopupMenuMode)) != 0 || info.hwndMenuOwner != 0
}

func defaultProbeNativeTrayPump(timeout time.Duration) error {
	if trayQuitting.Load() || !trayNativeReady.Load() {
		return nil
	}
	tid := trayOSThreadID.Load()
	if tid == 0 {
		return nil
	}
	hwnd := findWindowByClassOnThread(systrayWindowClass, tid)
	if hwnd == 0 {
		return fmt.Errorf("未找到托盘原生窗口（tid=%d）", tid)
	}
	ms := uint32(timeout.Milliseconds())
	if ms == 0 {
		ms = 3000
	}
	return probeWin32WindowResponsive(hwnd, ms)
}

func defaultTrayMenuOpen() bool {
	if !trayNativeReady.Load() {
		return false
	}
	return isTrayMenuOpenOnThread(trayOSThreadID.Load())
}
