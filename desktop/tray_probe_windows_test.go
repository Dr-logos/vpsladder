//go:build windows

package main

import (
	"fmt"
	goruntime "runtime"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type testWndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type testWinMsg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	ptX     int32
	ptY     int32
}

// TestWin32NativeTrayPumpProbeRealWindow 在真实 Windows USER32 隐藏窗口与锁线程消息泵上验证 G4-残：
// 1) findWindowByClassOnThread 能精准定位目标线程持有的隐藏窗口；
// 2) 消息泵正常运转时 probeWin32WindowResponsive(WM_NULL) 立即返回 nil；
// 3) 消息泵被阻塞卡死（模拟经典 H1 故障）时，probeWin32WindowResponsive 在超时后明确报错。
func TestWin32NativeTrayPumpProbeRealWindow(t *testing.T) {
	if err := probeWin32WindowResponsive(0, 100); err == nil {
		t.Fatal("空句柄应返回错误")
	}
	if isTrayMenuOpenOnThread(0) {
		t.Fatal("无效 tid=0 不应报告菜单打开")
	}

	user32 := windows.NewLazySystemDLL("user32.dll")
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	pRegisterClassExW := user32.NewProc("RegisterClassExW")
	pUnregisterClassW := user32.NewProc("UnregisterClassW")
	pCreateWindowExW := user32.NewProc("CreateWindowExW")
	pDestroyWindow := user32.NewProc("DestroyWindow")
	pDefWindowProcW := user32.NewProc("DefWindowProcW")
	pGetMessageW := user32.NewProc("GetMessageW")
	pTranslateMessage := user32.NewProc("TranslateMessage")
	pDispatchMessageW := user32.NewProc("DispatchMessageW")
	pPostMessageW := user32.NewProc("PostMessageW")
	pPostQuitMessage := user32.NewProc("PostQuitMessage")
	pGetModuleHandleW := kernel32.NewProc("GetModuleHandleW")

	const (
		wmDestroy   = 0x0002
		wmPausePump = 0x0400 + 77
		wmStopPump  = 0x0400 + 78
	)

	className := fmt.Sprintf("VpsladderProbeTestClass_%d", time.Now().UnixNano())
	classPtr, err := windows.UTF16PtrFromString(className)
	if err != nil {
		t.Fatal(err)
	}
	hInst, _, _ := pGetModuleHandleW.Call(0)

	readyCh := make(chan struct {
		tid  uint32
		hwnd uintptr
		err  error
	}, 1)
	pausedCh := make(chan struct{})
	resumeCh := make(chan struct{})
	doneCh := make(chan struct{})

	wndProc := windows.NewCallback(func(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
		switch msg {
		case wmPausePump:
			close(pausedCh)
			<-resumeCh
			return 0
		case wmStopPump:
			pDestroyWindow.Call(hwnd)
			return 0
		case wmDestroy:
			pPostQuitMessage.Call(0)
			return 0
		default:
			r, _, _ := pDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
			return r
		}
	})

	go func() {
		goruntime.LockOSThread()
		defer goruntime.UnlockOSThread()
		defer close(doneCh)

		tid := windows.GetCurrentThreadId()
		wc := testWndClassExW{
			cbSize:        uint32(unsafe.Sizeof(testWndClassExW{})),
			lpfnWndProc:   wndProc,
			hInstance:     hInst,
			lpszClassName: classPtr,
		}
		if atom, _, callErr := pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); atom == 0 {
			readyCh <- struct {
				tid  uint32
				hwnd uintptr
				err  error
			}{err: fmt.Errorf("RegisterClassExW: %v", callErr)}
			return
		}
		defer pUnregisterClassW.Call(uintptr(unsafe.Pointer(classPtr)), hInst)

		hwnd, _, callErr := pCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(classPtr)),
			0,
			0,
			0, 0, 0, 0,
			0, 0, hInst, 0,
		)
		if hwnd == 0 {
			readyCh <- struct {
				tid  uint32
				hwnd uintptr
				err  error
			}{err: fmt.Errorf("CreateWindowExW: %v", callErr)}
			return
		}
		readyCh <- struct {
			tid  uint32
			hwnd uintptr
			err  error
		}{tid: tid, hwnd: hwnd}

		var msg testWinMsg
		for {
			r, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
			if int32(r) <= 0 {
				break
			}
			pTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
			pDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
		}
	}()

	ready := <-readyCh
	if ready.err != nil {
		t.Fatalf("创建测试隐藏窗口失败: %v", ready.err)
	}
	resumed := false
	defer func() {
		if !resumed {
			close(resumeCh)
		}
		pPostMessageW.Call(ready.hwnd, wmStopPump, 0, 0)
		select {
		case <-doneCh:
		case <-time.After(2 * time.Second):
		}
	}()

	// 1. 精准定位窗口句柄
	found := findWindowByClassOnThread(className, ready.tid)
	if found != ready.hwnd {
		t.Fatalf("findWindowByClassOnThread = %#x，期望 %#x", found, ready.hwnd)
	}
	if isTrayMenuOpenOnThread(ready.tid) {
		t.Fatal("空闲隐藏窗口线程不应报告菜单已打开")
	}

	// 2. 消息泵正常运转 -> SendMessageTimeoutW(WM_NULL) 应快速成功
	if err := probeWin32WindowResponsive(found, 500); err != nil {
		t.Fatalf("消息泵正常时 probeWin32WindowResponsive 应成功，实际 err=%v", err)
	}

	// 3. 阻塞消息泵（模拟 H1 托盘卡死）-> SendMessageTimeoutW 必须在超时后报错
	pPostMessageW.Call(found, wmPausePump, 0, 0)
	select {
	case <-pausedCh:
	case <-time.After(1 * time.Second):
		t.Fatal("未能进入模拟卡死状态")
	}
	start := time.Now()
	if err := probeWin32WindowResponsive(found, 120); err == nil {
		t.Fatal("消息泵已阻塞卡死时 probeWin32WindowResponsive 必须返回超时错误")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("超时探测耗时异常过长: %v", elapsed)
	}

	// 4. 恢复消息泵 -> 探测应重新恢复正常
	close(resumeCh)
	resumed = true
	if err := probeWin32WindowResponsive(found, 500); err != nil {
		t.Fatalf("消息泵恢复后 probeWin32WindowResponsive 应恢复正常，实际 err=%v", err)
	}
}
