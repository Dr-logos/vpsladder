//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"vpsladder/internal/store"
)

const (
	appMutexName    = "Local\\vpsladder-single-instance"
	handoffTimeout  = 5 * time.Second
	handoffInterval = 200 * time.Millisecond
)

// appMutexSDDL 返回本次进程使用的互斥量安全描述符（SDDL）：
//   - D: 只允许当前用户 SID 与 SYSTEM 完全访问（最小权限）；
//   - S: 强制完整性标签设为 Medium。
//
// 这是按 Microsoft 文档与经典案例做出的修正：
//   - 用默认安全描述符创建互斥量时，对象会带上创建进程的完整性级别（管理员实例即 High）；
//     普通权限进程 CreateMutex 会拿到 ERROR_ACCESS_DENIED，被误判成“没有实例”而多开。
//   - Microsoft 的 "Access denied on a Mutex" 给出的写法是在 SACL 中添加 S:(ML;;NW;;;ME)，
//     把强制标签设为 Medium，同一登录用户无论提权与否都能打开同一个互斥量。
//   - 文档同时建议：单实例更推荐“用户目录下的锁文件”，见 tryAcquireSingleInstance。
//
// 取不到当前用户 SID 时退回 Authenticated Users（AU），允许当前会话已认证用户访问（不含匿名用户）。
func appMutexSDDL() string {
	principal := "AU"
	if tu, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && tu != nil {
		if s := tu.User.Sid.String(); s != "" {
			principal = s
		}
	}
	return "D:(A;;GA;;;" + principal + ")(A;;GA;;;SY)S:(ML;;NW;;;ME)"
}

var (
	singleMu         sync.Mutex
	mutexHandle      windows.Handle
	instanceLockFile *os.File
)

// isHandoffArg 判断当前进程是否由旧实例经提权或重启交接拉起（--handoff）。
func isHandoffArg(args []string) bool {
	for _, a := range args {
		if a == handoffFlag {
			return true
		}
	}
	return false
}

// acquireSingleInstance 抢单实例锁；已有实例在跑时，尽量把它叫到前台，并返回 false。
//
// 当由旧实例经 --handoff 交接拉起时，会在 5 秒内以 200ms 间隔静默重试，
// 等待旧实例在 ShellExecuteW / Start 成功后释放锁并退出，消除 UAC 停留期间的裸奔窗口。
func acquireSingleInstance() bool {
	if acquireWithRetry(tryAcquireSingleInstance, isHandoffArg(os.Args[1:]), handoffTimeout, handoffInterval) {
		return true
	}
	return reportExistingInstance()
}

// acquireWithRetry 封装普通启动与 --handoff 交接重试逻辑，便于单测验证。
func acquireWithRetry(tryOnce func() bool, handoff bool, timeout, interval time.Duration) bool {
	if tryOnce() {
		return true
	}
	if !handoff || timeout <= 0 {
		return false
	}
	if interval <= 0 {
		interval = 50 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		time.Sleep(interval)
		if tryOnce() {
			return true
		}
	}
	return false
}

// tryAcquireSingleInstance 执行单次两道锁抢占（不弹窗、不记重开事件）。
//
// 两道锁：
//  1. 用户数据目录下的独占锁文件（Microsoft CreateMutex 文档对“每用户单实例”的推荐做法）：
//     同一用户的中/高完整性进程都能打开，且跨会话生效；
//  2. 命名互斥量：负责同一会话内防并发多开，也能撞上旧版本（只有互斥量、没有锁文件）的实例。
func tryAcquireSingleInstance() bool {
	singleMu.Lock()
	defer singleMu.Unlock()

	if mutexHandle != 0 || instanceLockFile != nil {
		return true
	}

	var lockedFile *os.File
	if path, err := instanceLockPath(); err != nil {
		aiEvent("warn", "instance_lock_error", map[string]any{"stage": "path", "error": err.Error()})
	} else {
		f, ok, err := tryLockFile(path)
		if err != nil {
			// 非锁冲突的异常（如数据目录迁移至只读路径/异常权限）写日志留痕，退回互斥量不阻断启动
			aiEvent("warn", "instance_lock_error", map[string]any{"stage": "lock", "path": path, "error": err.Error()})
		} else if !ok {
			// 同一用户已有实例（可能在不同会话，或是以管理员身份运行的实例）
			return false
		} else {
			lockedFile = f
		}
	}

	h, err := createAppMutex(appMutexName)
	switch {
	case err == nil:
		instanceLockFile = lockedFile
		mutexHandle = h
		return true
	case errors.Is(err, windows.ERROR_ALREADY_EXISTS):
		// 已经存在实例：拿到的只是同一个内核对象的句柄，关掉即可。
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		unlockAndCloseFile(lockedFile)
		return false
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		// 已有实例以更高权限或异账号运行，当前进程打不开它的互斥量，但对方确实在跑。
		// 必须当作“已存在”处理，绝不再启动第二个 GUI。
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		unlockAndCloseFile(lockedFile)
		return false
	default:
		// 其它意外创建失败：保留已拿到的锁文件（若有），不拦着用户启动
		instanceLockFile = lockedFile
		aiEvent("warn", "instance_mutex_error", map[string]any{"error": err.Error()})
		return true
	}
}

// createAppMutex 用显式安全描述符创建（或打开）单实例互斥量。
// 返回 ERROR_ALREADY_EXISTS 表示已有实例在运行（此时句柄仍然有效，调用方负责关闭）。
// bInitialOwner 用 false：Microsoft 文档要求多个进程可能同时 CreateMutex 时设为 FALSE。
func createAppMutex(name string) (windows.Handle, error) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	sd, err := windows.SecurityDescriptorFromString(appMutexSDDL())
	if err != nil {
		// 安全描述符构造失败时退回默认描述符：同完整性级别下的单实例保护仍然有效。
		return windows.CreateMutex(nil, false, namePtr)
	}
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	return windows.CreateMutex(&sa, false, namePtr)
}

// reportExistingInstance 处理“已有实例”的情况：尝试置前；无法确认窗口已可见（跨会话/UIPI 等）
// 时给出提示，并记一条事件供 AI 接口读取。始终返回 false（调用方据此退出）。
func reportExistingInstance() bool {
	activated := activateExistingWindow()
	if !activated {
		notifyAlreadyRunning()
	}
	aiEvent("info", "instance_exists", map[string]any{"windowFound": activated})
	return false
}

// instanceLockPath 返回单实例锁文件路径：<数据目录>/instance.lock。
func instanceLockPath() (string, error) {
	root, err := store.ResolveRoot()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(root, "instance.lock"), nil
}

// tryLockFile 对 path 加独占、非阻塞的字节范围锁。
// ok 为 true 表示已持有锁；ok 为 false 且 err == nil 表示锁被其它进程持有。
func tryLockFile(path string) (*os.File, bool, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, err
	}
	var ol windows.Overlapped
	err = windows.LockFileEx(windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol)
	if err != nil {
		_ = f.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return f, true, nil
}

func unlockAndCloseFile(f *os.File) {
	if f == nil {
		return
	}
	var ol windows.Overlapped
	_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ol)
	_ = f.Close()
}

// ---- 已有窗口定位与闭环激活（C7 / C8 / C12）----

var (
	modUser32               = windows.NewLazySystemDLL("user32.dll")
	procEnumWindows         = modUser32.NewProc("EnumWindows")
	procGetWindow           = modUser32.NewProc("GetWindow")
	procGetWindowTextW      = modUser32.NewProc("GetWindowTextW")
	procIsWindowVisible     = modUser32.NewProc("IsWindowVisible")
	procIsIconic            = modUser32.NewProc("IsIconic")
	procShowWindow          = modUser32.NewProc("ShowWindow")
	procSetForegroundWindow = modUser32.NewProc("SetForegroundWindow")
)

const (
	gwOwner   = 4
	swShow    = 5
	swRestore = 9
)

type enumWindowState struct {
	selfPID   uint32
	selfExe   string
	selfInfo  os.FileInfo
	activated bool
}

var (
	enumMu           sync.Mutex
	enumCallbackOnce sync.Once
	enumCallbackPtr  uintptr
	enumCur          *enumWindowState
)

func getEnumCallback() uintptr {
	enumCallbackOnce.Do(func() {
		enumCallbackPtr = syscall.NewCallback(enumWindowProc)
	})
	return enumCallbackPtr
}

// enumWindowProc 在 EnumWindows 同一线程同步执行，切勿在此回调中再获取 enumMu。
func enumWindowProc(hwnd uintptr, _ uintptr) uintptr {
	st := enumCur
	if st == nil {
		return 0
	}
	// 仅匹配无 owner 的顶层主窗口，跳过模态对话框
	if owner, _, _ := procGetWindow.Call(hwnd, gwOwner); owner != 0 {
		return 1
	}
	var titleBuf [256]uint16
	n, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&titleBuf[0])), uintptr(len(titleBuf)))
	if n == 0 || syscall.UTF16ToString(titleBuf[:n]) != "vpsladder" {
		return 1
	}
	var pid uint32
	_, _ = windows.GetWindowThreadProcessId(windows.HWND(hwnd), &pid)
	if pid == 0 || pid == st.selfPID {
		return 1
	}
	// 必须确认窗口归属进程与当前 exe 一致，防止撞名文件夹或编辑器标题
	if !sameExecutable(st.selfExe, st.selfInfo, pid) {
		return 1
	}

	wasVis, _, _ := procIsWindowVisible.Call(hwnd)
	wasMin, _, _ := procIsIconic.Call(hwnd)

	var ok bool
	switch {
	case wasMin != 0:
		// 仅最小化时才 SW_RESTORE，避免把最大化窗口错误还原
		_, _, _ = procShowWindow.Call(hwnd, swRestore)
		nowVis, _, _ := procIsWindowVisible.Call(hwnd)
		nowMin, _, _ := procIsIconic.Call(hwnd)
		ok = nowVis != 0 && nowMin == 0
	case wasVis == 0:
		// 托盘隐藏窗口：调用 SW_SHOW 并闭环复查可见性（若被 UIPI 拦截则仍为 0，走提示弹窗）
		_, _, _ = procShowWindow.Call(hwnd, swShow)
		nowVis, _, _ := procIsWindowVisible.Call(hwnd)
		ok = nowVis != 0
	default:
		// 已可见且未最小化（含最大化窗口）：不调 ShowWindow，保持原尺寸/状态
		ok = true
	}

	if ok {
		// SetForegroundWindow 受 Windows 前台锁限制常返回 0，仅作 best-effort，不作为成败判据
		_, _, _ = procSetForegroundWindow.Call(hwnd)
		st.activated = true
	}
	return 0
}

// sameExecutable 通过 PROCESS_QUERY_LIMITED_INFORMATION 核对目标 PID 是否为同一可执行文件。
func sameExecutable(selfExe string, selfInfo os.FileInfo, pid uint32) bool {
	if selfExe == "" || pid == 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil || size == 0 {
		return false
	}
	targetExe := windows.UTF16ToString(buf[:size])
	if selfInfo != nil {
		if targetInfo, err := os.Stat(targetExe); err == nil {
			return os.SameFile(selfInfo, targetInfo)
		}
	}
	return strings.EqualFold(filepath.Clean(selfExe), filepath.Clean(targetExe))
}

// activateExistingWindow 找到已有同程序实例的主窗口，按状态还原/显示并闭环校验可见性；
// 未找到匹配窗口或跨权限被 UIPI 拦住时返回 false。
func activateExistingWindow() bool {
	selfExe, err := os.Executable()
	if err != nil || selfExe == "" {
		return false
	}
	selfInfo, _ := os.Stat(selfExe)

	enumMu.Lock()
	defer enumMu.Unlock()

	st := &enumWindowState{
		selfPID:  uint32(os.Getpid()),
		selfExe:  selfExe,
		selfInfo: selfInfo,
	}
	enumCur = st
	defer func() { enumCur = nil }()

	_, _, _ = procEnumWindows.Call(getEnumCallback(), 0)
	return st.activated
}

// notifyAlreadyRunning 在已有实例的窗口无法被置前时给出明确提示，
// 避免用户以为程序没启动而反复点击。
func notifyAlreadyRunning() {
	text, err := windows.UTF16PtrFromString("vpsladder 已经在运行。\n\n如果没看到窗口，请点击系统托盘的 vpsladder 图标（管理员权限运行的那一份可能在托盘里，或在另一个远程桌面会话中）。")
	if err != nil {
		return
	}
	caption, err := windows.UTF16PtrFromString("vpsladder")
	if err != nil {
		return
	}
	_, _ = windows.MessageBox(0, text, caption, windows.MB_ICONINFORMATION|windows.MB_SETFOREGROUND)
}

// releaseSingleInstance 以 LIFO 顺序释放互斥量与锁文件（线程安全、可幂等重复调用）。
func releaseSingleInstance() {
	singleMu.Lock()
	defer singleMu.Unlock()

	if mutexHandle != 0 {
		_ = windows.CloseHandle(mutexHandle)
		mutexHandle = 0
	}
	if instanceLockFile != nil {
		unlockAndCloseFile(instanceLockFile)
		instanceLockFile = nil
	}
}
