// Package core 管理本地 sing-box 内核：解包、生成客户端配置、启停进程。
package core

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
	"vpsladder/internal/store"
)

//go:embed assets/sing-box-windows-amd64.zip
var coreZip []byte

//go:embed assets/geosite-cn.srs
var geositeCN []byte

//go:embed assets/geoip-cn.srs
var geoipCN []byte

//go:embed assets/wintun-amd64.dll
var wintunDLL []byte

// Manager 持有内核进程与状态。
type Manager struct {
	mu      sync.Mutex
	cmd     *exec.Cmd
	done    chan struct{}
	dir     string
	exe     string
	config  string
	version string
	started time.Time
}

// New 创建 Manager，dir 为空时用 %LOCALAPPDATA%\vpsladder\core。
func New(dir string) (*Manager, error) {
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return nil, err
		}
		dir = filepath.Join(filepath.Dir(base), "Local", "vpsladder", "core")
		if os.Getenv("LOCALAPPDATA") != "" {
			if root, err := store.ResolveRoot(); err == nil {
				dir = filepath.Join(root, "core")
			}
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Manager{dir: dir, config: filepath.Join(dir, "client.json")}, nil
}

// Dir 返回内核目录（位于受 ACL 保护的数据目录下）。
func (m *Manager) Dir() string {
	return m.dir
}

// RulePaths 返回离线分流规则集落盘路径（geosite-cn.srs、geoip-cn.srs）。
func (m *Manager) RulePaths() (geosite, geoip string) {
	rulesDir := filepath.Join(m.dir, "rules")
	return filepath.Join(rulesDir, "geosite-cn.srs"), filepath.Join(rulesDir, "geoip-cn.srs")
}

func (m *Manager) ensureAssetsLocked() error {
	rulesDir := filepath.Join(m.dir, "rules")
	if err := os.MkdirAll(rulesDir, 0o700); err != nil {
		return err
	}
	gs, gi := m.RulePaths()
	if err := writeIfChanged(gs, geositeCN); err != nil {
		return fmt.Errorf("写入 geosite-cn.srs 失败：%w", err)
	}
	if err := writeIfChanged(gi, geoipCN); err != nil {
		return fmt.Errorf("写入 geoip-cn.srs 失败：%w", err)
	}
	if err := writeIfChanged(filepath.Join(m.dir, "wintun.dll"), wintunDLL); err != nil {
		return fmt.Errorf("写入 wintun.dll 失败：%w", err)
	}
	return nil
}

func writeIfChanged(path string, data []byte) error {
	if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, data) {
		return nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Ensure 把内嵌的内核与离线规则/驱动解出来（已存在且版本一致则跳过），返回可执行文件路径。
func (m *Manager) Ensure() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ensureLocked()
}

// EnsureExecutable 仅校验并按需解出 sing-box.exe（不触碰规则集、wintun.dll 或运行中进程），供独立测速内核复用。
func (m *Manager) EnsureExecutable() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ensureExeLocked()
}

var (
	exeHashOnce     sync.Once
	exeHashVal      string
	exeHashErr      error
	maxCoreLogBytes int64 = 5 * 1024 * 1024 // SEC-06: core.log 上限 5 MiB，启动前超限轮转至 core.log.1（保留 1 份旧档）
)

func rotateFileIfNeeded(path string, maxBytes int64) {
	if maxBytes <= 0 {
		return
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Size() < maxBytes {
		return
	}
	backup := path + ".1"
	_ = os.Remove(backup)
	_ = os.Rename(path, backup)
}

func embeddedStamp() string {
	sum := sha256.Sum256(coreZip)
	return hex.EncodeToString(sum[:8])
}

// embeddedExeSHA256 计算内嵌压缩包内 sing-box.exe 的真实 SHA-256（用于运行前防篡改校验）。
func embeddedExeSHA256() (string, error) {
	exeHashOnce.Do(func() {
		zr, err := zip.NewReader(bytes.NewReader(coreZip), int64(len(coreZip)))
		if err != nil {
			exeHashErr = fmt.Errorf("内核包损坏：%w", err)
			return
		}
		for _, f := range zr.File {
			if filepath.Base(f.Name) != "sing-box.exe" {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				exeHashErr = err
				return
			}
			h := sha256.New()
			_, copyErr := io.Copy(h, rc)
			_ = rc.Close()
			if copyErr != nil {
				exeHashErr = copyErr
				return
			}
			exeHashVal = hex.EncodeToString(h.Sum(nil))
			return
		}
		exeHashErr = fmt.Errorf("内核包里没有 sing-box.exe")
	})
	return exeHashVal, exeHashErr
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (m *Manager) ensureLocked() (string, error) {
	if err := m.ensureAssetsLocked(); err != nil {
		return "", err
	}
	return m.ensureExeLocked()
}

func (m *Manager) ensureExeLocked() (string, error) {
	target := filepath.Join(m.dir, "sing-box.exe")
	stampFile := filepath.Join(m.dir, "core.ver")
	wantStamp := embeddedStamp()
	wantExeHash, err := embeddedExeSHA256()
	if err != nil {
		return "", err
	}
	// 每次启动前校验磁盘 sing-box.exe 完整 SHA-256，防止普通权限进程替换后在管理员 TUN 下执行（SEC-04）
	if gotHash, err := fileSHA256(target); err == nil && gotHash == wantExeHash {
		m.exe = target
		return target, nil
	}
	zr, err := zip.NewReader(bytes.NewReader(coreZip), int64(len(coreZip)))
	if err != nil {
		return "", fmt.Errorf("内核包损坏：%w", err)
	}
	for _, f := range zr.File {
		if filepath.Base(f.Name) != "sing-box.exe" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return "", err
		}
		tmp, err := os.CreateTemp(m.dir, "sing-box-*.tmp")
		if err != nil {
			_ = rc.Close()
			return "", err
		}
		tmpPath := tmp.Name()
		if _, err := io.Copy(tmp, rc); err != nil {
			_ = rc.Close()
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return "", err
		}
		_ = rc.Close()
		if err := tmp.Close(); err != nil {
			_ = os.Remove(tmpPath)
			return "", err
		}
		if err := os.Rename(tmpPath, target); err != nil {
			_ = os.Remove(tmpPath)
			return "", err
		}
		_ = os.WriteFile(stampFile, []byte(wantStamp+"\n"), 0o600)
		m.exe = target
		return target, nil
	}
	return "", fmt.Errorf("内核包里没有 sing-box.exe")
}

// Version 返回内核版本（优先用已知值，否则执行一次）。
func (m *Manager) Version() string {
	m.mu.Lock()
	if m.version != "" {
		v := m.version
		m.mu.Unlock()
		return v
	}
	exe := m.exe
	m.mu.Unlock()
	if exe == "" {
		if _, err := m.Ensure(); err != nil {
			return "未就绪"
		}
		m.mu.Lock()
		exe = m.exe
		m.mu.Unlock()
	}
	verCmd := exec.Command(exe, "version")
	hideWindow(verCmd)
	out, err := verCmd.Output()
	if err != nil {
		return "未知"
	}
	line := string(out)
	for i := 0; i < len(line); i++ {
		if line[i] == '\n' {
			line = line[:i]
			break
		}
	}
	m.mu.Lock()
	m.version = line
	m.mu.Unlock()
	return line
}

// WriteConfig 把配置写盘（0600）。
func (m *Manager) WriteConfig(body []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return os.WriteFile(m.config, body, 0o600)
}

// Start 启动内核。
func (m *Manager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cmd != nil && m.cmd.Process != nil {
		return nil
	}
	// 先清理遗留孤儿内核进程，避免 Windows 文件锁阻塞 ensureLocked 升级覆写 sing-box.exe
	m.killStaleLocked()
	if _, err := m.ensureLocked(); err != nil {
		return err
	}
	if err := m.startLocked(); err != nil {
		return err
	}
	return nil
}

func (m *Manager) startLocked() error {
	// 先校验配置，避免把坏配置跑起来
	check := exec.Command(m.exe, "check", "-c", m.config)
	hideWindow(check)
	if out, err := check.CombinedOutput(); err != nil {
		return fmt.Errorf("配置校验失败：%s", firstLine(string(out)))
	}
	cmd := exec.Command(m.exe, "run", "-c", m.config)
	cmd.Dir = m.dir
	hideWindow(cmd)
	logPath := filepath.Join(m.dir, "core.log")
	rotateFileIfNeeded(logPath, maxCoreLogBytes)
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		logFile.Close()
		return fmt.Errorf("内核启动失败：%w", err)
	}
	done := make(chan struct{})
	m.cmd = cmd
	m.done = done
	m.started = time.Now()
	_ = os.WriteFile(filepath.Join(m.dir, "core.pid"), []byte(fmt.Sprintf("%d", cmd.Process.Pid)), 0o600)
	go func() {
		defer close(done)
		_ = cmd.Wait()
		logFile.Close()
		m.mu.Lock()
		if m.cmd == cmd {
			m.cmd = nil
			m.done = nil
		}
		m.mu.Unlock()
	}()
	return nil
}

// Stop 停止内核（通过唯一 Waiter 的 done 通道等待退出，避免并发 Wait 竞态）。
func (m *Manager) Stop() error {
	m.mu.Lock()
	cmd := m.cmd
	done := m.done
	m.cmd = nil
	m.done = nil
	m.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	_ = cmd.Process.Kill()
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
	_ = os.Remove(filepath.Join(m.dir, "core.pid"))
	return nil
}

// Running 是否在运行。
func (m *Manager) Running() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cmd != nil && m.cmd.Process != nil
}

// Uptime 返回运行时长。
func (m *Manager) Uptime() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cmd == nil {
		return 0
	}
	return time.Since(m.started)
}

func firstLine(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			return s[:i]
		}
	}
	return s
}

// killStaleLocked 根据 pid 文件清理上次没退干净的内核（先校验进程名确为 sing-box.exe）。
func (m *Manager) killStaleLocked() {
	body, err := os.ReadFile(filepath.Join(m.dir, "core.pid"))
	if err != nil {
		return
	}
	pid := 0
	_, _ = fmt.Sscanf(string(body), "%d", &pid)
	if pid > 0 && isSingBoxProcess(pid) {
		if proc, err := os.FindProcess(pid); err == nil {
			_ = proc.Kill()
		}
		time.Sleep(300 * time.Millisecond)
	}
	_ = os.Remove(filepath.Join(m.dir, "core.pid"))
}
