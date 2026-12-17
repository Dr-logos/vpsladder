package main

import (
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"sync"
	"time"

	"vpsladder/internal/store"
)

var (
	diagDumpMu   sync.Mutex
	lastDumpTime time.Time
)

const diagDumpCooldown = 30 * time.Second

// logSlowOp 在关键长操作耗时超过阈值时记录结构化警告，正常场景零日志开销。
func logSlowOp(op string, start time.Time, threshold time.Duration, extra map[string]any) {
	dur := time.Since(start)
	if dur < threshold {
		return
	}
	fields := map[string]any{
		"op":          op,
		"durationMs":  dur.Milliseconds(),
		"thresholdMs": threshold.Milliseconds(),
	}
	for k, v := range extra {
		fields[k] = v
	}
	aiEvent("warn", "slow_op", fields)
}

// writeHangStackDump 在检测到 UI/托盘调用疑似卡死时采集所有 goroutine 栈并落盘到
// <数据目录>/logs/hang-stack.txt（0600，限频 30s 防刷盘，不含凭据），便于复现后直接定位死锁点。
func writeHangStackDump(trigger string) string {
	diagDumpMu.Lock()
	now := time.Now()
	if !lastDumpTime.IsZero() && now.Sub(lastDumpTime) < diagDumpCooldown {
		diagDumpMu.Unlock()
		return ""
	}
	lastDumpTime = now
	diagDumpMu.Unlock()

	root, err := store.ResolveRoot()
	if err != nil || root == "" {
		return ""
	}
	logsDir := filepath.Join(root, "logs")
	if err := os.MkdirAll(logsDir, 0o700); err != nil {
		return ""
	}
	buf := make([]byte, 256*1024)
	n := goruntime.Stack(buf, true)
	header := fmt.Sprintf("=== vpsladder goroutine stack dump ===\ntime: %s\ntrigger: %s\ngoroutines: %d\n\n",
		now.Format(time.RFC3339), trigger, goruntime.NumGoroutine())
	outPath := filepath.Join(logsDir, "hang-stack.txt")
	if err := os.WriteFile(outPath, append([]byte(header), buf[:n]...), 0o600); err != nil {
		return ""
	}
	aiEvent("warn", "hang_stack_dumped", map[string]any{
		"trigger":    trigger,
		"goroutines": goruntime.NumGoroutine(),
		"bytes":      n,
	})
	return outPath
}

// DumpDiagnosticStack 供排障按需导出脱敏 goroutine 栈到 <数据目录>/logs/hang-stack.txt（G4）。
func (a *App) DumpDiagnosticStack() (string, error) {
	diagDumpMu.Lock()
	lastDumpTime = time.Time{}
	diagDumpMu.Unlock()
	p := writeHangStackDump("manual_request")
	if p == "" {
		return "", fmt.Errorf("写出诊断栈文件失败")
	}
	return p, nil
}
