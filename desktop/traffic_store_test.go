package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTrafficStatsPersistAndReset(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("VPSLADDER_HOME", dir)

	// 初始无文件时读出 0/0
	loadSavedTraffic()
	proxyMu.Lock()
	gotUp, gotDown := totalUp, totalDown
	proxyMu.Unlock()
	if gotUp != 0 || gotDown != 0 {
		t.Fatalf("初始无文件应为 0/0，实际 %d/%d", gotUp, gotDown)
	}

	// 模拟累计流量落盘，并在清零内存后模拟程序重启加载
	proxyMu.Lock()
	totalUp, totalDown = 123456, 987654321
	proxyMu.Unlock()
	flushTraffic()

	p := filepath.Join(dir, "traffic.json")
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("flushTraffic 后应生成 traffic.json：%v", err)
	}

	proxyMu.Lock()
	totalUp, totalDown = 0, 0
	proxyMu.Unlock()

	loadSavedTraffic()
	proxyMu.Lock()
	gotUp, gotDown = totalUp, totalDown
	proxyMu.Unlock()
	if gotUp != 123456 || gotDown != 987654321 {
		t.Fatalf("重启加载后应恢复累计流量 123456/987654321，实际 %d/%d", gotUp, gotDown)
	}

	// 手动清零按钮应同时归零内存与磁盘文件
	app := NewApp()
	st := app.ResetTraffic()
	if st.TotalUp != 0 || st.TotalDown != 0 {
		t.Fatalf("ResetTraffic 返回快照应为 0/0，实际 %d/%d", st.TotalUp, st.TotalDown)
	}
	diskUp, diskDown := loadTrafficStats(p)
	if diskUp != 0 || diskDown != 0 {
		t.Fatalf("ResetTraffic 后磁盘文件应为 0/0，实际 %d/%d", diskUp, diskDown)
	}
}

func TestLoadTrafficStatsHandlesCorruptAndNegative(t *testing.T) {
	dir := t.TempDir()

	corrupt := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corrupt, []byte("{bad json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if up, down := loadTrafficStats(corrupt); up != 0 || down != 0 {
		t.Fatalf("损坏文件应回退 0/0，实际 %d/%d", up, down)
	}

	neg := filepath.Join(dir, "neg.json")
	if err := os.WriteFile(neg, []byte(`{"totalUp": -50, "totalDown": 200}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if up, down := loadTrafficStats(neg); up != 0 || down != 200 {
		t.Fatalf("负值应钳位为 0，实际 %d/%d", up, down)
	}
}
