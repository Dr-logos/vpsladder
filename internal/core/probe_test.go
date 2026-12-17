package core

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"vpsladder/internal/model"
)

func sampleProbeProfiles() []model.Profile {
	return []model.Profile{
		{
			Connection: model.Connection{Name: "节点一 / 中文", Host: "203.0.113.10"},
			Plan: model.Plan{
				Name:       "节点一 / 中文",
				Host:       "203.0.113.10",
				UseHy2:     true,
				UseReality: true,
				Hy2: model.Hy2Config{
					Port:          443,
					Password:      "hy2-secret-pass-01",
					CertPinSHA256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
				},
				Reality: model.RealityConfig{
					Port:        8443,
					UUID:        "11111111-1111-4111-8111-111111111111",
					PublicKey:   "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE",
					ShortID:     "a1b2c3d4",
					SNI:         "www.microsoft.com",
					Fingerprint: "chrome",
				},
			},
		},
		{
			Connection: model.Connection{Name: "domain-hy2", Host: "vpn.example.com"},
			Plan: model.Plan{
				Name:       "domain-hy2",
				Host:       "vpn.example.com",
				UseHy2:     true,
				UseReality: false,
				Hy2: model.Hy2Config{
					Port:     2053,
					Password: "hy2-secret-pass-02",
				},
			},
		},
		{
			Connection: model.Connection{Name: "empty-node", Host: "198.51.100.5"},
			Plan: model.Plan{
				Name:       "empty-node",
				Host:       "198.51.100.5",
				UseHy2:     false,
				UseReality: false,
			},
		},
	}
}

func TestBuildProbeConfigStructureAndSingBoxCheck(t *testing.T) {
	profs := sampleProbeProfiles()
	plan, err := BuildProbeConfig(profs, 19191, "test-probe-secret-123456")
	if err != nil {
		t.Fatalf("BuildProbeConfig: %v", err)
	}
	if len(plan.Targets) != 3 {
		t.Fatalf("期望 3 个待测协议（2 + 1 + 0），实际 %d: %+v", len(plan.Targets), plan.Targets)
	}
	if len(plan.Skipped) != 1 || plan.Skipped[0].Profile != "empty-node" {
		t.Fatalf("期望跳过 empty-node，实际 %+v", plan.Skipped)
	}

	// 验证 tag 唯一且为纯 ASCII 安全序号，不含中文/空格/斜杠
	seen := map[string]bool{}
	for _, tg := range plan.Targets {
		if seen[tg.Tag] {
			t.Fatalf("重复 tag: %q", tg.Tag)
		}
		seen[tg.Tag] = true
		if strings.ContainsAny(tg.Tag, " /中文") {
			t.Fatalf("tag 不应包含特殊字符: %q", tg.Tag)
		}
	}

	var raw map[string]any
	if err := json.Unmarshal(plan.Config, &raw); err != nil {
		t.Fatalf("解析生成配置失败: %v", err)
	}
	if _, hasInbounds := raw["inbounds"]; hasInbounds {
		t.Fatalf("临时测速配置绝不应包含 inbounds")
	}
	if strings.Contains(string(plan.Config), `"tun"`) || strings.Contains(string(plan.Config), `"mixed"`) {
		t.Fatalf("临时测速配置不应包含 tun 或 mixed")
	}
	exp, _ := raw["experimental"].(map[string]any)
	api, _ := exp["clash_api"].(map[string]any)
	if api["external_controller"] != "127.0.0.1:19191" || api["secret"] != "test-probe-secret-123456" {
		t.Fatalf("clash_api 配置不符合预期: %+v", api)
	}

	// Windows 下用真实内嵌 sing-box.exe 跑 sing-box check 验证 IP 节点 + 域名节点均合法
	if runtime.GOOS != "windows" {
		return
	}
	mgr, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	exe, err := mgr.EnsureExecutable()
	if err != nil {
		t.Fatalf("EnsureExecutable: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "probe.json")
	if err := os.WriteFile(cfgPath, plan.Config, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "check", "-c", cfgPath)
	hideWindow(cmd)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("真实 sing-box check 未通过：%v\n输出：%s\n配置：\n%s", err, string(out), string(plan.Config))
	}

	// 同时验证纯 IP 节点（无 dns/route 段）也通过 sing-box check
	ipOnlyPlan, err := BuildProbeConfig(profs[:1], 19192, "test-probe-secret-iponly")
	if err != nil {
		t.Fatalf("BuildProbeConfig ip-only: %v", err)
	}
	ipCfgPath := filepath.Join(t.TempDir(), "probe-ip.json")
	if err := os.WriteFile(ipCfgPath, ipOnlyPlan.Config, 0o600); err != nil {
		t.Fatal(err)
	}
	cmdIP := exec.Command(exe, "check", "-c", ipCfgPath)
	hideWindow(cmdIP)
	if out, err := cmdIP.CombinedOutput(); err != nil {
		t.Fatalf("纯 IP 配置 sing-box check 未通过：%v\n输出：%s", err, string(out))
	}
}

func TestRunEphemeralProbeStartsCleansUpAndNoMixedPort(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only embedded sing-box test")
	}
	// 用本机关闭端口（拒绝连接，毫秒级快速失败），验证临时内核真实启动、clash_api 响应、快速返回并彻底清理临时目录
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	workRoot := t.TempDir()
	mgr, err := New(workRoot)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := mgr.EnsureExecutable()
	if err != nil {
		t.Fatal(err)
	}

	profs := []model.Profile{
		{
			Connection: model.Connection{Name: "unreachable-reality", Host: "127.0.0.1"},
			Plan: model.Plan{
				Name:       "unreachable-reality",
				Host:       "127.0.0.1",
				UseReality: true,
				Reality: model.RealityConfig{
					Port:        closedPort,
					UUID:        "11111111-1111-4111-8111-111111111111",
					PublicKey:   "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE",
					ShortID:     "a1b2c3d4",
					SNI:         "www.microsoft.com",
					Fingerprint: "chrome",
				},
			},
		},
		{
			Connection: model.Connection{Name: "no-proto", Host: "127.0.0.1"},
			Plan:       model.Plan{Name: "no-proto", Host: "127.0.0.1"},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	results, err := RunEphemeralProbe(ctx, exe, workRoot, profs, 4)
	if err != nil {
		t.Fatalf("RunEphemeralProbe 失败: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("期望 2 条结果（1 skipped + 1 probed），实际 %d: %+v", len(results), results)
	}

	// 验证所有 probe-* 临时目录均已清理，不残留含 secret 的 probe.json
	entries, err := os.ReadDir(workRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "probe-") {
			t.Fatalf("临时测速目录未清理干净：%s", e.Name())
		}
	}
}

// TestCleanupStaleProbeDirsRemovesOnlyProbePrefixes 验证 R2 启动遗留清理：
// 仅删除遗留的 probe-* 目录（含 probe.json 凭据），绝不误删 rules/ 或 client.json。
func TestCleanupStaleProbeDirsRemovesOnlyProbePrefixes(t *testing.T) {
	root := t.TempDir()
	for _, sub := range []string{"probe-stale-1", "probe-stale-2"} {
		d := filepath.Join(root, sub)
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "probe.json"), []byte(`{"secret":"dummy"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keepDir := filepath.Join(root, "rules")
	if err := os.MkdirAll(keepDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keepFile := filepath.Join(root, "client.json")
	if err := os.WriteFile(keepFile, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cleaned, err := CleanupStaleProbeDirs(root)
	if err != nil {
		t.Fatalf("CleanupStaleProbeDirs: %v", err)
	}
	if cleaned != 2 {
		t.Fatalf("期望清理 2 个遗留 probe-* 目录，实际 %d", cleaned)
	}
	if _, err := os.Stat(keepDir); err != nil {
		t.Fatalf("rules 目录不应被误删: %v", err)
	}
	if _, err := os.Stat(keepFile); err != nil {
		t.Fatalf("client.json 不应被误删: %v", err)
	}
}
