package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vpsladder/internal/model"
)

func ensureTestSingBox(t *testing.T) string {
	t.Helper()
	exe := filepath.Join(os.Getenv("LOCALAPPDATA"), "vpsladder", "core", "sing-box.exe")
	if st, err := os.Stat(exe); err == nil && st.Size() > 10*1024*1024 {
		return exe
	}
	mgr, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	exe, err = mgr.Ensure()
	if err != nil {
		t.Fatalf("core.Ensure: %v", err)
	}
	return exe
}

func assertSingBoxCheckPass(t *testing.T, body []byte) {
	t.Helper()
	exe := ensureTestSingBox(t)
	cfgPath := filepath.Join(t.TempDir(), "client.json")
	if err := os.WriteFile(cfgPath, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runCheck(exe, cfgPath); err != nil {
		t.Fatalf("sing-box check 失败：%v\n%s", err, out)
	}
}

// TestBuildConfigAllModesPassSingBoxCheck 覆盖 规则分流/全局 × TUN开/关 × IP/域名 全组合，
// 全部必须通过真实 sing-box check。
func TestBuildConfigAllModesPassSingBoxCheck(t *testing.T) {
	mgr, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	if err := mgr.ensureAssetsLocked(); err != nil {
		t.Fatalf("ensureAssetsLocked: %v", err)
	}
	gs, gi := mgr.RulePaths()
	if _, err := os.Stat(filepath.Join(mgr.dir, "wintun.dll")); err != nil {
		t.Fatalf("ensureAssetsLocked 应同时写出 wintun.dll: %v", err)
	}

	cases := []struct {
		name      string
		host      string
		routeMode string
		enableTUN bool
		wantRes   string
	}{
		{"IP+智能分流", "203.0.113.10", RouteModeRule, false, "cn"},
		{"IP+全局", "203.0.113.10", RouteModeGlobal, false, "remote"},
		{"域名+智能分流", "vpn.example.com", RouteModeRule, false, "local"},
		{"域名+全局", "vpn.example.com", RouteModeGlobal, false, "local"},
		{"IP+智能分流+TUN", "203.0.113.10", RouteModeRule, true, "cn"},
		{"域名+全局+TUN", "vpn.example.com", RouteModeGlobal, true, "local"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := model.Plan{
				Host:       tc.host,
				UseHy2:     true,
				UseReality: true,
				Hy2:        model.Hy2Config{Port: 443, Password: "pw"},
				Reality:    model.RealityConfig{Port: 8443, UUID: "8b3f1b2c-4d5e-4f60-8a91-2c3d4e5f6071", SNI: "gateway.icloud.com", PublicKey: "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0", ShortID: "abcd1234"},
			}
			body, err := BuildConfig(plan, Options{
				MixedPort:   12080,
				APIPort:     19090,
				APISecret:   "test-secret",
				RouteMode:   tc.routeMode,
				GeoSitePath: gs,
				GeoIPPath:   gi,
				EnableTUN:   tc.enableTUN,
			})
			if err != nil {
				t.Fatalf("BuildConfig: %v", err)
			}
			var cfg map[string]any
			if err := json.Unmarshal(body, &cfg); err != nil {
				t.Fatal(err)
			}

			route := cfg["route"].(map[string]any)
			if route["default_domain_resolver"] != tc.wantRes {
				t.Errorf("default_domain_resolver = %v，期望 %s", route["default_domain_resolver"], tc.wantRes)
			}
			if route["auto_detect_interface"] != true {
				t.Error("route.auto_detect_interface 应为 true")
			}
			rules, _ := route["rules"].([]any)
			if len(rules) == 0 {
				t.Fatal("route.rules 不应为空")
			}
			firstRule, _ := rules[0].(map[string]any)
			if firstRule["action"] != "sniff" || firstRule["timeout"] != "300ms" {
				t.Errorf("首条嗅探规则应为 action=sniff timeout=300ms，实际 %v", firstRule)
			}

			// 检查规则集是否按模式挂载
			_, hasRuleSet := route["rule_set"]
			if tc.routeMode == RouteModeRule && !hasRuleSet {
				t.Error("智能分流模式缺少 route.rule_set")
			}
			if tc.routeMode == RouteModeGlobal && hasRuleSet {
				t.Error("全局模式不应挂载国内直连 rule_set")
			}

			// 检查 TUN 入站是否按开关挂载，以及 strict_route=false 和 route_exclude_address 防冲突配置
			inbounds := cfg["inbounds"].([]any)
			hasTUN := false
			for _, in := range inbounds {
				m := in.(map[string]any)
				if m["type"] == "tun" {
					hasTUN = true
					if m["strict_route"] != false {
						t.Errorf("TUN strict_route 必须为 false（防 Windows 多网卡断网），实际 %v", m["strict_route"])
					}
					if m["stack"] != "mixed" {
						t.Errorf("TUN stack 应为 mixed（Windows 系统 TCP + gVisor UDP），实际 %v", m["stack"])
					}
					if m["mtu"] != float64(1360) {
						t.Errorf("TUN mtu 应为 1360（规避 QUIC/TLS 分片），实际 %v", m["mtu"])
					}
					excl, _ := m["route_exclude_address"].([]any)
					if len(excl) < 6 {
						t.Errorf("TUN 应配置 route_exclude_address 排除私网与虚拟网卡段，实际 %v", excl)
					}
					// 节点自身地址必须排除，否则本机其他代理客户端(如 hysteria)的隧道会被 TUN 劫持
					if !strings.HasSuffix(tc.host, ".com") {
						want := tc.host + "/32"
						found := false
						for _, e := range excl {
							if e == want {
								found = true
							}
						}
						if !found {
							t.Errorf("节点地址 %s 未排除出 TUN，实际 %v", tc.host, excl)
						}
					}
				}
			}
			if hasTUN != tc.enableTUN {
				t.Errorf("TUN 入站状态=%v，期望=%v", hasTUN, tc.enableTUN)
			}

			// 真实 sing-box check
			assertSingBoxCheckPass(t, body)
		})
	}
}
