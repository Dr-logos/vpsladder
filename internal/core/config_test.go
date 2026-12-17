package core

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"vpsladder/internal/model"
)

// TestBuildConfigHasResolver 确保生成的客户端配置带 DNS 解析器与 TFO，
// 并且能通过 sing-box 的配置校验（校验失败会导致本地代理起不来）。
func TestBuildConfigHasResolver(t *testing.T) {
	plan := model.Plan{
		Host:       "203.0.113.10",
		UseHy2:     true,
		UseReality: true,
		Hy2:        model.Hy2Config{Port: 443, Password: "pw"},
		Reality:    model.RealityConfig{Port: 8443, UUID: "8b3f1b2c-4d5e-4f60-8a91-2c3d4e5f6071", SNI: "www.example.com", PublicKey: "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0", ShortID: "abcd1234"},
	}
	body, err := BuildConfig(plan, Options{MixedPort: 12080, APIPort: 19090, APISecret: "test-api-secret"})
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(body, &cfg); err != nil {
		t.Fatalf("生成的配置不是合法 JSON: %v", err)
	}
	exp, _ := cfg["experimental"].(map[string]any)
	capi, _ := exp["clash_api"].(map[string]any)
	if capi["secret"] != "test-api-secret" {
		t.Errorf("clash_api.secret = %v，应为 test-api-secret", capi["secret"])
	}
	dns, ok := cfg["dns"].(map[string]any)
	if !ok {
		t.Fatal("缺少 dns 段")
	}
	servers, _ := dns["servers"].([]any)
	if len(servers) < 1 {
		t.Fatal("dns.servers 为空")
	}
	first, _ := servers[0].(map[string]any)
	if first["type"] != "https" || first["detour"] != "proxy" {
		t.Errorf("首个解析器应为 https + detour=proxy，实际 %v", first)
	}
	route, _ := cfg["route"].(map[string]any)
	if route["default_domain_resolver"] != "remote" {
		t.Errorf("route.default_domain_resolver = %v，应为 remote", route["default_domain_resolver"])
	}
	for _, ob := range cfg["outbounds"].([]any) {
		m := ob.(map[string]any)
		if tag, _ := m["tag"].(string); tag == "hy2" || tag == "reality" {
			if m["tcp_fast_open"] != true {
				t.Errorf("%s 未开启 tcp_fast_open", tag)
			}
		}
	}

	// 用随包内核做一次真实校验（本机未解压时自动从内嵌 zip 解到临时目录，不静默跳过）
	assertSingBoxCheckPass(t, body)
}

func runCheck(exe, cfgPath string) (string, error) {
	cmd := exec.Command(exe, "check", "-c", cfgPath)
	cmd.SysProcAttr = hiddenAttr()
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// TestBuildConfigTUNExcludesDomainHostIPsAndRejectsOverseasIPv6 验证：
// 1) 域名节点的解析 IPv4/IPv6 全部写入 TUN route_exclude_address（去重）；
// 2) IPv4-only 节点开启 TUN 时在 direct 规则之后追加 ip_version=6 reject 防双栈黑洞；
// 3) 双栈节点（ListenIPv6=true）开启 TUN 时不拦截 IPv6；
// 4) 两种配置均通过真实 sing-box check。
func TestBuildConfigTUNExcludesDomainHostIPsAndRejectsOverseasIPv6(t *testing.T) {
	basePlan := model.Plan{
		Host:       "vpn.example.com",
		UseHy2:     true,
		UseReality: true,
		ListenIPv6: false,
		Hy2:        model.Hy2Config{Port: 443, Password: "pw"},
		Reality:    model.RealityConfig{Port: 8443, UUID: "8b3f1b2c-4d5e-4f60-8a91-2c3d4e5f6071", SNI: "www.example.com", PublicKey: "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0", ShortID: "abcd1234"},
	}

	body, err := BuildConfig(basePlan, Options{
		MixedPort:      12080,
		APIPort:        19090,
		APISecret:      "test-tun-secret",
		RouteMode:      RouteModeRule,
		EnableTUN:      true,
		ExcludeHostIPs: []string{"203.0.113.55", "203.0.113.55", "2001:db8::9", "not-an-ip"},
	})
	if err != nil {
		t.Fatalf("BuildConfig ipv4-only TUN: %v", err)
	}
	s := string(body)
	if !strings.Contains(s, `"203.0.113.55/32"`) || !strings.Contains(s, `"2001:db8::9/128"`) {
		t.Fatalf("域名节点解析 IP 未正确写入 route_exclude_address:\n%s", s)
	}
	if strings.Count(s, `"203.0.113.55/32"`) != 1 {
		t.Fatalf("route_exclude_address 应对重复 IP 去重")
	}

	var cfg map[string]any
	if err := json.Unmarshal(body, &cfg); err != nil {
		t.Fatal(err)
	}
	route := cfg["route"].(map[string]any)
	rules := route["rules"].([]any)
	privIdx, rejectV6Idx := -1, -1
	for i, rawRule := range rules {
		rm := rawRule.(map[string]any)
		if rm["ip_is_private"] == true {
			privIdx = i
		}
		if v, ok := rm["ip_version"].(float64); ok && v == 6 && rm["action"] == "reject" {
			rejectV6Idx = i
		}
	}
	if privIdx < 0 || rejectV6Idx <= privIdx {
		t.Fatalf("IPv4-only TUN 应在 ip_is_private direct 之后追加 ip_version=6 reject 规则: privIdx=%d rejectV6Idx=%d", privIdx, rejectV6Idx)
	}
	assertSingBoxCheckPass(t, body)

	// 双栈 VPS（ListenIPv6=true）不应拒绝海外 IPv6
	dualPlan := basePlan
	dualPlan.ListenIPv6 = true
	bodyDual, err := BuildConfig(dualPlan, Options{
		MixedPort:      12080,
		APIPort:        19090,
		APISecret:      "test-tun-secret-dual",
		RouteMode:      RouteModeRule,
		EnableTUN:      true,
		ExcludeHostIPs: []string{"203.0.113.55", "2001:db8::9"},
	})
	if err != nil {
		t.Fatalf("BuildConfig dual-stack TUN: %v", err)
	}
	if strings.Contains(string(bodyDual), `"ip_version": 6`) {
		t.Fatalf("双栈 VPS 开启 TUN 不应追加 ip_version=6 reject 规则")
	}
	assertSingBoxCheckPass(t, bodyDual)
}
