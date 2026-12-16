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
