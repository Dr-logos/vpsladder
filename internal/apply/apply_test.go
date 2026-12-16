package apply

import (
	"encoding/json"
	"strings"
	"testing"

	"vpsladder/internal/model"
	"vpsladder/internal/plan"
)

func mkPlan(t *testing.T, ipv6 bool) model.Plan {
	t.Helper()
	p, err := plan.Build("rn-1", "203.0.113.9", model.HostInfo{IPv6Global: ipv6}, 22, plan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSingBoxConfigShape(t *testing.T) {
	p := mkPlan(t, false)
	body, err := SingBoxConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Log      map[string]any   `json:"log"`
		Inbounds []map[string]any `json:"inbounds"`
		Route    map[string]any   `json:"route"`
	}
	if err := json.Unmarshal(body, &cfg); err != nil {
		t.Fatalf("配置不是合法 JSON: %v", err)
	}
	if len(cfg.Inbounds) != 2 {
		t.Fatalf("应有 2 个入站，实际 %d", len(cfg.Inbounds))
	}

	reality := cfg.Inbounds[0]
	if reality["type"] != "vless" || reality["listen_port"].(float64) != 443 {
		t.Fatalf("REALITY 入站字段不对: %v", reality)
	}
	if reality["listen"] != "0.0.0.0" {
		t.Fatalf("无 IPv6 时应监听 0.0.0.0，实际 %v", reality["listen"])
	}
	users := reality["users"].([]any)
	user := users[0].(map[string]any)
	if user["uuid"] != p.Reality.UUID || user["flow"] != "xtls-rprx-vision" {
		t.Fatalf("用户字段不对: %v", user)
	}
	tlsBlock := reality["tls"].(map[string]any)
	if tlsBlock["server_name"] != p.Reality.SNI {
		t.Fatalf("server_name 不对: %v", tlsBlock["server_name"])
	}
	realityBlock := tlsBlock["reality"].(map[string]any)
	if realityBlock["private_key"] != p.Reality.PrivateKey {
		t.Fatal("REALITY 私钥没写进配置")
	}
	handshake := realityBlock["handshake"].(map[string]any)
	if handshake["server"] != p.Reality.SNI || handshake["server_port"].(float64) != 443 {
		t.Fatalf("handshake 不对: %v", handshake)
	}

	hy2 := cfg.Inbounds[1]
	if hy2["type"] != "hysteria2" {
		t.Fatalf("第二个入站应为 hysteria2: %v", hy2["type"])
	}
	hy2tls := hy2["tls"].(map[string]any)
	alpn, _ := hy2tls["alpn"].([]any)
	if len(alpn) != 1 || alpn[0] != "h3" {
		t.Fatalf("hy2 必须声明 alpn h3: %v", hy2tls["alpn"])
	}
	if hy2tls["certificate_path"] == "" {
		t.Fatal("hy2 缺少证书路径")
	}
	if cfg.Route["final"] != "direct" {
		t.Fatalf("route.final 应为 direct: %v", cfg.Route["final"])
	}
}

func TestSingBoxConfigIPv6Listen(t *testing.T) {
	p := mkPlan(t, true)
	body, _ := SingBoxConfig(p)
	var cfg struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	_ = json.Unmarshal(body, &cfg)
	if cfg.Inbounds[0]["listen"] != "::" {
		t.Fatalf("有 IPv6 时应监听 ::，实际 %v", cfg.Inbounds[0]["listen"])
	}
}

func TestRenderApplySubstitutes(t *testing.T) {
	p := mkPlan(t, false)
	s := RenderApply(p)
	if strings.Contains(s, "__PORTS__") || strings.Contains(s, "__NAME__") || strings.Contains(s, "__BBR__") {
		t.Fatal("模板占位符没有被替换干净")
	}
	if !strings.Contains(s, "443/tcp") || !strings.Contains(s, "443/udp") {
		t.Fatal("端口没有写进脚本")
	}
	if !strings.Contains(s, `"name":"rn-1"`) {
		t.Fatal("状态文件里没有节点名")
	}
}

func TestRenderBootstrapSubstitutes(t *testing.T) {
	p := mkPlan(t, false)
	s := RenderBootstrap(p)
	if strings.Contains(s, "__CN__") || strings.Contains(s, "__SAN__") {
		t.Fatal("证书占位符没有替换")
	}
	if !strings.Contains(s, "IP:203.0.113.9") {
		t.Fatal("IP 型主机应写入 IP SAN")
	}

	p2 := p
	p2.Host = "vpn.example.com"
	s2 := RenderBootstrap(p2)
	if !strings.Contains(s2, "DNS:vpn.example.com") {
		t.Fatal("域名型主机应写入 DNS SAN")
	}
}

func TestParseMarker(t *testing.T) {
	stage, pct, msg, ok := ParseMarker("__LADDER__|progress|42|安装依赖")
	if !ok || stage != "progress" || pct != 42 || msg != "安装依赖" {
		t.Fatalf("解析失败: %q %d %q", stage, pct, msg)
	}
	if _, _, _, ok := ParseMarker("普通日志行"); ok {
		t.Fatal("普通行不该被识别为标记")
	}
}

func TestSanitizeName(t *testing.T) {
	got := sanitizeName(`he"llo wo'rld; rm -rf /`)
	if strings.ContainsAny(got, `"' ;/`) {
		t.Fatalf("名称未净化: %q", got)
	}
	if sanitizeName("") != "node" {
		t.Fatal("空名称应回退为 node")
	}
}
