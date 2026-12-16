package report

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"vpsladder/internal/model"
)

func samplePlan() model.Plan {
	return model.Plan{
		Name:       "rn-1",
		Host:       "203.0.113.9",
		UseReality: true,
		UseHy2:     true,
		Reality: model.RealityConfig{
			UUID:       "11111111-2222-4333-8444-555555555555",
			PrivateKey: "PRIV",
			PublicKey:  "PUBKEY",
			ShortID:    "abcd1234",
			SNI:        "gateway.icloud.com",
			Port:       443,
		},
		Hy2: model.Hy2Config{Password: "p@ss/w0rd", Port: 8443},
	}
}

func TestURIs(t *testing.T) {
	uris := URIs(samplePlan())
	if len(uris) != 2 {
		t.Fatalf("应生成 2 条链接，实际 %d", len(uris))
	}

	u, err := url.Parse(uris[0])
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "vless" {
		t.Fatalf("第一条应是 vless，实际 %s", u.Scheme)
	}
	if u.Host != "203.0.113.9:443" {
		t.Fatalf("host 不对: %s", u.Host)
	}
	if u.User.Username() != "11111111-2222-4333-8444-555555555555" {
		t.Fatalf("uuid 不对: %s", u.User.Username())
	}
	q := u.Query()
	for k, want := range map[string]string{
		"security": "reality",
		"sni":      "gateway.icloud.com",
		"pbk":      "PUBKEY",
		"sid":      "abcd1234",
		"flow":     "xtls-rprx-vision",
		"type":     "tcp",
		"fp":       "chrome",
	} {
		if q.Get(k) != want {
			t.Fatalf("参数 %s 应为 %q，实际 %q", k, want, q.Get(k))
		}
	}

	u2, err := url.Parse(uris[1])
	if err != nil {
		t.Fatal(err)
	}
	if u2.Scheme != "hysteria2" {
		t.Fatalf("第二条应是 hysteria2，实际 %s", u2.Scheme)
	}
	// hysteria2 的 URI 把口令放在 userinfo 的 username 位（没有冒号）
	if got := u2.User.Username(); got != "p@ss/w0rd" {
		t.Fatalf("口令转义后不一致: %q", got)
	}
	if u2.Host != "203.0.113.9:8443" {
		t.Fatalf("hy2 端口不对: %s", u2.Host)
	}
	if u2.Query().Get("insecure") != "1" {
		t.Fatal("自签证书需要 insecure=1")
	}
}

func TestMihomoContainsRealityFields(t *testing.T) {
	y := Mihomo(samplePlan())
	for _, want := range []string{"type: vless", "reality-opts:", "public-key:", "short-id:", "flow: xtls-rprx-vision", "type: hysteria2", "skip-cert-verify: true", "MATCH,PROXY"} {
		if !strings.Contains(y, want) {
			t.Fatalf("mihomo 配置缺少 %q\n%s", want, y)
		}
	}
}

func TestSingBoxClientValid(t *testing.T) {
	body, err := SingBoxClient(samplePlan())
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(body, &cfg); err != nil {
		t.Fatalf("不是合法 JSON: %v", err)
	}
	outbounds, ok := cfg["outbounds"].([]any)
	if !ok || len(outbounds) != 3 {
		t.Fatalf("outbounds 数量不对: %v", cfg["outbounds"])
	}
	first := outbounds[0].(map[string]any)
	if first["type"] != "vless" {
		t.Fatalf("首个 outbound 应为 vless: %v", first["type"])
	}
	tls := first["tls"].(map[string]any)
	reality := tls["reality"].(map[string]any)
	if reality["public_key"] != "PUBKEY" {
		t.Fatalf("public_key 不对: %v", reality["public_key"])
	}
}

func TestWriteCreatesFiles(t *testing.T) {
	dir := t.TempDir()
	files, uris, err := Write(dir, samplePlan())
	if err != nil {
		t.Fatal(err)
	}
	if len(uris) != 2 {
		t.Fatalf("链接数不对: %d", len(uris))
	}
	for _, key := range []string{"links", "mihomo", "singbox"} {
		if files[key] == "" {
			t.Fatalf("缺少产物 %s", key)
		}
	}
}
