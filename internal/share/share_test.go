package share

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"vpsladder/internal/model"
)

func sampleDualPlan() model.Plan {
	spki := sha256.Sum256([]byte("sample-spki-public-key"))
	cert := sha256.Sum256([]byte("sample-der-certificate"))
	return model.Plan{
		Name:       "rn-sg-1",
		Host:       "203.0.113.10",
		UseReality: true,
		UseHy2:     true,
		ListenIPv6: true,
		Reality: model.RealityConfig{
			UUID:       "11111111-2222-3333-4444-555555555555",
			PrivateKey: "SUPER-SECRET-REALITY-PRIVATE-KEY-MUST-NOT-LEAK",
			PublicKey:  "abcdef0123456789PUBLICKEY",
			ShortID:    "a1b2c3d4",
			SNI:        "gateway.icloud.com",
			Port:       443,
		},
		Hy2: model.Hy2Config{
			Password:      "hy2-secret-pass-9876",
			Port:          8443,
			CertPinSHA256: base64.StdEncoding.EncodeToString(spki[:]),
			CertSHA256:    hex.EncodeToString(cert[:]),
		},
	}
}

func TestEncodeDecodeAppLinkRoundTripAndNoSecretsLeak(t *testing.T) {
	orig := sampleDualPlan()
	link, err := EncodeAppLink(orig)
	if err != nil {
		t.Fatalf("EncodeAppLink 失败: %v", err)
	}
	if !strings.HasPrefix(link, "vpsladder://import?d=") {
		t.Fatalf("专用链接前缀不对: %s", link)
	}

	// 检查原始编码 JSON 绝不包含私钥或 SSH 字段
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	rawJSON, err := base64.RawURLEncoding.DecodeString(u.Query().Get("d"))
	if err != nil {
		t.Fatalf("base64url 解码失败: %v", err)
	}
	jsonText := string(rawJSON)
	for _, forbidden := range []string{
		orig.Reality.PrivateKey,
		"private_key",
		"PrivateKey",
		"key_inline",
		"passphrase",
		"ssh_port",
		"connection",
	} {
		if strings.Contains(jsonText, forbidden) {
			t.Fatalf("专用链接 JSON 泄露了禁止字段 %q: %s", forbidden, jsonText)
		}
	}

	parsed, err := Decode(link)
	if err != nil {
		t.Fatalf("Decode 失败: %v", err)
	}
	if parsed.Kind != "app" {
		t.Fatalf("Kind 应为 app，实际 %q", parsed.Kind)
	}
	got := parsed.Plan
	if got.Name != orig.Name || got.Host != orig.Host || !got.UseReality || !got.UseHy2 || !got.ListenIPv6 {
		t.Fatalf("基础字段不匹配: got=%+v", got)
	}
	if got.Reality.PrivateKey != "" {
		t.Fatalf("导入结果绝不应包含 Reality.PrivateKey: %q", got.Reality.PrivateKey)
	}
	if got.Reality.UUID != orig.Reality.UUID || got.Reality.PublicKey != orig.Reality.PublicKey ||
		got.Reality.ShortID != orig.Reality.ShortID || got.Reality.SNI != orig.Reality.SNI || got.Reality.Port != orig.Reality.Port {
		t.Fatalf("REALITY 字段不匹配: got=%+v", got.Reality)
	}
	if got.Hy2.Password != orig.Hy2.Password || got.Hy2.Port != orig.Hy2.Port ||
		got.Hy2.CertPinSHA256 != orig.Hy2.CertPinSHA256 || got.Hy2.CertSHA256 != orig.Hy2.CertSHA256 {
		t.Fatalf("Hy2 字段不匹配（含 SPKI pin）: got=%+v", got.Hy2)
	}
}

func TestDecodeVLESSLink(t *testing.T) {
	raw := "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?encryption=none&flow=xtls-rprx-vision&fp=chrome&headerType=none&pbk=PUBKEY123&security=reality&sid=abcd1234&sni=gateway.icloud.com&type=tcp#friend-node-reality"
	parsed, err := Decode(raw)
	if err != nil {
		t.Fatalf("解析有效 VLESS 链接失败: %v", err)
	}
	if parsed.Kind != "vless" || !parsed.Plan.UseReality || parsed.Plan.UseHy2 {
		t.Fatalf("解析类型不对: %+v", parsed)
	}
	if parsed.Plan.Name != "friend-node" {
		t.Fatalf("应去掉 -reality 后缀，实际 %q", parsed.Plan.Name)
	}
	if parsed.Plan.Reality.Flow != "xtls-rprx-vision" || parsed.Plan.Reality.Fingerprint != "chrome" {
		t.Fatalf("flow/fp 不匹配: %+v", parsed.Plan.Reality)
	}

	// 不带 flow 的外部 REALITY 链接应记录 flow="none" 而不是强加 vision
	noFlow := "vless://11111111-2222-3333-4444-555555555555@[2001:db8::1]:8443?security=reality&pbk=PUBKEY&sni=www.apple.com&fp=firefox#v6node"
	p2, err := Decode(noFlow)
	if err != nil {
		t.Fatalf("IPv6 无 flow VLESS 解析失败: %v", err)
	}
	if p2.Plan.Host != "2001:db8::1" || p2.Plan.Reality.Flow != "none" || p2.Plan.Reality.Fingerprint != "firefox" {
		t.Fatalf("IPv6/无 flow 字段不对: %+v", p2.Plan)
	}
}

func TestDecodeRejectsGeneralHy2AndUnsupportedVLESS(t *testing.T) {
	for _, u := range []string{
		"hysteria2://pass@203.0.113.10:443?sni=203.0.113.10&insecure=1#n1",
		"hy2://pass@203.0.113.10:443?sni=203.0.113.10#n2",
	} {
		_, err := Decode(u)
		if err == nil || !strings.Contains(err.Error(), "vpsladder://") {
			t.Fatalf("通用 HY2 链接应拒绝并提示使用专用链接，实际 err=%v", err)
		}
	}

	badVLESS := []string{
		"vless://uuid@203.0.113.10:443?security=reality&pbk=PUB&sni=a.com&type=ws#ws",
		"vless://uuid@203.0.113.10:443?security=tls&sni=a.com&type=tcp#tls",
		"vless://uuid@203.0.113.10:443?security=reality&sni=a.com#nopbk",
		"vless://uuid@203.0.113.10:443?security=reality&pbk=PUB#nosni",
		"vless://uuid@203.0.113.10#noport",
	}
	for _, u := range badVLESS {
		if _, err := Decode(u); err == nil {
			t.Fatalf("非法/不支持的 VLESS 链接应被拒绝: %s", u)
		}
	}
}

func TestDecodeRejectsMalformedVersionUnknownFieldsAndOversize(t *testing.T) {
	makeApp := func(m map[string]any) string {
		b, _ := json.Marshal(m)
		return "vpsladder://import?d=" + base64.RawURLEncoding.EncodeToString(b)
	}

	cases := []struct {
		name string
		raw  string
	}{
		{"empty", "   "},
		{"garbage", "hello world not a link"},
		{"bad_base64", "vpsladder://import?d=%%%not-base64%%%"},
		{"wrong_version", makeApp(map[string]any{"v": 2, "name": "a", "host": "1.2.3.4", "reality": map[string]any{"port": 443, "uuid": "u", "pbk": "p", "sid": "s", "sni": "a.com"}})},
		{"unknown_field", makeApp(map[string]any{"v": 1, "name": "a", "host": "1.2.3.4", "ssh_password": "leak", "reality": map[string]any{"port": 443, "uuid": "u", "pbk": "p", "sid": "s", "sni": "a.com"}})},
		{"no_protocols", makeApp(map[string]any{"v": 1, "name": "a", "host": "1.2.3.4"})},
		{"bad_pin", makeApp(map[string]any{"v": 1, "name": "a", "host": "1.2.3.4", "hy2": map[string]any{"port": 443, "password": "pw", "pin": "not-32-bytes"}})},
		{"bad_cert_hex", makeApp(map[string]any{"v": 1, "name": "a", "host": "1.2.3.4", "hy2": map[string]any{"port": 443, "password": "pw", "cert": "1234"}})},
		{"control_char_host", makeApp(map[string]any{"v": 1, "name": "a", "host": "1.2.3.4\nmalicious: true", "hy2": map[string]any{"port": 443, "password": "pw"}})},
		{"oversized", "vpsladder://import?d=" + strings.Repeat("A", MaxLinkBytes+10)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Decode(tc.raw); err == nil {
				t.Fatalf("用例 %s 应报错却成功了", tc.name)
			}
		})
	}
}

func TestExtractSingleLinkFromForwardedText(t *testing.T) {
	link, err := EncodeAppLink(sampleDualPlan())
	if err != nil {
		t.Fatal(err)
	}
	forwarded := "兄弟这是我的节点，直接粘贴导入：\n" + link + "\n别发群里"
	parsed, err := Decode(forwarded)
	if err != nil {
		t.Fatalf("应能从转发文本中提取单条链接: %v", err)
	}
	if parsed.Plan.Name != "rn-sg-1" {
		t.Fatalf("提取结果不对: %+v", parsed.Plan)
	}

	// 多条链接必须拒绝
	if _, err := Decode(link + "\n" + link); err == nil {
		t.Fatal("包含多条链接时应报错")
	}
}

func TestFilterPlan(t *testing.T) {
	orig := sampleDualPlan()
	rOnly, err := FilterPlan(orig, []string{"reality"})
	if err != nil || !rOnly.UseReality || rOnly.UseHy2 {
		t.Fatalf("筛选 reality 失败: err=%v plan=%+v", err, rOnly)
	}
	hOnly, err := FilterPlan(orig, []string{"hy2"})
	if err != nil || hOnly.UseReality || !hOnly.UseHy2 {
		t.Fatalf("筛选 hy2 失败: err=%v plan=%+v", err, hOnly)
	}
	if _, err := FilterPlan(rOnly, []string{"hy2"}); err == nil {
		t.Fatal("筛选未启用的协议应报错")
	}
}

func TestV141AllowlistsChatPunctuationAndRuneLimit(t *testing.T) {
	// R3: 非法 uuid / sid / flow / fp 必须在解析阶段即被拒绝
	badLinks := []string{
		"vless://not-a-uuid@203.0.113.10:443?security=reality&pbk=PUB&sni=a.com&sid=abcd#baduuid",
		"vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=reality&pbk=PUB&sni=a.com&sid=abc#oddsid",
		"vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=reality&pbk=PUB&sni=a.com&sid=zzzz#nonhexsid",
		"vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=reality&pbk=PUB&sni=a.com&sid=0123456789abcdef00#longsid",
		"vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=reality&pbk=PUB&sni=a.com&flow=bogus-flow#badflow",
		"vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=reality&pbk=PUB&sni=a.com&fp=true#badfp",
	}
	for _, raw := range badLinks {
		if _, err := Decode(raw); err == nil {
			t.Fatalf("R3 非法参数链接应被拒绝: %s", raw)
		}
	}

	// R4: 聊天复制的中文标点/括号紧贴链接也能正确提取
	appLink, err := EncodeAppLink(sampleDualPlan())
	if err != nil {
		t.Fatal(err)
	}
	chatSamples := []string{
		"给你发节点链接：" + appLink + "。",
		"「" + appLink + "」（拿去用，别外传！）",
		"节点如下<" + appLink + ">.",
	}
	for _, sample := range chatSamples {
		parsed, err := Decode(sample)
		if err != nil || parsed.Plan.Name != "rn-sg-1" {
			t.Fatalf("R4 应从带标点聊天文本提取成功 %q: err=%v plan=%+v", sample, err, parsed.Plan)
		}
	}

	// R8: 中文名称按 rune 计数（60 个汉字应允许，129 个汉字应拒绝）
	p60 := sampleDualPlan()
	p60.Name = strings.Repeat("新", 60) // 180 字节但仅 60 字符
	l60, err := EncodeAppLink(p60)
	if err != nil {
		t.Fatalf("R8 60 个汉字名称应允许编码: %v", err)
	}
	got60, err := Decode(l60)
	if err != nil || got60.Plan.Name != p60.Name {
		t.Fatalf("R8 60 个汉字名称应允许解码: err=%v", err)
	}

	p129 := sampleDualPlan()
	p129.Name = strings.Repeat("新", 129)
	if _, err := EncodeAppLink(p129); err == nil {
		t.Fatal("R8 超过 128 个字符的名称应拒绝")
	}
}
