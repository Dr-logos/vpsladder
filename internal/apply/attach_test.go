package apply

import (
	"strings"
	"testing"

	"vpsladder/internal/creds"
	"vpsladder/internal/model"
)

func TestParseServerPlanRoundTripWithSharesIgnored(t *testing.T) {
	priv, pub, err := creds.RealityKeypair()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := creds.UUID()
	mainPlan := model.Plan{
		Name:       "sg-prod",
		Host:       "203.0.113.10",
		Layout:     model.LayoutIsolated,
		UseReality: true,
		UseHy2:     true,
		ListenIPv6: true,
		Reality: model.RealityConfig{
			UUID:       u,
			PrivateKey: priv,
			PublicKey:  pub,
			ShortID:    "a1b2c3d4",
			SNI:        "gateway.icloud.com",
			Port:       443,
		},
		Hy2: model.Hy2Config{
			Password: "main-hy2-password-1234",
			Port:     8443,
		},
	}
	shares := []model.ShareRecord{
		{
			ID:      "s-a1b2c3",
			Label:   "friend-a",
			Enabled: true,
			Port:    20000,
			Reality: &model.ShareReality{Port: 20000, UUID: "11111111-1111-1111-1111-111111111111"},
			Hy2:     &model.ShareHy2{Port: 20000, Password: "share-hy2-password"},
		},
	}

	cfgBytes, err := BuildServerConfig(mainPlan, shares)
	if err != nil {
		t.Fatalf("BuildServerConfig: %v", err)
	}
	parsed, err := ParseServerPlan(cfgBytes, model.LayoutIsolated, "sg-prod", "203.0.113.10")
	if err != nil {
		t.Fatalf("ParseServerPlan: %v", err)
	}
	got := parsed.Plan
	if !got.UseReality || !got.UseHy2 || !got.ListenIPv6 || got.EffectiveLayout() != model.LayoutIsolated {
		t.Fatalf("基础标志解析不对: %+v", got)
	}
	if got.Reality.UUID != u || got.Reality.PrivateKey != priv || got.Reality.PublicKey != pub ||
		got.Reality.ShortID != "a1b2c3d4" || got.Reality.SNI != "gateway.icloud.com" || got.Reality.Port != 443 {
		t.Fatalf("REALITY 往返不匹配:\ngot =%+v\nwant=%+v", got.Reality, mainPlan.Reality)
	}
	if got.Hy2.Password != mainPlan.Hy2.Password || got.Hy2.Port != 8443 {
		t.Fatalf("HY2 往返不匹配: %+v", got.Hy2)
	}
	if parsed.Hy2CertPath != certPath {
		t.Fatalf("证书路径不对: %q", parsed.Hy2CertPath)
	}
	if ok, reason := PlansMatch(mainPlan, got); !ok {
		t.Fatalf("往返 Plan 应当完全一致，实际差异：%s", reason)
	}
}

func TestParseServerPlanLegacyCustomTagsAndRejectsAmbiguous(t *testing.T) {
	priv, pub, err := creds.RealityKeypair()
	if err != nil {
		t.Fatal(err)
	}
	// 旧版自定义 tag 名称 + IPv4-only listen
	legacyCfg := `{
	  "inbounds": [
	    {
	      "type": "vless",
	      "tag": "legacy-vless-in",
	      "listen": "0.0.0.0",
	      "listen_port": 443,
	      "users": [{"name": "oldnode", "uuid": "11111111-2222-3333-4444-555555555555", "flow": "xtls-rprx-vision"}],
	      "tls": {"enabled": true, "server_name": "www.apple.com", "reality": {"enabled": true, "private_key": "` + priv + `", "short_id": ["deadbeef"]}}
	    },
	    {
	      "type": "vless",
	      "tag": "vpsladder-share-s-010203-reality",
	      "listen": "0.0.0.0",
	      "listen_port": 20000,
	      "users": [{"name": "share", "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "flow": "xtls-rprx-vision"}],
	      "tls": {"enabled": true, "server_name": "www.apple.com", "reality": {"enabled": true, "private_key": "` + priv + `", "short_id": ["deadbeef"]}}
	    }
	  ]
	}`
	parsed, err := ParseServerPlan([]byte(legacyCfg), model.LayoutLegacy, "", "198.51.100.7")
	if err != nil {
		t.Fatalf("旧版单 VLESS 样本解析失败: %v", err)
	}
	if parsed.Plan.Name != "oldnode" || parsed.Plan.ListenIPv6 || !parsed.Plan.UseReality || parsed.Plan.UseHy2 || parsed.Plan.Reality.PublicKey != pub {
		t.Fatalf("旧版样本字段不对: %+v", parsed.Plan)
	}

	// 多候选无标准 tag 时必须报错
	ambig := `{
	  "inbounds": [
	    {"type":"hysteria2","tag":"hy-a","listen":"::","listen_port":443,"users":[{"password":"a"}]},
	    {"type":"hysteria2","tag":"hy-b","listen":"::","listen_port":8443,"users":[{"password":"b"}]}
	  ]
	}`
	if _, err := ParseServerPlan([]byte(ambig), model.LayoutLegacy, "x", "198.51.100.7"); err == nil || !strings.Contains(err.Error(), "2 个非分享 Hysteria2") {
		t.Fatalf("多候选入站应报错，实际 %v", err)
	}
}

func TestPlansMatchDetectsDrift(t *testing.T) {
	priv, pub, _ := creds.RealityKeypair()
	base := model.Plan{
		Name: "n", Host: "203.0.113.10", Layout: model.LayoutIsolated,
		UseReality: true, UseHy2: true,
		Reality: model.RealityConfig{Port: 443, UUID: "11111111-2222-3333-4444-555555555555", PrivateKey: priv, PublicKey: pub, ShortID: "abcd1234", SNI: "gateway.icloud.com"},
		Hy2:     model.Hy2Config{Port: 443, Password: "pw1", CertPinSHA256: "PIN1"},
	}

	cases := []struct {
		name   string
		mutate func(*model.Plan)
	}{
		{"layout", func(p *model.Plan) { p.Layout = model.LayoutLegacy }},
		{"useReality", func(p *model.Plan) { p.UseReality = false }},
		{"realityPort", func(p *model.Plan) { p.Reality.Port = 8443 }},
		{"realityUUID", func(p *model.Plan) { p.Reality.UUID = "99999999-2222-3333-4444-555555555555" }},
		{"realityShortID", func(p *model.Plan) { p.Reality.ShortID = "9999" }},
		{"realitySNI", func(p *model.Plan) { p.Reality.SNI = "www.apple.com" }},
		{"hy2Port", func(p *model.Plan) { p.Hy2.Port = 8443 }},
		{"hy2Password", func(p *model.Plan) { p.Hy2.Password = "pw2" }},
		{"hy2Pin", func(p *model.Plan) { p.Hy2.CertPinSHA256 = "PIN2" }},
	}
	for _, tc := range cases {
		rem := base
		tc.mutate(&rem)
		if ok, _ := PlansMatch(base, rem); ok {
			t.Fatalf("变更 %s 时 PlansMatch 应返回不一致", tc.name)
		}
	}
}

func TestBuildServerConfigRespectsFlowNoneRoundTrip(t *testing.T) {
	priv, pub, err := creds.RealityKeypair()
	if err != nil {
		t.Fatal(err)
	}
	p := model.Plan{
		Name: "noflow", Host: "203.0.113.10", Layout: model.LayoutIsolated,
		UseReality: true,
		Reality: model.RealityConfig{
			UUID: "11111111-2222-3333-4444-555555555555", PrivateKey: priv, PublicKey: pub,
			ShortID: "abcd1234", SNI: "gateway.icloud.com", Port: 443, Flow: "none",
		},
	}
	shares := []model.ShareRecord{
		{ID: "s-112233", Enabled: true, Port: 20000, Reality: &model.ShareReality{Port: 20000, UUID: "22222222-2222-3333-4444-555555555555"}},
	}
	cfg, err := BuildServerConfig(p, shares)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cfg), "xtls-rprx-vision") {
		t.Fatalf("N2 Flow=none 时主入站与分享入站均不应硬编码 xtls-rprx-vision:\n%s", string(cfg))
	}
	parsed, err := ParseServerPlan(cfg, model.LayoutIsolated, "noflow", "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Plan.Reality.Flow != "none" {
		t.Fatalf("Flow=none 往返应保持 none，实际 %q", parsed.Plan.Reality.Flow)
	}
	// N2: PlansMatch 也应检测 Flow 漂移
	withVision := parsed.Plan
	withVision.Reality.Flow = ""
	if ok, _ := PlansMatch(withVision, parsed.Plan); ok {
		t.Fatal("N2 PlansMatch 应检测到 flow 漂移（vision vs none）")
	}
}
