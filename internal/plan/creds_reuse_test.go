package plan

import (
	"testing"

	"vpsladder/internal/model"
)

// TestRedeployReusesCredentials 重部署必须沿用旧凭据，否则已分发的客户端配置会失效。
func TestRedeployReusesCredentials(t *testing.T) {
	prev := model.Plan{
		Name:       "demo",
		Host:       "203.0.113.10",
		UseReality: true,
		UseHy2:     true,
		Reality: model.RealityConfig{
			UUID:       "11111111-2222-4333-8444-555555555555",
			PrivateKey: "OLD_PRIVATE",
			PublicKey:  "OLD_PUBLIC",
			ShortID:    "deadbeef",
			SNI:        "www.example.com",
			Port:       8443,
		},
		Hy2: model.Hy2Config{Password: "old-password", Port: 443},
	}
	p, err := Build("demo", "203.0.113.10", model.HostInfo{}, 22, Options{Previous: &prev})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if p.Reality.UUID != prev.Reality.UUID {
		t.Errorf("UUID 变了: %s → %s", prev.Reality.UUID, p.Reality.UUID)
	}
	if p.Reality.PrivateKey != prev.Reality.PrivateKey {
		t.Error("REALITY 私钥变了")
	}
	if p.Reality.PublicKey != prev.Reality.PublicKey || p.Reality.ShortID != prev.Reality.ShortID {
		t.Error("REALITY 公钥或 shortId 变了")
	}
	if p.Hy2.Password != prev.Hy2.Password {
		t.Error("Hysteria2 密码变了")
	}
	if p.Reality.Port != 8443 || p.Hy2.Port != 443 {
		t.Errorf("端口变了: %d/%d", p.Reality.Port, p.Hy2.Port)
	}
}

// TestFirstDeployGeneratesCredentials 首次部署必须生成新凭据。
func TestFirstDeployGeneratesCredentials(t *testing.T) {
	p, err := Build("new", "203.0.113.10", model.HostInfo{}, 22, Options{})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if p.Reality.UUID == "" || p.Reality.PrivateKey == "" || p.Hy2.Password == "" {
		t.Fatal("首次部署没有生成凭据")
	}
}
