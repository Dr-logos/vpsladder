package report

import (
	"encoding/json"
	"strings"
	"testing"

	"vpsladder/internal/model"
)

func TestReportHy2PinningDisablesInsecure(t *testing.T) {
	const spkiPin = "ElrdEgEDNpEtDPMtiKP/icigAcPjX9SSrJaOuIkA8Oc="
	const certHex = "f702857170b5419ec49b099df6dbc55f94d77e89627ebef0e948a3875828530e"
	p := model.Plan{
		Name:   "sec-node",
		Host:   "203.0.113.10",
		UseHy2: true,
		Hy2: model.Hy2Config{
			Port:          443,
			Password:      "pw1234567890123456789012",
			CertPinSHA256: spkiPin,
			CertSHA256:    certHex,
		},
	}

	uris := URIs(p)
	if len(uris) != 1 {
		t.Fatalf("期望 1 条 URI，实际 %v", uris)
	}
	if !strings.Contains(uris[0], "pinSHA256="+certHex) || strings.Contains(uris[0], "insecure=1") {
		t.Fatalf("已固定证书的 Hysteria2 URI 应带 pinSHA256 且不带 insecure=1，实际 %s", uris[0])
	}

	mihomo := Mihomo(p)
	if !strings.Contains(mihomo, `fingerprint: "`+certHex+`"`) || !strings.Contains(mihomo, "skip-cert-verify: false") {
		t.Fatalf("已固定证书的 Mihomo 配置应包含 fingerprint 与 skip-cert-verify: false:\n%s", mihomo)
	}

	sbBytes, err := SingBoxClient(p)
	if err != nil {
		t.Fatalf("SingBoxClient: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(sbBytes, &cfg); err != nil {
		t.Fatal(err)
	}
	hy2 := cfg["outbounds"].([]any)[0].(map[string]any)
	tlsCfg := hy2["tls"].(map[string]any)
	if tlsCfg["insecure"] != false {
		t.Fatalf("SingBoxClient 固定证书时 insecure 应为 false，实际 %v", tlsCfg["insecure"])
	}
	pins, _ := tlsCfg["certificate_public_key_sha256"].([]any)
	if len(pins) != 1 || pins[0] != spkiPin {
		t.Fatalf("SingBoxClient 应包含 certificate_public_key_sha256，实际 %v", pins)
	}
}
