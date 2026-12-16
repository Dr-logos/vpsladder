package report

import (
	"os"
	"path/filepath"
	"testing"

	"vpsladder/internal/model"
)

func TestV141CleanArtifactsAndYAMLReservedScalar(t *testing.T) {
	// H3: report.Write 本身不删除用户自定义 -out 目录下的其它文件（包括自定义 qr-*.png）
	customDir := t.TempDir()
	userQR := filepath.Join(customDir, "qr-my-custom.png")
	staleHy2 := filepath.Join(customDir, "qr-hy2.png")
	if err := os.WriteFile(userQR, []byte("user-qr"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staleHy2, []byte("other-hy2"), 0o600); err != nil {
		t.Fatal(err)
	}

	p := model.Plan{
		Name:       "only-reality",
		Host:       "203.0.113.10",
		UseReality: true,
		Reality: model.RealityConfig{
			UUID:      "11111111-2222-3333-4444-555555555555",
			PublicKey: "PUBKEY",
			ShortID:   "abcd",
			SNI:       "gateway.icloud.com",
			Port:      443,
		},
	}
	if _, _, err := Write(customDir, p); err != nil {
		t.Fatalf("Write 失败: %v", err)
	}
	if _, err := os.Stat(userQR); err != nil {
		t.Fatal("H3 report.Write 不应删除用户自定义目录中的 qr-my-custom.png")
	}
	if _, err := os.Stat(staleHy2); err != nil {
		t.Fatal("H3 report.Write 不应删除用户自定义目录中的既有 qr-hy2.png")
	}

	// R7 + H3: 显式调用 CleanArtifacts（仅档案目录）只清理 5 个已知产物，不误删 profile.json 或自定义 qr-*.png
	profDir := t.TempDir()
	profHy2 := filepath.Join(profDir, "qr-hy2.png")
	profCustom := filepath.Join(profDir, "qr-user.png")
	profileFile := filepath.Join(profDir, "profile.json")
	_ = os.WriteFile(profHy2, []byte("old-hy2"), 0o600)
	_ = os.WriteFile(profCustom, []byte("keep-custom"), 0o600)
	_ = os.WriteFile(profileFile, []byte(`{"keep":true}`), 0o600)

	CleanArtifacts(profDir)
	if _, err := os.Stat(profHy2); !os.IsNotExist(err) {
		t.Fatal("R7 CleanArtifacts 应清理档案目录中的旧 qr-hy2.png")
	}
	if _, err := os.Stat(profCustom); err != nil {
		t.Fatal("H3 CleanArtifacts 不应误删未知名称的 qr-user.png")
	}
	if _, err := os.Stat(profileFile); err != nil {
		t.Fatal("CleanArtifacts 不应误删 profile.json")
	}

	// R9: yamlScalar 对 YAML 保留字必须加双引号
	for _, kw := range []string{"true", "false", "TRUE", "yes", "no", "on", "off", "null", "Null", "~"} {
		got := yamlScalar(kw)
		if got != `"`+kw+`"` {
			t.Fatalf("R9 YAML 保留字 %q 应加引号，实际 %q", kw, got)
		}
	}
	if got := yamlScalar("xtls-rprx-vision"); got != "xtls-rprx-vision" {
		t.Fatalf("普通合法标识符应保持裸输出，实际 %q", got)
	}
}
