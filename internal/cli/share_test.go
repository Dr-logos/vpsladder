package cli

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vpsladder/internal/model"
	"vpsladder/internal/service"
)

func TestCLIShareAndImportFlow(t *testing.T) {
	home := t.TempDir()
	svc, err := service.New(home)
	if err != nil {
		t.Fatal(err)
	}
	spki := sha256.Sum256([]byte("cli-spki"))
	cert := sha256.Sum256([]byte("cli-cert"))
	if err := svc.Store.Save(model.Profile{
		Source: model.SourceSSH,
		Connection: model.Connection{
			Name:     "own-node",
			Host:     "198.51.100.7",
			Port:     22,
			User:     "root",
			Auth:     model.AuthPassword,
			Password: "root-secret-password",
		},
		Plan: model.Plan{
			Name:       "own-node",
			Host:       "198.51.100.7",
			UseReality: true,
			UseHy2:     true,
			Reality: model.RealityConfig{
				UUID:       "11111111-1111-1111-1111-111111111111",
				PrivateKey: "PRIVATE-KEY-SECRET",
				PublicKey:  "PUBLIC-KEY-VALUE",
				ShortID:    "aabbccdd",
				SNI:        "gateway.icloud.com",
				Port:       443,
			},
			Hy2: model.Hy2Config{
				Password:      "hy2-pass-123456",
				Port:          8443,
				CertPinSHA256: base64.StdEncoding.EncodeToString(spki[:]),
				CertSHA256:    hex.EncodeToString(cert[:]),
			},
		},
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	if code := cmdShare([]string{"own-node", "-only", "app", "-home", home}); code != 0 {
		t.Fatalf("cmdShare -only app 返回非零退出码: %d", code)
	}
	if code := cmdShare([]string{"own-node", "-json", "-home", home}); code != 0 {
		t.Fatalf("cmdShare -json 返回非零退出码: %d", code)
	}

	bundle, err := svc.ShareLinks("own-node", nil)
	if err != nil {
		t.Fatal(err)
	}

	// 同名不带 -yes（非交互）应被阻断
	if code := cmdImport([]string{"-home", home, bundle.AppLink}); code == 0 {
		t.Fatal("非交互同名导入未带 -yes 应失败")
	}

	// 改名导入应成功，且从文件导入也支持
	linkFile := filepath.Join(t.TempDir(), "share.txt")
	if err := os.WriteFile(linkFile, []byte(bundle.AppLink+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := cmdImport([]string{"-home", home, "-name", "imported-from-file", linkFile}); code != 0 {
		t.Fatalf("cmdImport 从文件改名导入失败: %d", code)
	}

	got, err := svc.Get("imported-from-file")
	if err != nil {
		t.Fatalf("未找到导入的档案: %v", err)
	}
	if !got.IsImported() || got.Plan.Hy2.CertPinSHA256 == "" || got.Plan.Reality.PrivateKey != "" {
		t.Fatalf("导入档案字段异常: %+v", got)
	}
}
