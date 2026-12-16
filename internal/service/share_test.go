package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpsladder/internal/core"
	"vpsladder/internal/model"
	"vpsladder/internal/report"
)

func seedSSHProfile(t *testing.T, svc *Service, name string) model.Profile {
	t.Helper()
	spki := sha256.Sum256([]byte("test-spki-pin"))
	cert := sha256.Sum256([]byte("test-cert-der"))
	p := model.Profile{
		Source: model.SourceSSH,
		Connection: model.Connection{
			Name:       name,
			Host:       "203.0.113.55",
			Port:       22,
			User:       "root",
			Auth:       model.AuthPassword,
			Password:   "super-secret-root-password",
			Passphrase: "secret-key-passphrase",
		},
		Plan: model.Plan{
			Name:       name,
			Host:       "203.0.113.55",
			UseReality: true,
			UseHy2:     true,
			Reality: model.RealityConfig{
				UUID:       "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
				PrivateKey: "REALITY-PRIVATE-KEY-DO-NOT-SHARE",
				PublicKey:  "REALITY-PUBLIC-KEY-123456",
				ShortID:    "1234abcd",
				SNI:        "gateway.icloud.com",
				Port:       443,
			},
			Hy2: model.Hy2Config{
				Password:      "hy2-client-pass-999",
				Port:          8443,
				CertPinSHA256: base64.StdEncoding.EncodeToString(spki[:]),
				CertSHA256:    hex.EncodeToString(cert[:]),
			},
		},
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
	if err := svc.Store.Save(p); err != nil {
		t.Fatalf("保存种子档案失败: %v", err)
	}
	return p
}

func TestShareAndImportRoundTripPreservesSPKIPinAndStripsSecrets(t *testing.T) {
	senderSvc, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seed := seedSSHProfile(t, senderSvc, "my-sg")

	bundle, err := senderSvc.ShareLinks("my-sg", nil)
	if err != nil {
		t.Fatalf("ShareLinks 失败: %v", err)
	}
	if !bundle.HasReality || !bundle.HasHy2 || !bundle.Hy2Pinned {
		t.Fatalf("ShareBundle 标志不对: %+v", bundle)
	}
	wantURIs := report.URIs(seed.Plan)
	if len(bundle.General) != len(wantURIs) || bundle.General[0] != wantURIs[0] || bundle.General[1] != wantURIs[1] {
		t.Fatalf("通用链接与 report.URIs 不一致:\ngot=%v\nwant=%v", bundle.General, wantURIs)
	}

	// 单协议筛选
	rBundle, err := senderSvc.ShareLinks("my-sg", []string{"reality"})
	if err != nil || !rBundle.HasReality || rBundle.HasHy2 || len(rBundle.General) != 1 {
		t.Fatalf("单协议筛选失败: err=%v bundle=%+v", err, rBundle)
	}

	// 另一台机器导入专用链接
	recvSvc, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pv, err := recvSvc.PreviewShareLink(bundle.AppLink)
	if err != nil {
		t.Fatalf("PreviewShareLink 失败: %v", err)
	}
	if pv.Kind != "app" || pv.Name != "my-sg" || pv.Host != "203.0.113.55" || !pv.Hy2Pinned || pv.NameExists {
		t.Fatalf("预览信息不对: %+v", pv)
	}

	res, err := recvSvc.ImportShareLink(ImportRequest{Link: bundle.AppLink})
	if err != nil {
		t.Fatalf("ImportShareLink 失败: %v", err)
	}
	prof := res.Profile
	if !prof.IsImported() || prof.Source != model.SourceLink {
		t.Fatalf("导入节点 Source 应为 link: %+v", prof)
	}
	if prof.Connection.Port != 0 || prof.Connection.Password != "" || prof.Connection.User != "" || prof.Connection.KeyInline != "" {
		t.Fatalf("导入节点不应包含任何 SSH 凭据: %+v", prof.Connection)
	}
	if prof.Plan.Reality.PrivateKey != "" {
		t.Fatalf("导入节点不应包含 REALITY 私钥")
	}
	if prof.Plan.Hy2.CertPinSHA256 != seed.Plan.Hy2.CertPinSHA256 {
		t.Fatalf("导入后 SPKI pin 丢失")
	}
	if len(res.Files) < 3 || len(res.URIs) != 2 {
		t.Fatalf("导入应同时生成本地产物与链接: files=%v uris=%v", res.Files, res.URIs)
	}

	// 验证生成的 sing-box 客户端配置仍处于证书固定（非 insecure）模式
	cfgBytes, err := core.BuildConfig(prof.Plan, core.Options{MixedPort: 2080, APIPort: 9090})
	if err != nil {
		t.Fatalf("BuildConfig 失败: %v", err)
	}
	var cfg struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		t.Fatal(err)
	}
	foundPinnedHy2 := false
	for _, ob := range cfg.Outbounds {
		if ob["type"] == "hysteria2" {
			tlsObj := ob["tls"].(map[string]any)
			if tlsObj["insecure"] != false {
				t.Fatalf("导入带 SPKI pin 的 HY2 节点不应退化为 insecure: %+v", tlsObj)
			}
			pins := tlsObj["certificate_public_key_sha256"].([]any)
			if len(pins) != 1 || pins[0].(string) != seed.Plan.Hy2.CertPinSHA256 {
				t.Fatalf("SPKI pin 未写入 sing-box 配置: %+v", tlsObj)
			}
			foundPinnedHy2 = true
		}
	}
	if !foundPinnedHy2 {
		t.Fatal("未找到 hysteria2 出站配置")
	}
}

func TestImportedProfileBlocksRemoteVerifyAndUninstall(t *testing.T) {
	svc, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedSSHProfile(t, svc, "src")
	bundle, err := svc.ShareLinks("src", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ImportShareLink(ImportRequest{Link: bundle.AppLink, Name: "friend-copy"}); err != nil {
		t.Fatal(err)
	}

	if _, err := svc.Verify(context.Background(), "friend-copy", Hooks{}); err == nil || !strings.Contains(err.Error(), "分享链接导入") {
		t.Fatalf("导入节点调用 Verify 应被明确拦截，实际 err=%v", err)
	}
	if err := svc.Uninstall(context.Background(), "friend-copy", false, Hooks{}); err == nil || !strings.Contains(err.Error(), "分享链接导入") {
		t.Fatalf("导入节点调用 Uninstall 应被明确拦截，实际 err=%v", err)
	}
	if err := svc.RemoveLocal("friend-copy"); err != nil {
		t.Fatalf("RemoveLocal 应能正常删除导入节点: %v", err)
	}
	if svc.Store.Exists("friend-copy") {
		t.Fatal("RemoveLocal 后档案应已删除")
	}
}

func TestImportDuplicateNameProtection(t *testing.T) {
	svc, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedSSHProfile(t, svc, "dup-node")
	bundle, err := svc.ShareLinks("dup-node", nil)
	if err != nil {
		t.Fatal(err)
	}

	pv, err := svc.PreviewShareLink(bundle.AppLink)
	if err != nil {
		t.Fatal(err)
	}
	if !pv.NameExists || pv.SuggestedName != "dup-node-2" {
		t.Fatalf("预览应识别同名并建议 dup-node-2: %+v", pv)
	}

	_, err = svc.ImportShareLink(ImportRequest{Link: bundle.AppLink})
	if !IsDuplicateName(err) {
		t.Fatalf("同名导入未指定 Overwrite 应返回 DuplicateNameError，实际 %v", err)
	}

	// 原 SSH 节点应保持完整未被覆写
	orig, err := svc.Get("dup-node")
	if err != nil || orig.IsImported() || orig.Connection.Password != "super-secret-root-password" {
		t.Fatalf("原 SSH 节点不应被破坏: err=%v prof=%+v", err, orig)
	}
}

func TestH3ExportCustomDirPreservesUserFilesAndProfileOverwriteCleansStale(t *testing.T) {
	svc, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedSSHProfile(t, svc, "exp-node")

	// 1. 导出到自定义目录不应删除用户已有 qr-other.png 或既有 qr-hy2.png
	outDir := t.TempDir()
	keepCustom := filepath.Join(outDir, "qr-other.png")
	if err := os.WriteFile(keepCustom, []byte("user-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Export("exp-node", outDir); err != nil {
		t.Fatalf("Export 到自定义目录失败: %v", err)
	}
	if _, err := os.Stat(keepCustom); err != nil {
		t.Fatal("H3 Export 到自定义目录不应删除用户已有 qr-other.png")
	}

	// 2. 用仅 REALITY 的分享链接覆盖原双协议档案时，档案目录内旧 qr-hy2.png 应被清理
	bundle, err := svc.ShareLinks("exp-node", []string{"reality"})
	if err != nil {
		t.Fatal(err)
	}
	// 先在档案目录导出双协议产物，确认存在 qr-hy2.png
	if _, _, err := svc.Export("exp-node", ""); err != nil {
		t.Fatal(err)
	}
	oldHy2QR := filepath.Join(svc.ProfileDir("exp-node"), "qr-hy2.png")
	if _, err := os.Stat(oldHy2QR); err != nil {
		t.Fatalf("预期档案目录先存在 qr-hy2.png: %v", err)
	}
	if _, err := svc.ImportShareLink(ImportRequest{Link: bundle.AppLink, Name: "exp-node", Overwrite: true}); err != nil {
		t.Fatalf("单协议覆盖导入失败: %v", err)
	}
	if _, err := os.Stat(oldHy2QR); !os.IsNotExist(err) {
		t.Fatal("R7 覆盖档案目录后旧 qr-hy2.png 应被清理")
	}
}
