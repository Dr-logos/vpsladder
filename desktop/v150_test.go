package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vpsladder/internal/service"
)

func TestV150DesktopRejectsImportedNodeSharesAndFrontendAssets(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	svc, err := service.New(home)
	if err != nil {
		t.Fatal(err)
	}
	app := &App{svc: svc}

	// 导入一条测试 VLESS 节点，确认桌面端 ListShares / RotateNodeCredentials 同样拦截
	raw := "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?encryption=none&flow=xtls-rprx-vision&fp=chrome&pbk=PUBKEY&security=reality&sid=abcd&sni=gateway.icloud.com&type=tcp#imp-150"
	if _, err := app.ImportShareLink(service.ImportRequest{Link: raw}); err != nil {
		t.Fatalf("ImportShareLink 失败: %v", err)
	}
	if _, err := app.ListShares("imp-150"); err == nil || !strings.Contains(err.Error(), "导入节点") {
		t.Fatalf("导入节点应拦截 ListShares，实际 %v", err)
	}
	if _, err := app.RotateNodeCredentials("imp-150"); err == nil || !strings.Contains(err.Error(), "导入") {
		t.Fatalf("导入节点应拦截 RotateNodeCredentials，实际 %v", err)
	}

	appBytes, err := os.ReadFile(filepath.Join("frontend", "dist", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	js := string(appBytes)
	for _, marker := range []string{
		"a.ListShares(",
		"a.CreateShare(",
		"a.SetShareEnabled(",
		"a.UpdateShare(",
		"a.DeleteShare(",
		"a.RotateNodeCredentials(",
		"受控分享管理",
		"轮换主凭据",
		"original.config.json",
		"confirmLegacyMainLink",
		"我已知晓风险，继续导出",
		"fmtQuotaInput",
		"parseQuotaInput",
		"setQuota: quotaDirty",
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("app.js 缺少 v1.5.0/B1 关键逻辑 %q", marker)
		}
	}
}
