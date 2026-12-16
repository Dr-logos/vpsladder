package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpsladder/internal/model"
	"vpsladder/internal/service"
)

func TestDesktopShareImportAndNoSecretInEventsLog(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	svc, err := service.New(home)
	if err != nil {
		t.Fatal(err)
	}
	app := &App{svc: svc}

	spki := sha256.Sum256([]byte("desktop-spki"))
	cert := sha256.Sum256([]byte("desktop-cert"))
	secretUUID := "99999999-8888-7777-6666-555555555555"
	secretHy2 := "hy2-ultra-secret-password-xyz"
	secretSSH := "ssh-root-password-never-leak"

	if err := svc.Store.Save(model.Profile{
		Source: model.SourceSSH,
		Connection: model.Connection{
			Name:     "hk-1",
			Host:     "203.0.113.88",
			Port:     22,
			User:     "root",
			Auth:     model.AuthPassword,
			Password: secretSSH,
		},
		Plan: model.Plan{
			Name:       "hk-1",
			Host:       "203.0.113.88",
			UseReality: true,
			UseHy2:     true,
			Reality: model.RealityConfig{
				UUID:       secretUUID,
				PrivateKey: "REALITY-PRIV-NEVER-LEAK",
				PublicKey:  "REALITY-PUB-OK",
				ShortID:    "deadbeef",
				SNI:        "www.apple.com",
				Port:       443,
			},
			Hy2: model.Hy2Config{
				Password:      secretHy2,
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

	bundle, err := app.ShareNode("hk-1", nil)
	if err != nil {
		t.Fatalf("ShareNode 失败: %v", err)
	}

	pv, err := app.PreviewImportLink(bundle.AppLink)
	if err != nil {
		t.Fatalf("PreviewImportLink 失败: %v", err)
	}
	if !pv.NameExists || pv.SuggestedName != "hk-1-2" {
		t.Fatalf("同名预览异常: %+v", pv)
	}

	if _, err := app.ImportShareLink(service.ImportRequest{Link: bundle.AppLink}); err == nil || !strings.HasPrefix(err.Error(), "DUPLICATE_NAME:") {
		t.Fatalf("同名未覆盖应返回 DUPLICATE_NAME 前缀错误，实际 %v", err)
	}

	res, err := app.ImportShareLink(service.ImportRequest{Link: bundle.AppLink, Name: "hk-1-2"})
	if err != nil {
		t.Fatalf("ImportShareLink 改名导入失败: %v", err)
	}
	if !res.Profile.IsImported() {
		t.Fatal("导入节点应标记为 Source=link")
	}

	// 导入节点在桌面端后端同样拦截 VerifyNode / UninstallNode
	if _, err := app.VerifyNode("hk-1-2"); err == nil || !strings.Contains(err.Error(), "分享链接导入") {
		t.Fatalf("VerifyNode 应拦截导入节点，实际 %v", err)
	}
	if err := app.UninstallNode("hk-1-2", false); err == nil || !strings.Contains(err.Error(), "分享链接导入") {
		t.Fatalf("UninstallNode 应拦截导入节点，实际 %v", err)
	}

	if err := app.DeleteLocalNode("hk-1-2"); err != nil {
		t.Fatalf("DeleteLocalNode 失败: %v", err)
	}
	if svc.Store.Exists("hk-1-2") {
		t.Fatal("DeleteLocalNode 后应删除本地档案")
	}

	// 审计事件日志绝不能泄露链接、UUID、HY2 密码或 SSH 密码
	logBytes, err := os.ReadFile(filepath.Join(home, "logs", "events.jsonl"))
	if err != nil {
		t.Fatalf("读取 events.jsonl 失败: %v", err)
	}
	logText := string(logBytes)
	for _, secret := range []string{bundle.AppLink, secretUUID, secretHy2, secretSSH, "REALITY-PRIV-NEVER-LEAK"} {
		if strings.Contains(logText, secret) {
			t.Fatalf("events.jsonl 泄露了敏感凭据 %q", secret)
		}
	}
}

func TestFrontendV140ShareAndImportAssets(t *testing.T) {
	indexBytes, err := os.ReadFile(filepath.Join("frontend", "dist", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(indexBytes)
	for _, id := range []string{"id=\"modeSSH\"", "id=\"modeLink\"", "id=\"importLinkInput\"", "id=\"parseLinkBtn\"", "id=\"confirmImportBtn\""} {
		if !strings.Contains(html, id) {
			t.Fatalf("index.html 缺少元素 %s", id)
		}
	}

	cssBytes, err := os.ReadFile(filepath.Join("frontend", "dist", "style.css"))
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)
	if !strings.Contains(css, "z-index: 80;") || !strings.Contains(css, ".badge-import") {
		t.Fatal("style.css 应提升 modal z-index 至 80 并定义 .badge-import")
	}

	appBytes, err := os.ReadFile(filepath.Join("frontend", "dist", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	js := string(appBytes)
	for _, marker := range []string{
		"a.ShareNode(",
		"a.PreviewImportLink(",
		"a.ImportShareLink(",
		"a.DeleteLocalNode(",
		"badge-import",
		"链接等同于节点凭据",
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("app.js 缺少 v1.4.0 关键逻辑 %q", marker)
		}
	}
}
