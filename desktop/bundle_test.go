package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"

	"vpsladder/internal/model"
	"vpsladder/internal/service"
)

// TestExportBundleContainsClientArtifacts 验证导出包包含客户端产物、且不含凭据文件。
func TestExportBundleContainsClientArtifacts(t *testing.T) {
	root := t.TempDir()
	svc, err := service.New(root)
	if err != nil {
		t.Fatalf("service.New: %v", err)
	}
	a := &App{svc: svc}

	// 造一个节点产物目录
	prof := model.Profile{Connection: model.Connection{Name: "demo", Host: "203.0.113.9"}}
	dir := svc.ProfileDir("demo")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"links.txt":            "vless://x\nhysteria2://y\n",
		"mihomo.yaml":          "proxies: []\n",
		"sing-box-client.json": "{}\n",
		"qr-reality.png":       "\x89PNG",
		"profile.json":         `{"secret":"should-not-leak"}`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	out := filepath.Join(t.TempDir(), "bundle.zip")
	if _, err := a.exportTo(out, []model.Profile{prof}); err != nil {
		t.Fatalf("exportTo: %v", err)
	}

	zr, err := zip.OpenReader(out)
	if err != nil {
		t.Fatalf("打开 zip: %v", err)
	}
	defer zr.Close()

	got := map[string]bool{}
	for _, f := range zr.File {
		got[f.Name] = true
	}
	for _, want := range []string{
		"vpsladder/demo/links.txt",
		"vpsladder/demo/mihomo.yaml",
		"vpsladder/demo/sing-box-client.json",
		"vpsladder/demo/qr-reality.png",
		"vpsladder/README.txt",
	} {
		if !got[want] {
			t.Errorf("导出包缺少 %s", want)
		}
	}
	if got["vpsladder/demo/profile.json"] {
		t.Error("导出包里不应包含含凭据的 profile.json")
	}
}

// TestMigrateCopiesDataAndPointsRoot 验证迁移会复制数据并写位置指针。
func TestMigrateCopiesDataAndPointsRoot(t *testing.T) {
	base := t.TempDir()
	t.Setenv("VPSLADDER_HOME", filepath.Join(base, "default"))
	t.Setenv("LOCALAPPDATA", base)

	oldRoot := filepath.Join(base, "default")
	if err := os.MkdirAll(filepath.Join(oldRoot, "profiles", "demo"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldRoot, "profiles", "demo", "links.txt"), []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 内核目录不应被复制
	if err := os.MkdirAll(filepath.Join(oldRoot, "core"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldRoot, "core", "sing-box.exe"), []byte("big"), 0o600); err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(base, "moved")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}

	a := &App{}
	if _, err := a.MigrateDataDir(target); err != nil {
		t.Fatalf("MigrateDataDir: %v", err)
	}

	body, err := os.ReadFile(filepath.Join(target, "profiles", "demo", "links.txt"))
	if err != nil || string(body) != "keep-me" {
		t.Fatalf("数据未复制：%q err=%v", body, err)
	}
	if _, err := os.Stat(filepath.Join(target, "core", "sing-box.exe")); err == nil {
		t.Error("内核目录不该被复制")
	}

	ptr, err := os.ReadFile(filepath.Join(oldRoot, "location.txt"))
	if err != nil {
		t.Fatalf("未写位置指针：%v", err)
	}
	if filepath.Clean(string(trimNL(ptr))) != filepath.Clean(target) {
		t.Errorf("位置指针内容不对：%q", ptr)
	}

	// 迁移后新建的 Service 必须读到新目录，否则迁移等于没做
	svc2, err := service.New("")
	if err != nil {
		t.Fatalf("迁移后 service.New: %v", err)
	}
	if filepath.Clean(svc2.Store.Root) != filepath.Clean(target) {
		t.Errorf("迁移后根目录仍是 %s，应为 %s", svc2.Store.Root, target)
	}
	if _, err := os.Stat(filepath.Join(svc2.Store.Root, "profiles", "demo", "links.txt")); err != nil {
		t.Errorf("新根目录下读不到迁移后的档案: %v", err)
	}
}

func trimNL(b []byte) string {
	s := string(b)
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}
