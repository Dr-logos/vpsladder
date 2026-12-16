package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vpsladder/internal/model"
	"vpsladder/internal/store"
)

// TestRedactProfileClearsSSHSecrets 确保返回给前端 WebView2 的档案不含明文 SSH 凭据。
func TestRedactProfileClearsSSHSecrets(t *testing.T) {
	orig := model.Profile{
		Connection: model.Connection{
			Name:       "demo",
			Host:       "203.0.113.10",
			Port:       22,
			User:       "root",
			Auth:       model.AuthPassword,
			Password:   "super-secret-root-pw",
			KeyInline:  "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----",
			Passphrase: "secret-passphrase",
		},
		Plan: model.Plan{
			Name:       "demo",
			Host:       "203.0.113.10",
			UseReality: true,
			UseHy2:     true,
			Reality:    model.RealityConfig{PrivateKey: "secret-reality-privkey", PublicKey: "pub-ok"},
			Hy2:        model.Hy2Config{Password: "secret-hy2-password"},
		},
	}
	got := redactProfile(orig)
	if got.Connection.Password != "" || got.Connection.KeyInline != "" || got.Connection.Passphrase != "" {
		t.Fatalf("前端档案仍包含敏感 SSH 凭据: %+v", got.Connection)
	}
	if got.Plan.Reality.PrivateKey != "" || got.Plan.Hy2.Password != "" {
		t.Fatalf("前端档案仍包含敏感服务端密钥或 HY2 密码: %+v", got.Plan)
	}
	if got.Connection.Name != "demo" || got.Connection.Host != "203.0.113.10" || !got.Plan.UseHy2 || got.Plan.Reality.PublicKey != "pub-ok" {
		t.Fatalf("非敏感元信息不应被误清: %+v", got)
	}
	// 原值不应被就地篡改
	if orig.Connection.Password != "super-secret-root-pw" {
		t.Fatal("redactProfile 不应修改原结构体")
	}
}

// TestSelfCheckPortsIncludesFallbackMixedPort 验证端口顺延到 2081 时自检列表包含 2081。
func TestSelfCheckPortsIncludesFallbackMixedPort(t *testing.T) {
	def := selfCheckPorts(2080)
	if len(def) != 5 {
		t.Fatalf("默认 2080 不应重复加入，长度=%d (%v)", len(def), def)
	}
	fb := selfCheckPorts(2081)
	if len(fb) != 6 || fb[0] != 2081 {
		t.Fatalf("顺延端口 2081 应出现在自检首位，实际=%v", fb)
	}
}

// TestOpenFolderRejectsFilesAndUNC 验证 OpenFolder 仅允许本地真实目录，拒绝文件与 UNC 远程路径（SEC-01）。
func TestOpenFolderRejectsFilesAndUNC(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := validateLocalDir(""); err == nil {
		t.Fatal("空路径应被拒绝")
	}
	if _, err := validateLocalDir(f); err == nil {
		t.Fatal("普通文件路径应被拒绝")
	}
	if _, err := validateLocalDir(`\\attacker\share\dir`); err == nil {
		t.Fatal("UNC 反斜杠路径应被拒绝")
	}
	if _, err := validateLocalDir("//attacker/share/dir"); err == nil {
		t.Fatal("UNC 正斜杠路径应被拒绝")
	}
	got, err := validateLocalDir(dir)
	if err != nil || got != filepath.Clean(dir) {
		t.Fatalf("合法本地目录应通过校验: got=%q err=%v", got, err)
	}
}

// TestRestrictDirToOwnerWorks 验证数据目录迁移时的 NTFS ACL 收紧调用成功且本用户仍可正常读写（SEC-08）。
func TestRestrictDirToOwnerWorks(t *testing.T) {
	dir := t.TempDir()
	if err := store.RestrictDirToOwner(dir); err != nil {
		t.Fatalf("store.RestrictDirToOwner 失败: %v", err)
	}
	testFile := filepath.Join(dir, "check.txt")
	if err := os.WriteFile(testFile, []byte("ok"), 0o600); err != nil {
		t.Fatalf("收紧 ACL 后当前用户应仍可写文件: %v", err)
	}
	if body, err := os.ReadFile(testFile); err != nil || string(body) != "ok" {
		t.Fatalf("收紧 ACL 后当前用户应仍可读文件: %v", err)
	}
}

// TestFrontendSecurityHardening 验证前端 CSP、引号转义与连接列表无 innerHTML 注入（SEC-01）。
func TestFrontendSecurityHardening(t *testing.T) {
	idx, err := os.ReadFile(filepath.Join("frontend", "dist", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	idxStr := string(idx)
	if !strings.Contains(idxStr, "Content-Security-Policy") || !strings.Contains(idxStr, "script-src 'self'") {
		t.Fatal("index.html 缺少严格 CSP（script-src 'self'）")
	}

	pjs, err := os.ReadFile(filepath.Join("frontend", "dist", "proxy.js"))
	if err != nil {
		t.Fatal(err)
	}
	pjsStr := string(pjs)
	if strings.Contains(pjsStr, "connList.innerHTML") {
		t.Fatal("proxy.js 连接列表不应使用 innerHTML")
	}
	if !strings.Contains(pjsStr, "&quot;") || !strings.Contains(pjsStr, "&#39;") {
		t.Fatal("proxy.js esc() 应同时转义双引号与单引号")
	}

	// OPS-04: 扫描 app.js 全部 innerHTML 赋值，禁止 eval / new Function / javascript: 以及明显未转义的动态错误/用户输入插值
	ajs, err := os.ReadFile(filepath.Join("frontend", "dist", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	ajsStr := string(ajs)
	for _, forbidden := range []string{"eval(", "new Function", "document.write(", "javascript:"} {
		if strings.Contains(ajsStr, forbidden) {
			t.Fatalf("app.js 包含高危前端 sink %q", forbidden)
		}
	}
	for idx, line := range strings.Split(ajsStr, "\n") {
		if !strings.Contains(line, ".innerHTML =") {
			continue
		}
		if strings.Contains(line, "${") {
			// 允许已知安全的整行单表达式或带 esc() 的模板，拒绝直接插值 String(e) / raw 错误字符串
			if strings.Contains(line, "${String(") || strings.Contains(line, "${e}") || strings.Contains(line, "${msg}") {
				t.Fatalf("OPS-04 app.js:%d innerHTML 存在疑似未转义插值: %s", idx+1, strings.TrimSpace(line))
			}
		}
	}
}

// TestWindowsNoUnsafeNewLazyDLLAndAbsoluteExplorer 验证全仓生产代码清零 syscall.NewLazyDLL（SEC-01）且使用绝对 explorer.exe 路径（SEC-04）。
func TestWindowsNoUnsafeNewLazyDLLAndAbsoluteExplorer(t *testing.T) {
	exp := windowsExplorerPath()
	if !strings.HasSuffix(strings.ToLower(exp), `explorer.exe`) || !strings.Contains(exp, `\`) {
		t.Fatalf("SEC-04 windowsExplorerPath 应返回绝对路径，实际 %q", exp)
	}

	repoRoot := filepath.Clean("..")
	err := filepath.WalkDir(repoRoot, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "dist" || base == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(raw)
		if strings.Contains(text, "syscall.NewLazyDLL(") {
			t.Errorf("SEC-01 生产源码 %s 不应使用 syscall.NewLazyDLL，请改用 golang.org/x/sys/windows.NewLazySystemDLL", path)
		}
		if strings.Contains(text, `exec.Command("explorer.exe"`) {
			t.Errorf("SEC-04 生产源码 %s 不应裸调 explorer.exe，请改用 windowsExplorerPath()", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("扫描仓库 Go 源码失败: %v", err)
	}
}

// TestExportBundleSanitizesZipEntryNames 验证导出 zip 条目使用净化后的目录名，杜绝 ZipSlip（G1）。
func TestExportBundleSanitizesZipEntryNames(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)

	app := NewApp()
	svc, err := app.ensure()
	if err != nil {
		t.Fatal(err)
	}
	prof := model.Profile{
		Connection: model.Connection{Name: "../../evil-node", Host: "203.0.113.10", Port: 22, User: "root"},
		Plan:       model.Plan{Name: "../../evil-node", Host: "203.0.113.10", UseHy2: true, Hy2: model.Hy2Config{Port: 443, Password: "pw"}},
	}
	if err := svc.Store.Save(prof); err != nil {
		t.Fatal(err)
	}
	dir := svc.ProfileDir(prof.Connection.Name)
	if err := os.WriteFile(filepath.Join(dir, "links.txt"), []byte("hysteria2://test"), 0o600); err != nil {
		t.Fatal(err)
	}

	zipPath := filepath.Join(t.TempDir(), "out.zip")
	if _, err := app.exportTo(zipPath, []model.Profile{prof}); err != nil {
		t.Fatalf("exportTo 失败: %v", err)
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()

	foundLinks := false
	for _, f := range zr.File {
		parts := strings.Split(f.Name, "/")
		if len(parts) < 2 || parts[0] != "vpsladder" {
			t.Fatalf("导出 zip 条目不在 vpsladder/ 前缀下：%q", f.Name)
		}
		for _, seg := range parts {
			if seg == "" || seg == "." || seg == ".." {
				t.Fatalf("导出 zip 条目含非法路径段：%q", f.Name)
			}
		}
		if strings.HasSuffix(f.Name, "/links.txt") {
			if len(parts) != 3 {
				t.Fatalf("links.txt 应位于单层安全子目录下，实际 %q", f.Name)
			}
			foundLinks = true
		}
	}
	if !foundLinks {
		t.Fatal("导出 zip 中缺少 links.txt")
	}
}
