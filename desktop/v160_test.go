package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpsladder/internal/model"
	"vpsladder/internal/service"
)

func TestV160DesktopDetachGuardsAndFrontendAssets(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	svc, err := service.New(home)
	if err != nil {
		t.Fatal(err)
	}
	app := &App{svc: svc}

	// 1. 挂接型 SSH 节点允许 DetachNode（纯本地删除），且不误拦 DeleteLocalNode 对普通 SSH 节点的硬限制
	if err := svc.Store.Save(model.Profile{
		Source:     model.SourceSSH,
		Attached:   true,
		Connection: model.Connection{Name: "att-160", Host: "203.0.113.10", Port: 22, User: "root", Password: "pw"},
		Plan:       model.Plan{Name: "att-160", Host: "203.0.113.10", UseReality: true},
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.Save(model.Profile{
		Source:     model.SourceSSH,
		Attached:   false,
		Connection: model.Connection{Name: "dep-160", Host: "203.0.113.10", Port: 22, User: "root", Password: "pw"},
		Plan:       model.Plan{Name: "dep-160", Host: "203.0.113.10", UseReality: true},
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	if err := app.DetachNode("dep-160"); err == nil {
		t.Fatal("直接部署的 SSH 节点应拒绝 DetachNode")
	}
	if err := app.DetachNode("att-160"); err != nil {
		t.Fatalf("挂接节点 DetachNode 应成功: %v", err)
	}
	if svc.Store.Exists("att-160") {
		t.Fatal("DetachNode 后本地档案应已移除")
	}

	// 2. 前端三段式抽屉、挂接/刷新/断开、漂移提示与 V12 轮换文案核对
	htmlBytes, err := os.ReadFile(filepath.Join("frontend", "dist", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	for _, marker := range []string{
		`id="modeSSH"`,
		`id="modeAttach"`,
		`id="modeLink"`,
		`id="attachFormPane"`,
		`id="previewAttachBtn"`,
		`id="confirmAttachBtn"`,
		"挂接已有节点",
		"挂接（不修改远端）",
	} {
		if !strings.Contains(html, marker) {
			t.Fatalf("index.html 缺少 v1.6.0 挂接元素 %q", marker)
		}
	}

	jsBytes, err := os.ReadFile(filepath.Join("frontend", "dist", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	for _, marker := range []string{
		"a.AttachPreview(",
		"a.Attach(",
		"a.RefreshAttach(",
		"a.DetachNode(",
		"PLAN_DRIFT:",
		"sharesDriftBanner",
		"刷新挂接",
		"断开挂接",
		"保留 REALITY 密钥对与 ShortID",
		"showWorkingModal",
		"guardBusy",
		"sharesModalToken",
		"csFormWrap",
		"esFormWrap",
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("app.js 缺少 v1.6.x 关键逻辑 %q", marker)
		}
	}
	if strings.Contains(js, "body.addEventListener(") {
		t.Fatal("app.js 不应在单例 els.modalBody 上直接绑定事件监听器，防止跨弹窗内存与空指针泄漏")
	}
}
