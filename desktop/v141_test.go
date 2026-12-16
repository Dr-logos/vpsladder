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

func TestV141DeleteLocalNodeRejectsSSHProfile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	svc, err := service.New(home)
	if err != nil {
		t.Fatal(err)
	}
	app := &App{svc: svc}

	// 写入一个 SSH 节点（含旧档案 source 为空的兼容场景）
	if err := svc.Store.Save(model.Profile{
		Connection: model.Connection{
			Name:     "my-ssh-node",
			Host:     "203.0.113.77",
			Port:     22,
			User:     "root",
			Auth:     model.AuthPassword,
			Password: "root-secret",
		},
		Plan: model.Plan{
			Name:       "my-ssh-node",
			Host:       "203.0.113.77",
			UseReality: true,
			Reality: model.RealityConfig{
				UUID:      "11111111-2222-3333-4444-555555555555",
				PublicKey: "PUB",
				SNI:       "gateway.icloud.com",
				Port:      443,
			},
		},
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	// R6: DeleteLocalNode 必须拒绝删除 SSH 节点
	if err := app.DeleteLocalNode("my-ssh-node"); err == nil || !strings.Contains(err.Error(), "卸载") {
		t.Fatalf("R6 DeleteLocalNode 应拒绝删除 SSH 节点，实际 err=%v", err)
	}
	if !svc.Store.Exists("my-ssh-node") {
		t.Fatal("拒绝后原 SSH 节点档案不应被删除")
	}
}

func TestV141FormatNeedConfirmJSONAndFrontendGuards(t *testing.T) {
	err := formatNeedConfirmError(&service.NeedConfirmError{
		Host: "203.0.113.10",
		Risk: service.RemoteRisk{
			Layout:         model.LayoutIsolated,
			HasForeign:     true,
			Title:          "检测到远端已有代理服务（独立共存模式）",
			ConfirmLabel:   "确认独立共存部署",
			Detected:       []string{"配置文件：/etc/sing-box/config.json"},
			PlannedActions: []string{"独立写入配置：/etc/vpsladder/config.json"},
			Untouched:      []string{"不修改 /etc/sing-box/config.json"},
		},
	})
	if !strings.HasPrefix(err.Error(), "NEED_CONFIRM_JSON:") || !strings.Contains(err.Error(), "确认独立共存部署") {
		t.Fatalf("NeedConfirmError JSON 格式化不对: %v", err)
	}

	// R2: 节点卡 3 列 grid + static ⋯ 按钮，无死 flex 规则
	cssBytes, err := os.ReadFile(filepath.Join("frontend", "dist", "style.css"))
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)
	if !strings.Contains(css, "grid-template-columns: minmax(0, 1fr) auto 24px;") {
		t.Fatal("R2 .node-item 应使用三列 grid 布局防止延迟数字与 ⋯ 重叠")
	}
	if !strings.Contains(css, "position: static;") {
		t.Fatal("R2 .node-item .more 应使用 position: static 置于第 3 列")
	}

	// R1 + R5: 前端结构化风险弹窗、BBR 默认不勾选、覆盖 SSH 节点警告
	htmlBytes, err := os.ReadFile(filepath.Join("frontend", "dist", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	if strings.Contains(html, `id="bbr" type="checkbox" checked`) {
		t.Fatal("R1 BBR 复选框在前端默认不应勾选")
	}

	appBytes, err := os.ReadFile(filepath.Join("frontend", "dist", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	js := string(appBytes)
	for _, marker := range []string{
		"NEED_CONFIRM_JSON:",
		"本地 SSH 凭据会丢失",
		"vpsladder-sing-box",
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("app.js 缺少 v1.4.1 关键逻辑 %q", marker)
		}
	}
}
