package apply

import (
	"strings"
	"testing"

	"vpsladder/internal/model"
)

func TestV141IsolatedCoexistenceAndSafeUninstall(t *testing.T) {
	p := mkPlan(t, false)
	if p.EffectiveLayout() != model.LayoutIsolated {
		t.Fatalf("默认布局应为 isolated，实际 %q", p.EffectiveLayout())
	}

	boot := RenderBootstrap(p)
	if strings.Contains(boot, "__LAYOUT__") {
		t.Fatal("bootstrap.sh 未替换 __LAYOUT__")
	}
	if strings.Contains(boot, "sources.list") && strings.Contains(boot, "sed -i") {
		t.Fatal("bootstrap.sh 不应自动 sed 改写 /etc/apt/sources.list*")
	}
	if !strings.Contains(boot, "/usr/local/bin/vpsladder-sing-box") {
		t.Fatal("bootstrap.sh 独立模式应使用专用二进制 /usr/local/bin/vpsladder-sing-box")
	}

	app := RenderApply(p)
	if strings.Contains(app, "__LAYOUT__") {
		t.Fatal("apply.sh 未替换 __LAYOUT__")
	}
	for _, want := range []string{
		"LAYOUT=\"isolated\"",
		"vpsladder-sing-box",
		"/etc/vpsladder/config.json",
		"/usr/local/bin/vpsladder-sing-box",
	} {
		if !strings.Contains(app, want) {
			t.Fatalf("apply.sh 缺少独立共存关键内容 %q", want)
		}
	}

	pLegacy := p
	pLegacy.Layout = model.LayoutLegacy
	appLegacy := RenderApply(pLegacy)
	if !strings.Contains(appLegacy, "LAYOUT=\"legacy\"") {
		t.Fatal("legacy 布局应传入 LAYOUT=\"legacy\"")
	}

	// H1: apply.sh 仅在首次接管非本工具托管服务时写原件标记与 took_over
	for _, want := range []string{
		"original.config.json",
		"original.sing-box.service",
		"\"took_over\":$TOOK_OVER",
	} {
		if !strings.Contains(appLegacy, want) {
			t.Fatalf("apply.sh 缺少 H1 原件标记逻辑 %q", want)
		}
	}

	// uninstall.sh 独立卸载与 H1 仅按原件还原检查（绝不拿任意时间戳备份还原）
	for _, want := range []string{
		"vpsladder-sing-box.service",
		"has_foreign_singbox",
		"has_original_backup",
		"has_timestamp_backup",
		"/etc/vpsladder/backup/original.config.json",
		"/etc/vpsladder/backup/original.sing-box.service",
		"还原原有 sing-box 服务",
	} {
		if !strings.Contains(uninstallScript, want) {
			t.Fatalf("uninstall.sh 缺少安全卸载/原件还原逻辑 %q", want)
		}
	}
	if strings.Contains(uninstallScript, "LATEST_CFG_BAK") || strings.Contains(uninstallScript, "LATEST_UNIT_BAK") {
		t.Fatal("H1 uninstall.sh 不应再按最新时间戳备份自动还原")
	}
}
