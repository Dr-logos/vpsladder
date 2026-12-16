package verify

import (
	"os"
	"strings"
	"testing"
	"time"

	"vpsladder/internal/model"
)

// TestRealityAgainstFixture 需要一个已运行的 REALITY 入站（默认 127.0.0.1:8443）。
// 用 VPSLADDER_FIXTURE=1 打开；默认跳过，保证 CI 无外网依赖。
func TestRealityAgainstFixture(t *testing.T) {
	if os.Getenv("VPSLADDER_FIXTURE") == "" {
		t.Skip("设置 VPSLADDER_FIXTURE=1 且本地 REALITY 入站就绪后运行")
	}
	sni := os.Getenv("VPSLADDER_FIXTURE_SNI")
	if sni == "" {
		sni = "gateway.icloud.com"
	}
	if err := Reality("127.0.0.1", sni, 8443, 10*time.Second); err != nil {
		t.Fatalf("REALITY 握手失败：%v", err)
	}
}

func TestRealityReportsClosedPort(t *testing.T) {
	// 端口上没有任何服务时，错误信息要能指出握手失败而不是崩掉
	err := Reality("127.0.0.1", "gateway.icloud.com", 1, 2*time.Second)
	if err == nil {
		t.Fatal("空端口不应握手成功")
	}
}

func TestBuildRemoteScriptSupportsBothLayouts(t *testing.T) {
	iso := buildRemoteScript(model.Plan{Layout: model.LayoutIsolated, UseReality: true, Reality: model.RealityConfig{Port: 8443}})
	if !strings.Contains(iso, "UNIT=vpsladder-sing-box") || !strings.Contains(iso, "CFG=/etc/vpsladder/config.json") {
		t.Fatalf("isolated 校验脚本应检查 vpsladder-sing-box 与 /etc/vpsladder/config.json:\n%s", iso)
	}
	leg := buildRemoteScript(model.Plan{Layout: model.LayoutLegacy, UseReality: true, Reality: model.RealityConfig{Port: 443}})
	if !strings.Contains(leg, "UNIT=sing-box") || !strings.Contains(leg, "CFG=/etc/sing-box/config.json") {
		t.Fatalf("legacy 校验脚本应检查 sing-box 与 /etc/sing-box/config.json:\n%s", leg)
	}
	auto := buildRemoteScript(model.Plan{UseReality: true, Reality: model.RealityConfig{Port: 443}})
	if !strings.Contains(auto, "if [ -s /etc/systemd/system/vpsladder-sing-box.service ] || [ -s /etc/vpsladder/config.json ]") {
		t.Fatalf("无 layout 字段的旧档案应自动探测非空布局:\n%s", auto)
	}
}
