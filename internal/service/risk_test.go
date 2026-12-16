package service

import (
	"strings"
	"testing"

	"vpsladder/internal/model"
)

func samplePlanned() model.Plan {
	return model.Plan{
		Name:       "friend-vps",
		Host:       "203.0.113.20",
		Layout:     model.LayoutIsolated,
		UseReality: true,
		UseHy2:     true,
		Reality:    model.RealityConfig{Port: 8443},
		Hy2:        model.Hy2Config{Port: 8443},
	}
}

func TestAnalyzeRemoteRiskMatrix(t *testing.T) {
	t.Run("干净新机无需确认且走独立布局", func(t *testing.T) {
		hi := model.HostInfo{Raw: map[string]string{
			"EXIST_CONFIG":          "no",
			"EXIST_UNIT":            "no",
			"EXIST_VPSLADDER_STATE": "no",
			"VPSLADDER_LAYOUT":      "none",
		}}
		if got := ChooseRemoteLayout(hi); got != model.LayoutIsolated {
			t.Fatalf("layout=%q want isolated", got)
		}
		if _, need := AnalyzeRemoteRisk(hi, samplePlanned()); need {
			t.Fatal("干净机器不应触发确认")
		}
	})

	t.Run("朋友机器已有完整sing-box触发独立共存确认", func(t *testing.T) {
		hi := model.HostInfo{
			SingBoxPath:    "/usr/bin/sing-box",
			SingBoxVersion: "sing-box version 1.11.0",
			RunningUnits:   []string{"sing-box.service"},
			ListeningPorts: []string{"22/tcp", "443/tcp", "443/udp"},
			Raw: map[string]string{
				"EXIST_CONFIG":            "yes",
				"EXIST_UNIT":              "yes",
				"EXIST_UNIT_PATH":         "/etc/systemd/system/sing-box.service",
				"UNIT_OWNED_BY_VPSLADDER": "no",
				"VPSLADDER_LAYOUT":        "none",
			},
		}
		risk, need := AnalyzeRemoteRisk(hi, samplePlanned())
		if !need {
			t.Fatal("已有他人 sing-box 必须触发确认")
		}
		if risk.Layout != model.LayoutIsolated || !risk.HasForeign {
			t.Fatalf("应采用独立共存并标记 HasForeign: %+v", risk)
		}
		summary := risk.FormatSummary()
		for _, want := range []string{"/etc/sing-box/config.json", "sing-box.service", "vpsladder-sing-box.service", "不修改 /etc/sing-box/config.json"} {
			if !strings.Contains(summary, want) {
				t.Fatalf("风险摘要缺少 %q:\n%s", want, summary)
			}
		}
	})

	t.Run("只有unit没有config.json也必须拦住", func(t *testing.T) {
		hi := model.HostInfo{
			Raw: map[string]string{
				"EXIST_CONFIG":            "no",
				"EXIST_UNIT":              "yes",
				"EXIST_UNIT_PATH":         "/lib/systemd/system/sing-box.service",
				"UNIT_OWNED_BY_VPSLADDER": "no",
				"VPSLADDER_LAYOUT":        "none",
			},
		}
		risk, need := AnalyzeRemoteRisk(hi, samplePlanned())
		if !need || !risk.HasForeign {
			t.Fatalf("仅有 unit 无 config.json 必须拦住，实际 need=%v risk=%+v", need, risk)
		}
	})

	t.Run("仅有sing-box二进制或其它运行中代理服务也会拦住", func(t *testing.T) {
		hi1 := model.HostInfo{
			SingBoxPath: "/usr/local/bin/sing-box",
			Raw:         map[string]string{"EXIST_CONFIG": "no", "EXIST_UNIT": "no"},
		}
		if _, need := AnalyzeRemoteRisk(hi1, samplePlanned()); !need {
			t.Fatal("检测到 sing-box 二进制应触发确认")
		}
		hi2 := model.HostInfo{
			RunningUnits: []string{"sing-box-client.service"},
			Raw:          map[string]string{"EXIST_CONFIG": "no", "EXIST_UNIT": "no"},
		}
		if _, need := AnalyzeRemoteRisk(hi2, samplePlanned()); !need {
			t.Fatal("检测到运行中代理 unit 应触发确认")
		}
	})

	t.Run("本工具旧版托管节点沿用legacy布局并明确提示接管覆盖", func(t *testing.T) {
		hi := model.HostInfo{
			SingBoxPath:  "/usr/local/bin/sing-box",
			RunningUnits: []string{"sing-box.service"},
			Raw: map[string]string{
				"EXIST_CONFIG":            "yes",
				"EXIST_UNIT":              "yes",
				"UNIT_OWNED_BY_VPSLADDER": "yes",
				"EXIST_VPSLADDER_STATE":   "yes",
				"VPSLADDER_LAYOUT":        "legacy",
			},
		}
		if got := ChooseRemoteLayout(hi); got != model.LayoutLegacy {
			t.Fatalf("旧版托管节点应沿用 legacy，实际 %q", got)
		}
		risk, need := AnalyzeRemoteRisk(hi, samplePlanned())
		if !need || risk.Layout != model.LayoutLegacy || risk.ConfirmLabel != "接管并覆盖" {
			t.Fatalf("旧版托管风险摘要不对: need=%v risk=%+v", need, risk)
		}
	})

	t.Run("H2 state.json缺失但UNIT_OWNED=yes仍识别为legacy且弹窗文案一致", func(t *testing.T) {
		hi := model.HostInfo{
			Raw: map[string]string{
				"EXIST_CONFIG":            "yes",
				"EXIST_UNIT":              "yes",
				"UNIT_OWNED_BY_VPSLADDER": "yes",
				"EXIST_VPSLADDER_STATE":   "no",
				"VPSLADDER_LAYOUT":        "none",
			},
		}
		if got := ChooseRemoteLayout(hi); got != model.LayoutLegacy {
			t.Fatalf("H2 state.json 缺失但 UNIT_OWNED=yes 应识别为 legacy，实际 %q", got)
		}
		risk, need := AnalyzeRemoteRisk(hi, samplePlanned())
		if !need || risk.Layout != model.LayoutLegacy {
			t.Fatalf("H2 风险布局应为 legacy，实际 need=%v risk=%+v", need, risk)
		}
	})
}
