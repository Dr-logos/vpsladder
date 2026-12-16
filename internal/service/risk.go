package service

import (
	"fmt"
	"sort"
	"strings"

	"vpsladder/internal/model"
)

// RemoteRisk 描述远端检测到的既有服务与本次部署的变更边界，用于部署前风险确认。
type RemoteRisk struct {
	Layout         string   `json:"layout"`                   // isolated | legacy
	HasForeign     bool     `json:"hasForeign"`               // 是否检测到非本工具托管的 sing-box/其他代理服务
	Title          string   `json:"title"`                    // 确认弹窗标题
	ConfirmLabel   string   `json:"confirmLabel"`             // 确认按钮文案
	Detected       []string `json:"detected,omitempty"`       // 远端检测到的既有文件/服务/端口
	PlannedActions []string `json:"plannedActions,omitempty"` // 本次部署会执行的操作
	Untouched      []string `json:"untouched,omitempty"`      // 明确不会被改动的对象
}

// ChooseRemoteLayout 决定远端部署布局：
// 仅当远端已存在本工具旧版托管的 sing-box.service（legacy 或 UNIT_OWNED_BY_VPSLADDER=yes 且无独立布局）时沿用 legacy；
// 其余所有情况（新机器、朋友/共享 VPS、既有独立布局）均采用独立共存布局（isolated）。
func ChooseRemoteLayout(hi model.HostInfo) string {
	if hi.Raw["VPSLADDER_LAYOUT"] == model.LayoutIsolated ||
		hi.Raw["EXIST_VPSLADDER_UNIT"] == "yes" ||
		hi.Raw["EXIST_VPSLADDER_CONFIG"] == "yes" {
		return model.LayoutIsolated
	}
	if hi.Raw["VPSLADDER_LAYOUT"] == model.LayoutLegacy || hi.Raw["UNIT_OWNED_BY_VPSLADDER"] == "yes" {
		return model.LayoutLegacy
	}
	return model.LayoutIsolated
}

// AnalyzeRemoteRisk 根据只读探测结果与规划方案判断部署前是否需要用户确认，并生成逐条风险摘要。
func AnalyzeRemoteRisk(hi model.HostInfo, planned model.Plan) (RemoteRisk, bool) {
	layout := ChooseRemoteLayout(hi)
	existCfg := hi.Raw["EXIST_CONFIG"] == "yes"
	existUnit := hi.Raw["EXIST_UNIT"] == "yes"
	unitOwned := hi.Raw["UNIT_OWNED_BY_VPSLADDER"] == "yes"
	existVLCfg := hi.Raw["EXIST_VPSLADDER_CONFIG"] == "yes"
	existVLUnit := hi.Raw["EXIST_VPSLADDER_UNIT"] == "yes"
	singBoxPath := strings.TrimSpace(hi.SingBoxPath)

	foreignUnits := foreignRunningUnits(hi)
	foreignBins := foreignProxyBins(hi)

	hasForeignSingBox := (existCfg && !unitOwned) || (existUnit && !unitOwned) || (singBoxPath != "" && !unitOwned && layout != model.LayoutLegacy)
	hasForeign := hasForeignSingBox || len(foreignUnits) > 0 || len(foreignBins) > 0
	hasOwnExisting := existVLCfg || existVLUnit || (layout == model.LayoutLegacy && (existCfg || existUnit))

	needConfirm := existCfg || existUnit || singBoxPath != "" || len(foreignUnits) > 0 || len(foreignBins) > 0 || existVLCfg || existVLUnit
	if !needConfirm {
		return RemoteRisk{Layout: layout}, false
	}

	var detected []string
	if existCfg {
		tag := "已有/他人配置"
		if unitOwned {
			tag = "本工具旧版配置"
		}
		detected = append(detected, fmt.Sprintf("配置文件：/etc/sing-box/config.json（%s）", tag))
	}
	if existUnit {
		up := strings.TrimSpace(hi.Raw["EXIST_UNIT_PATH"])
		if up == "" {
			up = "/etc/systemd/system/sing-box.service"
		}
		tag := "已有/他人服务"
		if unitOwned {
			tag = "本工具旧版创建"
		}
		detected = append(detected, fmt.Sprintf("systemd 单元：%s（%s）", up, tag))
	}
	if singBoxPath != "" {
		ver := strings.TrimSpace(hi.SingBoxVersion)
		if ver != "" {
			detected = append(detected, fmt.Sprintf("sing-box 程序：%s（%s）", singBoxPath, ver))
		} else {
			detected = append(detected, fmt.Sprintf("sing-box 程序：%s", singBoxPath))
		}
	}
	if existVLCfg || existVLUnit {
		detected = append(detected, "vpsladder 独立服务：vpsladder-sing-box.service（/etc/vpsladder/config.json）")
	}
	if len(foreignUnits) > 0 {
		detected = append(detected, "运行中的代理服务："+strings.Join(foreignUnits, "、"))
	}
	if len(foreignBins) > 0 {
		detected = append(detected, "已装其他代理程序："+strings.Join(foreignBins, "、"))
	}
	if len(hi.ListeningPorts) > 0 {
		ports := hi.ListeningPorts
		extra := ""
		if len(ports) > 8 {
			extra = fmt.Sprintf(" 等共 %d 个", len(ports))
			ports = ports[:8]
		}
		detected = append(detected, "当前监听端口："+strings.Join(ports, "、")+extra)
	}

	portSummary := strings.Join(planned.Ports(), "、")
	if portSummary == "" {
		portSummary = "按所选协议自动避让空闲端口"
	}

	bbrAction := "不修改系统 BBR 与 APT 软件源"
	if planned.EnableBBR {
		if strings.TrimSpace(hi.Raw["CURRENT_BBR"]) == "bbr" {
			bbrAction = "系统已启用 BBR，无需修改 sysctl（亦不修改 APT 源）"
		} else {
			bbrAction = "修改系统拥塞控制为 BBR（写入 /etc/sysctl.d/99-vpsladder-bbr.conf 并执行 sysctl --system）"
		}
	}

	risk := RemoteRisk{
		Layout:     layout,
		HasForeign: hasForeign,
		Detected:   detected,
	}

	switch {
	case layout == model.LayoutLegacy:
		risk.Title = "远端已有旧版 sing-box 托管配置"
		risk.ConfirmLabel = "接管并覆盖"
		risk.PlannedActions = []string{
			"备份并替换 /etc/sing-box/config.json 与 /etc/systemd/system/sing-box.service（备份在 /etc/vpsladder/backup/）",
			"重启 sing-box.service（当前连接会中断；新配置起不来自动回滚）",
			"放行防火墙端口：" + portSummary,
			bbrAction,
		}
	case hasForeign:
		risk.Title = "检测到远端已有代理服务（独立共存模式）"
		risk.ConfirmLabel = "确认独立共存部署"
		risk.PlannedActions = []string{
			"独立写入配置：/etc/vpsladder/config.json",
			"独立注册并启动服务：vpsladder-sing-box.service",
			"独立安装内核：/usr/local/bin/vpsladder-sing-box（v1.14.9，SHA-256 校验）",
			"自动避开已占端口，仅放行本节点防火墙端口：" + portSummary,
			bbrAction,
		}
		risk.Untouched = []string{
			"不修改 /etc/sing-box/config.json",
			"不替换也不重启原有 sing-box.service 及其他代理服务",
			"不覆盖原有 /usr/local/bin/sing-box 或 /usr/bin/sing-box",
			"卸载时仅清理 vpsladder 自身文件，不影响原有服务",
		}
	case hasOwnExisting:
		risk.Title = "远端已有 vpsladder 独立服务"
		risk.ConfirmLabel = "备份并更新配置"
		risk.PlannedActions = []string{
			"备份并覆盖 /etc/vpsladder/config.json 与 vpsladder-sing-box.service（备份在 /etc/vpsladder/backup/）",
			"重启 vpsladder-sing-box.service（本节点现有连接会短暂中断；启动失败自动回滚）",
			"放行端口：" + portSummary,
			bbrAction,
		}
		risk.Untouched = []string{
			"不修改 /etc/sing-box/config.json 与原有 sing-box.service",
		}
	default:
		// 防御性分支：layout 恒为 isolated，文案严格与独立共存行为一致，绝不误报 legacy 覆盖（H2）
		risk.Title = "远端检测到已有相关文件（独立共存模式）"
		risk.ConfirmLabel = "确认独立共存部署"
		risk.PlannedActions = []string{
			"独立写入配置：/etc/vpsladder/config.json",
			"独立注册并启动服务：vpsladder-sing-box.service",
			"独立安装内核：/usr/local/bin/vpsladder-sing-box（v1.14.9，SHA-256 校验）",
			"放行端口：" + portSummary,
			bbrAction,
		}
		risk.Untouched = []string{
			"不修改 /etc/sing-box/config.json 与原有 sing-box.service",
		}
	}
	return risk, true
}

// FormatSummary 返回用于 CLI 与纯文本日志的多行摘要。
func (r RemoteRisk) FormatSummary() string {
	var b strings.Builder
	b.WriteString(r.Title)
	if len(r.Detected) > 0 {
		b.WriteString("\n检测到的远端现状：")
		for _, item := range r.Detected {
			b.WriteString("\n  - " + item)
		}
	}
	if len(r.PlannedActions) > 0 {
		b.WriteString("\n本次部署将执行：")
		for _, item := range r.PlannedActions {
			b.WriteString("\n  - " + item)
		}
	}
	if len(r.Untouched) > 0 {
		b.WriteString("\n明确不会改动：")
		for _, item := range r.Untouched {
			b.WriteString("\n  - " + item)
		}
	}
	return b.String()
}

func foreignRunningUnits(hi model.HostInfo) []string {
	var out []string
	unitOwned := hi.Raw["UNIT_OWNED_BY_VPSLADDER"] == "yes"
	for _, u := range hi.RunningUnits {
		lu := strings.ToLower(strings.TrimSpace(u))
		if lu == "" || lu == "vpsladder-sing-box.service" {
			continue
		}
		if lu == "sing-box.service" && unitOwned {
			continue
		}
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

func foreignProxyBins(hi model.HostInfo) []string {
	var out []string
	for k := range hi.ProxyBins {
		if strings.EqualFold(k, "sing-box") {
			continue
		}
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
