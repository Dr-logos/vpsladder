package service

import (
	"context"
	"strings"
	"testing"
	"time"

	"vpsladder/internal/model"
)

func TestValidateAttachTargetAndRootOnlyConnection(t *testing.T) {
	// 非 root 拒绝
	if _, err := (AttachRequest{Host: "203.0.113.10", User: "ubuntu", Secret: "pw"}).Connection(); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("非 root 用户应拒绝挂接，实际 %v", err)
	}
	conn, err := (AttachRequest{Host: "203.0.113.10", Secret: "pw"}).Connection()
	if err != nil || conn.User != "root" {
		t.Fatalf("默认用户应为 root，实际 conn=%+v err=%v", conn, err)
	}

	// 非 vpsladder 管理的第三方 sing-box 拒绝
	foreignHI := model.HostInfo{
		IsRoot:      true,
		SingBoxPath: "/usr/bin/sing-box",
		Raw:         map[string]string{"VPSLADDER_LAYOUT": "none", "EXIST_CONFIG": "yes", "EXIST_UNIT": "yes"},
	}
	if _, err := ValidateAttachTarget(foreignHI); err == nil || !strings.Contains(err.Error(), "非 vpsladder") {
		t.Fatalf("他人 sing-box 应拒绝挂接，实际 %v", err)
	}

	// 空白机器拒绝
	emptyHI := model.HostInfo{IsRoot: true, Raw: map[string]string{"VPSLADDER_LAYOUT": "none"}}
	if _, err := ValidateAttachTarget(emptyHI); err == nil || !strings.Contains(err.Error(), "尚未由 vpsladder 部署") {
		t.Fatalf("未部署机器应拒绝挂接，实际 %v", err)
	}

	// F1: 半成品 isolated（有残留 config、unit 为空且无 state.json）必须拒绝挂接
	halfBakedHI := model.HostInfo{
		IsRoot: true,
		Raw: map[string]string{
			"VPSLADDER_LAYOUT":       model.LayoutIsolated,
			"EXIST_VPSLADDER_CONFIG": "yes",
			"VPSLADDER_UNIT_VALID":   "no",
			"EXIST_VPSLADDER_STATE":  "no",
		},
	}
	if _, err := ValidateAttachTarget(halfBakedHI); err == nil || !strings.Contains(err.Error(), "独立布局不完整") {
		t.Fatalf("F1 半成品 isolated 节点应拒绝挂接，实际 %v", err)
	}

	// isolated（有效 unit 通过 / 存在 state.json 通过）与 legacy 通过
	validCases := []struct {
		name string
		raw  map[string]string
		want string
	}{
		{"isolated_valid_unit", map[string]string{"VPSLADDER_LAYOUT": model.LayoutIsolated, "VPSLADDER_UNIT_VALID": "yes"}, model.LayoutIsolated},
		{"isolated_has_state", map[string]string{"VPSLADDER_LAYOUT": model.LayoutIsolated, "EXIST_VPSLADDER_STATE": "yes"}, model.LayoutIsolated},
		{"legacy", map[string]string{"VPSLADDER_LAYOUT": model.LayoutLegacy}, model.LayoutLegacy},
	}
	for _, tc := range validCases {
		got, err := ValidateAttachTarget(model.HostInfo{IsRoot: true, Raw: tc.raw})
		if err != nil || got != tc.want {
			t.Fatalf("%s 应允许挂接，实际 got=%q err=%v", tc.name, got, err)
		}
	}
}

func TestAttachConflictsDetachAndRefreshGuards(t *testing.T) {
	svc, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// 1. 导入节点 -> import_upgrade；RefreshAttach 与 Detach 均拒绝
	if err := svc.Store.Save(model.Profile{
		Source:     model.SourceLink,
		Connection: model.Connection{Name: "imp-node", Host: "203.0.113.10"},
		Plan:       model.Plan{Name: "imp-node", Host: "203.0.113.10", UseReality: true},
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if exists, _, _, kind := svc.classifyAttachConflict("imp-node", "203.0.113.10"); !exists || kind != "import_upgrade" {
		t.Fatalf("同名导入节点冲突分类不对: exists=%v kind=%q", exists, kind)
	}
	if _, err := svc.RefreshAttach(context.Background(), "imp-node", Hooks{}); err == nil || !strings.Contains(err.Error(), "导入节点") {
		t.Fatalf("导入节点应拒绝 RefreshAttach，实际 %v", err)
	}
	if err := svc.Detach("imp-node"); err == nil {
		t.Fatal("导入节点不应走 Detach")
	}

	// 2. 部署型 SSH 节点（Attached=false）-> 同机 same_host_refresh / 异机 diff_host_conflict；Detach 拒绝
	if err := svc.Store.Save(model.Profile{
		Source:     model.SourceSSH,
		Attached:   false,
		Connection: model.Connection{Name: "deploy-node", Host: "203.0.113.10", Port: 22, User: "root", Password: "pw"},
		Plan:       model.Plan{Name: "deploy-node", Host: "203.0.113.10", UseReality: true},
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, kind := svc.classifyAttachConflict("deploy-node", "203.0.113.10"); kind != "same_host_refresh" {
		t.Fatalf("同主机应归类为 same_host_refresh，实际 %q", kind)
	}
	if _, _, _, kind := svc.classifyAttachConflict("deploy-node", "198.51.100.99"); kind != "diff_host_conflict" {
		t.Fatalf("异主机应归类为 diff_host_conflict，实际 %q", kind)
	}
	if err := svc.Detach("deploy-node"); err == nil || !strings.Contains(err.Error(), "卸载") {
		t.Fatalf("直接部署的 SSH 节点应拒绝 Detach，实际 %v", err)
	}

	// 3. 挂接型 SSH 节点（Attached=true）-> Detach 成功且仅删本地档案
	if err := svc.Store.Save(model.Profile{
		Source:     model.SourceSSH,
		Attached:   true,
		Connection: model.Connection{Name: "attached-node", Host: "203.0.113.10", Port: 22, User: "root", Password: "pw"},
		Plan:       model.Plan{Name: "attached-node", Host: "203.0.113.10", UseReality: true},
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Detach("attached-node"); err != nil {
		t.Fatalf("挂接节点 Detach 应成功: %v", err)
	}
	if svc.Store.Exists("attached-node") {
		t.Fatal("Detach 后本地档案应已删除")
	}
}

func TestV161DeployDriftGuardAndLegacyEmptyLayoutDetection(t *testing.T) {
	// F1: 普通重部署与轮换在同主机且远端受管时均必须做漂移校验；空白重装机与显式 force 跳过
	isoHI := model.HostInfo{Raw: map[string]string{"VPSLADDER_LAYOUT": model.LayoutIsolated}}
	legHI := model.HostInfo{Raw: map[string]string{"VPSLADDER_LAYOUT": model.LayoutLegacy}}
	wipedHI := model.HostInfo{Raw: map[string]string{"VPSLADDER_LAYOUT": "none"}}

	if !ShouldCheckDeployDrift(isoHI, true, false) {
		t.Fatal("F1 同主机 isolated 节点普通重部署必须触发漂移校验")
	}
	if !ShouldCheckDeployDrift(legHI, true, false) {
		t.Fatal("F1 同主机 legacy 节点普通重部署必须触发漂移校验")
	}
	if ShouldCheckDeployDrift(wipedHI, true, false) {
		t.Fatal("远端已重装清空（layout=none）时不应误拦重部署")
	}
	if ShouldCheckDeployDrift(isoHI, true, true) {
		t.Fatal("显式 force=true 时应允许强制覆盖")
	}
	if ShouldCheckDeployDrift(isoHI, false, false) {
		t.Fatal("本地无同主机旧档案时不触发漂移校验")
	}

	// N1: 同主机同名“导入节点”不参与凭据复用与漂移拦截，真正 SSH 档案仍受保护
	impSameHost := &model.Profile{Source: model.SourceLink, Connection: model.Connection{Name: "x", Host: "203.0.113.10"}}
	sshSameHost := &model.Profile{Source: model.SourceSSH, Connection: model.Connection{Name: "x", Host: "203.0.113.10"}}
	sshDiffHost := &model.Profile{Source: model.SourceSSH, Connection: model.Connection{Name: "x", Host: "198.51.100.10"}}
	if IsSameHostManagedProfile(impSameHost, "203.0.113.10") {
		t.Fatal("N1 同主机导入节点不应被视为可复用/需漂移校验的 SSH 档案")
	}
	if !IsSameHostManagedProfile(sshSameHost, "203.0.113.10") {
		t.Fatal("同主机 SSH 档案应命中 F1 漂移校验")
	}
	if IsSameHostManagedProfile(sshDiffHost, "203.0.113.10") {
		t.Fatal("不同主机 SSH 档案不应视为同主机")
	}

	// F2: v1.3.x/v1.4.0 旧档案 Plan.Layout 为空，远端实际是 legacy 时应返回可读 PlanDriftError 引导刷新挂接
	oldLegacyLocal := model.Plan{
		Name: "old-v13", Host: "203.0.113.10", Layout: "",
		UseReality: true,
		Reality:    model.RealityConfig{Port: 443, UUID: "11111111-2222-3333-4444-555555555555", PrivateKey: "k", PublicKey: "p", ShortID: "abcd", SNI: "gateway.icloud.com"},
	}
	remoteLegacy := oldLegacyLocal
	remoteLegacy.Layout = model.LayoutLegacy
	err := CompareLocalProfileWithRemote(oldLegacyLocal, model.LayoutLegacy, remoteLegacy)
	if !IsPlanDrift(err) || !strings.Contains(err.Error(), "刷新挂接") {
		t.Fatalf("F2 旧版空 layout 档案在 legacy 远端上应返回引导刷新挂接的 PlanDriftError，实际 %v", err)
	}
}
