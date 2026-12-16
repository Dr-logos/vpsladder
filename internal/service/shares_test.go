package service

import (
	"context"
	"strings"
	"testing"

	"vpsladder/internal/model"
	"vpsladder/internal/share"
)

func TestAllocateSharePortAvoidsMainSSHListeningAndExisting(t *testing.T) {
	mainPlan := model.Plan{
		UseReality: true,
		UseHy2:     true,
		Reality:    model.RealityConfig{Port: 20000}, // 主节点恰好落在分享池起始端口
		Hy2:        model.Hy2Config{Port: 443},
	}
	existing := []model.ShareRecord{
		{ID: "s-000001", Port: 20001},
	}
	listening := []string{"20002/tcp", "20003/udp"}
	got, err := AllocateSharePort(mainPlan, 20004, listening, existing)
	if err != nil {
		t.Fatalf("AllocateSharePort 失败: %v", err)
	}
	if got != 20005 {
		t.Fatalf("应避开 20000(主)/20001(已有)/20002-20003(监听)/20004(SSH) 取 20005，实际 %d", got)
	}
}

func TestBuildSharePlanIsolatesCredentialsAndKeepsSPKIPin(t *testing.T) {
	mainPlan := model.Plan{
		Name:       "sg-main",
		Host:       "203.0.113.10",
		UseReality: true,
		UseHy2:     true,
		Reality: model.RealityConfig{
			UUID:       "00000000-0000-0000-0000-000000000000",
			PrivateKey: "MAIN-PRIVATE-KEY-NEVER-SHARE",
			PublicKey:  "MAIN-PUBLIC-KEY",
			ShortID:    "a1b2c3d4",
			SNI:        "gateway.icloud.com",
			Port:       443,
		},
		Hy2: model.Hy2Config{
			Password:      "MAIN-HY2-PASS-NEVER-SHARE",
			Port:          443,
			CertPinSHA256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			CertSHA256:    strings.Repeat("ab", 32),
		},
	}
	rec := model.ShareRecord{
		ID:      "s-a1b2c3",
		Label:   "小明",
		Enabled: true,
		Port:    20001,
		Reality: &model.ShareReality{Port: 20001, UUID: "11111111-2222-3333-4444-555555555555"},
		Hy2:     &model.ShareHy2{Port: 20001, Password: "SHARE-HY2-ONLY-PASSWORD"},
	}

	sp := BuildSharePlan(mainPlan, rec)
	if sp.Reality.PrivateKey != "" {
		t.Fatal("分享 Plan 绝不能包含主节点 PrivateKey")
	}
	if sp.Reality.UUID != rec.Reality.UUID || sp.Reality.UUID == mainPlan.Reality.UUID {
		t.Fatal("分享必须使用独立 UUID")
	}
	if sp.Hy2.Password != rec.Hy2.Password || sp.Hy2.Password == mainPlan.Hy2.Password {
		t.Fatal("分享必须使用独立 HY2 密码")
	}
	if sp.Hy2.CertPinSHA256 != mainPlan.Hy2.CertPinSHA256 {
		t.Fatal("分享必须继承主节点 SPKI 证书固定指纹")
	}

	// 编码成 vpsladder:// 专用链接后再解码验证往返无主凭据泄漏
	link, err := share.EncodeAppLink(sp)
	if err != nil {
		t.Fatalf("EncodeAppLink 失败: %v", err)
	}
	parsed, err := share.Decode(link)
	if err != nil {
		t.Fatalf("Decode 失败: %v", err)
	}
	if parsed.Plan.Reality.UUID != rec.Reality.UUID || parsed.Plan.Hy2.Password != rec.Hy2.Password || parsed.Plan.Hy2.Port != 20001 {
		t.Fatalf("分享专用链接往返字段不匹配: %+v", parsed.Plan)
	}
}

func TestComputeShareStatusAndNeedsGuardTimerAndValidation(t *testing.T) {
	now := int64(1700000000)

	if st, _ := ComputeShareStatus(model.ShareRecord{Enabled: false}, model.ShareUsage{}, now, "nft"); st != "paused" {
		t.Fatalf("禁用应为 paused，实际 %q", st)
	}
	if st, _ := ComputeShareStatus(model.ShareRecord{Enabled: true, ExpiresAt: now - 10}, model.ShareUsage{}, now, "nft"); st != "expired" {
		t.Fatalf("过期应为 expired，实际 %q", st)
	}
	if st, _ := ComputeShareStatus(model.ShareRecord{Enabled: true, QuotaBytes: 1000}, model.ShareUsage{AccUp: 600, AccDown: 500}, now, "nft"); st != "over_quota" {
		t.Fatalf("超配额应为 over_quota，实际 %q", st)
	}
	if st, _ := ComputeShareStatus(model.ShareRecord{Enabled: true, QuotaBytes: 1000}, model.ShareUsage{AccUp: 600, AccDown: 500}, now, "none"); st != "active" {
		t.Fatalf("无计数后端时不应误判 over_quota，实际 %q", st)
	}

	if NeedsGuardTimer([]model.ShareRecord{{Enabled: true}}) {
		t.Fatal("全部分享均启用且无配额/无有效期时不需要开启守护 timer")
	}
	if !NeedsGuardTimer([]model.ShareRecord{{Enabled: false}}) {
		t.Fatal("V1 存在手动暂停分享时必须开启守护 timer")
	}
	if !NeedsGuardTimer([]model.ShareRecord{{Enabled: true, QuotaBytes: 1024}}) {
		t.Fatal("有配额时需要开启守护 timer")
	}

	if err := ValidateShareID("s-1a2b3c"); err != nil {
		t.Fatalf("合法 ID 不应报错: %v", err)
	}
	for _, bad := range []string{"", "s-1", "s-123456;rm -rf /", "x-1a2b3c", "s-ABCDEF"} {
		if err := ValidateShareID(bad); err == nil {
			t.Fatalf("非法 ID %q 应被拒绝", bad)
		}
	}
	if _, err := ValidateShareLabel("ok\tbad"); err == nil {
		t.Fatal("含制表符的备注应被拒绝")
	}
}

func TestImportedNodeRejectsManagedShareOperationsAndRotate(t *testing.T) {
	svc, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedSSHProfile(t, svc, "src-node")
	bundle, err := svc.ShareLinks("src-node", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ImportShareLink(ImportRequest{Link: bundle.AppLink, Name: "imp-only"}); err != nil {
		t.Fatal(err)
	}

	if _, err := svc.ListShares(context.Background(), "imp-only"); err == nil || !strings.Contains(err.Error(), "导入节点") {
		t.Fatalf("导入节点应拒绝 ListShares，实际 err=%v", err)
	}
	if _, err := svc.RotateCredentials(context.Background(), "imp-only", Hooks{}); err == nil || !strings.Contains(err.Error(), "导入") {
		t.Fatalf("导入节点应拒绝 RotateCredentials，实际 err=%v", err)
	}
}

func TestV152ValidatePlanAgainstSharesAndPartialUpdateAndLongName(t *testing.T) {
	shares := []model.ShareRecord{
		{
			ID:      "s-a1b2c3",
			Label:   "xiaoming",
			Enabled: true,
			Port:    20000,
			Reality: &model.ShareReality{Port: 20000, UUID: "11111111-1111-1111-1111-111111111111"},
			Hy2:     &model.ShareHy2{Port: 20000, Password: "pw"},
		},
	}

	// V4: 关闭分享依赖的 REALITY 或 HY2 必须阻止
	if err := ValidatePlanAgainstShares(model.Plan{UseReality: false, UseHy2: true, Hy2: model.Hy2Config{Port: 443}}, shares); err == nil || !strings.Contains(err.Error(), "VLESS-REALITY") {
		t.Fatalf("V4 缩减 REALITY 应报错，实际 %v", err)
	}
	if err := ValidatePlanAgainstShares(model.Plan{UseReality: true, UseHy2: false, Reality: model.RealityConfig{Port: 443}}, shares); err == nil || !strings.Contains(err.Error(), "Hysteria2") {
		t.Fatalf("V4 缩减 HY2 应报错，实际 %v", err)
	}
	// V4: 主端口与已有分享端口冲突必须阻止
	if err := ValidatePlanAgainstShares(model.Plan{
		UseReality: true, UseHy2: true,
		Reality: model.RealityConfig{Port: 20000},
		Hy2:     model.Hy2Config{Port: 443},
	}, shares); err == nil || !strings.Contains(err.Error(), "冲突") {
		t.Fatalf("V4 主 REALITY 端口撞分享端口应报错，实际 %v", err)
	}
	if err := ValidatePlanAgainstShares(model.Plan{
		UseReality: true, UseHy2: true,
		Reality: model.RealityConfig{Port: 443},
		Hy2:     model.Hy2Config{Port: 20000},
	}, shares); err == nil || !strings.Contains(err.Error(), "冲突") {
		t.Fatalf("V4 主 HY2 端口撞分享端口应报错，实际 %v", err)
	}
	// 正常兼容配置放行
	if err := ValidatePlanAgainstShares(model.Plan{
		UseReality: true, UseHy2: true,
		Reality: model.RealityConfig{Port: 443},
		Hy2:     model.Hy2Config{Port: 8443},
	}, shares); err != nil {
		t.Fatalf("兼容配置不应报错: %v", err)
	}

	// V5: 部分更新只改备注时，绝不能清零配额（哪怕是 5MB 小配额）、有效期或说明
	rec := model.ShareRecord{
		ID:         "s-a1b2c3",
		Label:      "旧备注",
		QuotaBytes: 5 * 1024 * 1024, // 5 MiB
		ExpiresAt:  1893456000,
		Note:       "保留说明",
	}
	if err := ApplyShareUpdate(&rec, UpdateShareRequest{
		ID:       "s-a1b2c3",
		Label:    "新备注",
		SetLabel: true,
	}); err != nil {
		t.Fatalf("仅改备注失败: %v", err)
	}
	if rec.Label != "新备注" || rec.QuotaBytes != 5*1024*1024 || rec.ExpiresAt != 1893456000 || rec.Note != "保留说明" {
		t.Fatalf("V5 仅改备注破坏了其他字段: %+v", rec)
	}
	// 显式设配额为 0（不限）时才清零
	if err := ApplyShareUpdate(&rec, UpdateShareRequest{
		ID:         "s-a1b2c3",
		QuotaBytes: 0,
		SetQuota:   true,
	}); err != nil {
		t.Fatalf("显式设配额 0 失败: %v", err)
	}
	if rec.QuotaBytes != 0 {
		t.Fatalf("显式设配额 0 后应为 0，实际 %d", rec.QuotaBytes)
	}

	// V6: 节点名 + 分享备注超 128 字符时自动截断，EncodeAppLink 不失败
	longMain := model.Plan{
		Name:       strings.Repeat("节点", 50), // 100 runes
		Host:       "203.0.113.10",
		UseReality: true,
		Reality: model.RealityConfig{
			PublicKey: "PUBKEY",
			ShortID:   "a1b2c3d4",
			SNI:       "gateway.icloud.com",
			Port:      443,
		},
	}
	longRec := model.ShareRecord{
		ID:      "s-a1b2c3",
		Label:   strings.Repeat("备注", 30), // 60 runes -> 合并 161 runes
		Enabled: true,
		Port:    20001,
		Reality: &model.ShareReality{Port: 20001, UUID: "11111111-2222-3333-4444-555555555555"},
	}
	sp := BuildSharePlan(longMain, longRec)
	link, err := share.EncodeAppLink(sp)
	if err != nil || link == "" {
		t.Fatalf("V6 超长名称截断后 EncodeAppLink 应成功，实际 err=%v link=%q", err, link)
	}
}
