package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"vpsladder/internal/apply"
	"vpsladder/internal/creds"
	"vpsladder/internal/model"
	"vpsladder/internal/plan"
	"vpsladder/internal/report"
	"vpsladder/internal/share"
	"vpsladder/internal/sshx"
)

// CreateShareRequest 创建一条受控分享的参数。
type CreateShareRequest struct {
	Label      string   `json:"label"`
	Protocols  []string `json:"protocols"`  // reality / hy2 / all（空=沿用主节点已启用协议）
	QuotaBytes int64    `json:"quotaBytes"` // 上+下总配额（字节）；0=不限
	ExpireDays int      `json:"expireDays"` // 有效天数；0=永久（若 ExpiresAt>0 则优先使用 ExpiresAt）
	ExpiresAt  int64    `json:"expiresAt"`  // UNIX 秒；0=按 ExpireDays 计算
	Note       string   `json:"note"`
}

// UpdateShareRequest 修改已有受控分享元数据（不重启 sing-box）。
// V5: 通过显式 Set* 布尔标记区分“未修改”与“设为 0 / 清空”，避免部分更新误清配额、有效期或说明。
type UpdateShareRequest struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	SetLabel   bool   `json:"setLabel"`
	QuotaBytes int64  `json:"quotaBytes"`
	SetQuota   bool   `json:"setQuota"`
	ExpiresAt  int64  `json:"expiresAt"`
	SetExpiry  bool   `json:"setExpiry"`
	Note       string `json:"note"`
	SetNote    bool   `json:"setNote"`
}

// CreateShareResult 返回新建分享的视图与最新列表快照。
type CreateShareResult struct {
	Share    model.ShareView      `json:"share"`
	Snapshot model.SharesSnapshot `json:"snapshot"`
}

// RotateCredentials 轮换主节点的 REALITY 与 Hysteria2 凭据，使旧版 v1.4.x 主凭据分享失效，
// 同时完整保留 v1.5.0 独立受控分享（B6）。
func (s *Service) RotateCredentials(ctx context.Context, name string, h Hooks) (*Result, error) {
	prof, err := s.Store.Load(name)
	if err != nil {
		return nil, err
	}
	if prof.IsImported() {
		return nil, errors.New("该节点是从分享链接导入的，没有 SSH 凭据，无法轮换远端主凭据")
	}

	var protos []string
	if prof.Plan.UseReality {
		protos = append(protos, "reality")
	}
	if prof.Plan.UseHy2 {
		protos = append(protos, "hy2")
	}
	req := Request{
		Host:        prof.Connection.Host,
		Name:        prof.Connection.Name,
		Port:        prof.Connection.Port,
		User:        prof.Connection.User,
		KeyFile:     prof.Connection.KeyPath,
		Passphrase:  prof.Connection.Passphrase,
		Protocols:   protos,
		RealityPort: prof.Plan.Reality.Port,
		Hy2Port:     prof.Plan.Hy2.Port,
		SNI:         prof.Plan.Reality.SNI,
		NoBBR:       !prof.Plan.EnableBBR,
		Overwrite:   true,
		Rotate:      true,
	}
	if prof.Connection.Auth == model.AuthKey {
		if prof.Connection.KeyInline != "" {
			req.Secret = prof.Connection.KeyInline
		}
	} else {
		req.Secret = prof.Connection.Password
	}
	return s.Deploy(ctx, req, h)
}

func (s *Service) dialSSHForManagedProfile(name string) (model.Profile, *sshx.Client, error) {
	prof, err := s.Store.Load(name)
	if err != nil {
		return model.Profile{}, nil, err
	}
	if prof.IsImported() {
		return model.Profile{}, nil, errors.New("导入节点没有 SSH 凭据，不支持受控分享管理")
	}
	client, err := sshx.Dial(prof.Connection, sshx.Options{
		Timeout:        20 * time.Second,
		KnownHostsPath: s.Store.KnownHostsPath(),
	})
	if err != nil {
		return model.Profile{}, nil, err
	}
	return prof, client, nil
}

// ListShares 经 SSH 读取远端 shares.json，并触发一次 share-guard 采样返回完整视图快照。
func (s *Service) ListShares(ctx context.Context, nodeName string) (*model.SharesSnapshot, error) {
	prof, client, err := s.dialSSHForManagedProfile(nodeName)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	st, err := apply.ReadRemoteShares(client, prof.Connection.Name)
	if err != nil {
		return nil, err
	}
	backend, timerActive, usage, err := apply.EnsureAndRunShareGuard(client, len(st.Shares) > 0, NeedsGuardTimer(st.Shares))
	if err != nil {
		return nil, err
	}
	snap := buildSharesSnapshot(prof, st.Shares, usage, backend, timerActive, time.Now().Unix())
	if dErr := EnsureRemoteMatchesProfile(client, prof); dErr != nil {
		var drift *PlanDriftError
		if errors.As(dErr, &drift) {
			snap.ConfigDrifted = true
			snap.DriftReason = drift.Reason
		} else {
			// N4: 非漂移类的配置读取/校验错误单独上报，避免误报“主配置已变化”
			snap.ConfigCheckError = dErr.Error()
		}
	}
	return &snap, nil
}

// CreateShare 在远端创建一条独立凭据与独立端口的受控分享，并同步配置与防火墙规则。
func (s *Service) CreateShare(ctx context.Context, nodeName string, req CreateShareRequest) (*CreateShareResult, error) {
	prof, client, err := s.dialSSHForManagedProfile(nodeName)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	label, err := ValidateShareLabel(req.Label)
	if err != nil {
		return nil, err
	}
	note, err := ValidateShareNote(req.Note)
	if err != nil {
		return nil, err
	}
	if req.QuotaBytes < 0 {
		return nil, errors.New("流量配额不能为负数")
	}

	useR, useH, err := resolveShareProtocols(prof.Plan, req.Protocols)
	if err != nil {
		return nil, err
	}
	// §5: 管理写操作前强制校验远端主配置是否与本地档案一致，避免用过期计划覆盖远端
	if err := EnsureRemoteMatchesProfile(client, prof); err != nil {
		return nil, err
	}

	st, err := apply.ReadRemoteShares(client, prof.Connection.Name)
	if err != nil {
		return nil, err
	}
	if len(st.Shares) >= model.MaxShares {
		return nil, fmt.Errorf("受控分享数量已达上限（%d 条），请先删除不用的分享", model.MaxShares)
	}

	listening, _ := apply.ListRemoteListeningPorts(client)
	port, err := AllocateSharePort(prof.Plan, prof.Connection.Port, listening, st.Shares)
	if err != nil {
		return nil, err
	}

	id, err := newShareID(st.Shares)
	if err != nil {
		return nil, err
	}
	if label == "" {
		label = fmt.Sprintf("分享-%d", st.NextID)
	}

	now := time.Now().Unix()
	expiresAt := req.ExpiresAt
	if expiresAt <= 0 && req.ExpireDays > 0 {
		expiresAt = now + int64(req.ExpireDays)*86400
	}
	if expiresAt < 0 {
		expiresAt = 0
	}

	rec := model.ShareRecord{
		ID:         id,
		Label:      label,
		CreatedAt:  now,
		ExpiresAt:  expiresAt,
		QuotaBytes: req.QuotaBytes,
		Enabled:    true,
		Port:       port,
		Note:       note,
	}
	var fwPorts []string
	if useR {
		u, err := creds.UUID()
		if err != nil {
			return nil, err
		}
		rec.Reality = &model.ShareReality{Port: port, UUID: u}
		fwPorts = append(fwPorts, fmt.Sprintf("%d/tcp", port))
	}
	if useH {
		pw, err := creds.Password(24)
		if err != nil {
			return nil, err
		}
		rec.Hy2 = &model.ShareHy2{Port: port, Password: pw}
		fwPorts = append(fwPorts, fmt.Sprintf("%d/udp", port))
	}

	baseRev := st.Revision
	prevNextID := st.NextID
	prevShares := append([]model.ShareRecord(nil), st.Shares...)
	st.Shares = append(st.Shares, rec)
	st.NextID++

	written, err := apply.WriteRemoteShares(client, st, baseRev)
	if err != nil {
		return nil, err
	}
	st = written
	if err := apply.SyncServerConfig(client, prof.Plan, st.Shares); err != nil {
		// 配置校验或重载失败时回滚 shares.json（携带刚写入的 revision 防止覆盖其他设备并发修改）
		st.Shares = prevShares
		st.NextID = prevNextID
		_, _ = apply.WriteRemoteShares(client, st, written.Revision)
		return nil, err
	}
	_ = apply.SyncShareFirewallPorts(client, fwPorts, nil)

	backend, timerActive, usage, err := apply.EnsureAndRunShareGuard(client, len(st.Shares) > 0, NeedsGuardTimer(st.Shares))
	if err != nil {
		return nil, err
	}
	snap := buildSharesSnapshot(prof, st.Shares, usage, backend, timerActive, time.Now().Unix())
	var createdView model.ShareView
	for _, sv := range snap.Shares {
		if sv.ID == rec.ID {
			createdView = sv
			break
		}
	}
	return &CreateShareResult{Share: createdView, Snapshot: snap}, nil
}

// SetShareEnabled 暂停或恢复一条受控分享。
// 暂停与常规恢复均通过远端 guard 下发/解除防火墙 drop 即时生效，不重启 sing-box、不断开主节点（B2/V7）；
// 仅当该分享入站因停用期间发生过重部署而不在 config.json 中时，恢复才会补写配置并重载。
func (s *Service) SetShareEnabled(ctx context.Context, nodeName, shareID string, enabled bool) (*model.SharesSnapshot, error) {
	if err := ValidateShareID(shareID); err != nil {
		return nil, err
	}
	prof, client, err := s.dialSSHForManagedProfile(nodeName)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	// §5: 写操作前强制校验远端主配置一致性
	if err := EnsureRemoteMatchesProfile(client, prof); err != nil {
		return nil, err
	}

	st, err := apply.ReadRemoteShares(client, prof.Connection.Name)
	if err != nil {
		return nil, err
	}
	idx := -1
	for i := range st.Shares {
		if st.Shares[i].ID == shareID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("找不到 ID 为 %q 的分享", shareID)
	}

	baseRev := st.Revision
	wasEnabled := st.Shares[idx].Enabled
	st.Shares[idx].Enabled = enabled
	if enabled {
		st.Shares[idx].PausedReason = ""
	} else {
		st.Shares[idx].PausedReason = "manual"
	}

	written, err := apply.WriteRemoteShares(client, st, baseRev)
	if err != nil {
		return nil, err
	}
	st = written
	// V7: 仅当恢复时远端 config.json 确实缺少该分享入站（例如暂停期间发生过重部署），才触发 SyncServerConfig 重载
	if enabled && !wasEnabled {
		hasInbound, _ := apply.RemoteConfigHasShareInbound(client, prof.Plan.EffectiveLayout(), shareID)
		if !hasInbound {
			if err := apply.SyncServerConfig(client, prof.Plan, st.Shares); err != nil {
				return nil, err
			}
		}
	}

	backend, timerActive, usage, err := apply.EnsureAndRunShareGuard(client, len(st.Shares) > 0, NeedsGuardTimer(st.Shares))
	if err != nil {
		return nil, err
	}
	snap := buildSharesSnapshot(prof, st.Shares, usage, backend, timerActive, time.Now().Unix())
	return &snap, nil
}

// ApplyShareUpdate 将 UpdateShareRequest 安全地合并到目标分享记录上（纯函数，便于单测验证 V5）。
func ApplyShareUpdate(rec *model.ShareRecord, req UpdateShareRequest) error {
	if rec == nil {
		return errors.New("分享记录为空")
	}
	if req.SetLabel || strings.TrimSpace(req.Label) != "" {
		label, err := ValidateShareLabel(req.Label)
		if err != nil {
			return err
		}
		if label != "" {
			rec.Label = label
		}
	}
	if req.SetQuota {
		if req.QuotaBytes < 0 {
			return errors.New("流量配额不能为负数")
		}
		rec.QuotaBytes = req.QuotaBytes
	}
	if req.SetExpiry {
		if req.ExpiresAt < 0 {
			return errors.New("有效期时间戳不能为负数")
		}
		rec.ExpiresAt = req.ExpiresAt
	}
	if req.SetNote {
		note, err := ValidateShareNote(req.Note)
		if err != nil {
			return err
		}
		rec.Note = note
	}
	return nil
}

// UpdateShare 修改分享备注、配额与有效期，仅更新元数据与 guard 规则，不重启 sing-box（B2/V5）。
func (s *Service) UpdateShare(ctx context.Context, nodeName string, req UpdateShareRequest) (*model.SharesSnapshot, error) {
	if err := ValidateShareID(req.ID); err != nil {
		return nil, err
	}
	probeRec := model.ShareRecord{}
	if err := ApplyShareUpdate(&probeRec, req); err != nil {
		return nil, err
	}

	prof, client, err := s.dialSSHForManagedProfile(nodeName)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	// §5: 写操作前强制校验远端主配置一致性
	if err := EnsureRemoteMatchesProfile(client, prof); err != nil {
		return nil, err
	}

	st, err := apply.ReadRemoteShares(client, prof.Connection.Name)
	if err != nil {
		return nil, err
	}
	idx := -1
	for i := range st.Shares {
		if st.Shares[i].ID == req.ID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("找不到 ID 为 %q 的分享", req.ID)
	}

	baseRev := st.Revision
	if err := ApplyShareUpdate(&st.Shares[idx], req); err != nil {
		return nil, err
	}

	written, err := apply.WriteRemoteShares(client, st, baseRev)
	if err != nil {
		return nil, err
	}
	st = written
	backend, timerActive, usage, err := apply.EnsureAndRunShareGuard(client, len(st.Shares) > 0, NeedsGuardTimer(st.Shares))
	if err != nil {
		return nil, err
	}
	snap := buildSharesSnapshot(prof, st.Shares, usage, backend, timerActive, time.Now().Unix())
	return &snap, nil
}

// DeleteShare 彻底删除（吊销）一条受控分享：移除入站配置、回收防火墙端口、清理内核计数与阻断规则。
func (s *Service) DeleteShare(ctx context.Context, nodeName, shareID string) (*model.SharesSnapshot, error) {
	if err := ValidateShareID(shareID); err != nil {
		return nil, err
	}
	prof, client, err := s.dialSSHForManagedProfile(nodeName)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	// §5: 写操作前强制校验远端主配置一致性
	if err := EnsureRemoteMatchesProfile(client, prof); err != nil {
		return nil, err
	}

	st, err := apply.ReadRemoteShares(client, prof.Connection.Name)
	if err != nil {
		return nil, err
	}
	idx := -1
	for i := range st.Shares {
		if st.Shares[i].ID == shareID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("找不到 ID 为 %q 的分享", shareID)
	}
	baseRev := st.Revision
	removed := st.Shares[idx]
	prevShares := append([]model.ShareRecord(nil), st.Shares...)
	st.Shares = append(st.Shares[:idx], st.Shares[idx+1:]...)

	written, err := apply.WriteRemoteShares(client, st, baseRev)
	if err != nil {
		return nil, err
	}
	st = written
	if err := apply.SyncServerConfig(client, prof.Plan, st.Shares); err != nil {
		st.Shares = prevShares
		_, _ = apply.WriteRemoteShares(client, st, written.Revision)
		return nil, err
	}

	var rmPorts []string
	if removed.Reality != nil && removed.Reality.Port > 0 && !portUsedByShares(st.Shares, removed.Reality.Port) {
		rmPorts = append(rmPorts, fmt.Sprintf("%d/tcp", removed.Reality.Port))
	}
	if removed.Hy2 != nil && removed.Hy2.Port > 0 && !portUsedByShares(st.Shares, removed.Hy2.Port) {
		rmPorts = append(rmPorts, fmt.Sprintf("%d/udp", removed.Hy2.Port))
	}
	_ = apply.SyncShareFirewallPorts(client, nil, rmPorts)

	backend, timerActive, usage, err := apply.EnsureAndRunShareGuard(client, len(st.Shares) > 0, NeedsGuardTimer(st.Shares))
	if err != nil {
		return nil, err
	}
	snap := buildSharesSnapshot(prof, st.Shares, usage, backend, timerActive, time.Now().Unix())
	return &snap, nil
}

// ---------------- 纯逻辑辅助函数（便于单测覆盖） ----------------

// ValidatePlanAgainstShares 在主节点重部署前校验（V4）：
// 1. 不允许关闭仍有受控分享依赖的协议；
// 2. 不允许主节点端口与已有受控分享端口冲突。
func ValidatePlanAgainstShares(p model.Plan, shares []model.ShareRecord) error {
	var needReality, needHy2 []string
	for _, s := range shares {
		tag := s.ID
		if strings.TrimSpace(s.Label) != "" {
			tag = fmt.Sprintf("%s（%s）", s.Label, s.ID)
		}
		if s.Reality != nil && s.Reality.Port > 0 && !p.UseReality {
			needReality = append(needReality, tag)
		}
		if s.Hy2 != nil && s.Hy2.Port > 0 && !p.UseHy2 {
			needHy2 = append(needHy2, tag)
		}
		sharePorts := map[int]bool{}
		if s.Port > 0 {
			sharePorts[s.Port] = true
		}
		if s.Reality != nil && s.Reality.Port > 0 {
			sharePorts[s.Reality.Port] = true
		}
		if s.Hy2 != nil && s.Hy2.Port > 0 {
			sharePorts[s.Hy2.Port] = true
		}
		if p.UseReality && p.Reality.Port > 0 && sharePorts[p.Reality.Port] {
			return fmt.Errorf("主节点 REALITY 端口 %d 与已有受控分享 %s 冲突，请更换主节点端口或先删除该分享", p.Reality.Port, tag)
		}
		if p.UseHy2 && p.Hy2.Port > 0 && sharePorts[p.Hy2.Port] {
			return fmt.Errorf("主节点 Hysteria2 端口 %d 与已有受控分享 %s 冲突，请更换主节点端口或先删除该分享", p.Hy2.Port, tag)
		}
	}
	if len(needReality) > 0 {
		return fmt.Errorf("远端已有受控分享依赖 VLESS-REALITY（%s），本次部署关闭了该协议；请先删除对应分享或在部署选项中保留 VLESS-REALITY", strings.Join(needReality, "、"))
	}
	if len(needHy2) > 0 {
		return fmt.Errorf("远端已有受控分享依赖 Hysteria2（%s），本次部署关闭了该协议；请先删除对应分享或在部署选项中保留 Hysteria2", strings.Join(needHy2, "、"))
	}
	return nil
}

// AllocateSharePort 从 20000–20099 端口池中挑出第一个未被主节点、SSH、远端监听或已有分享占用的端口（B5）。
func AllocateSharePort(mainPlan model.Plan, sshPort int, listening []string, existing []model.ShareRecord) (int, error) {
	busy := map[int]bool{}
	if sshPort > 0 {
		busy[sshPort] = true
	}
	if mainPlan.UseReality && mainPlan.Reality.Port > 0 {
		busy[mainPlan.Reality.Port] = true
	}
	if mainPlan.UseHy2 && mainPlan.Hy2.Port > 0 {
		busy[mainPlan.Hy2.Port] = true
	}
	for _, s := range existing {
		if s.Port > 0 {
			busy[s.Port] = true
		}
		if s.Reality != nil && s.Reality.Port > 0 {
			busy[s.Reality.Port] = true
		}
		if s.Hy2 != nil && s.Hy2.Port > 0 {
			busy[s.Hy2.Port] = true
		}
	}
	for _, entry := range listening {
		parts := strings.SplitN(strings.TrimSpace(entry), "/", 2)
		if p, err := strconv.Atoi(parts[0]); err == nil && p > 0 {
			busy[p] = true
		}
	}
	for port := model.SharePortMin; port <= model.SharePortMax; port++ {
		if !busy[port] {
			return port, nil
		}
	}
	return 0, fmt.Errorf("分享端口池 %d-%d 已无空闲端口", model.SharePortMin, model.SharePortMax)
}

func truncateRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max])
}

// BuildSharePlan 构造单条受控分享的客户端连接方案：只用分享独立凭据与端口，绝不写入主节点凭据或私钥。
// V6: 拼接后的展示名按 128 字符上限截断，避免 EncodeAppLink 校验超长失败导致专用链接为空。
func BuildSharePlan(mainPlan model.Plan, rec model.ShareRecord) model.Plan {
	name := strings.TrimSpace(rec.Label)
	if name == "" {
		name = mainPlan.Name + "-" + rec.ID
	} else if mainPlan.Name != "" {
		name = mainPlan.Name + "-" + name
	}
	name = truncateRunes(name, 128)
	out := model.Plan{
		Name:       name,
		Host:       mainPlan.Host,
		ListenIPv6: mainPlan.ListenIPv6,
	}
	if rec.Reality != nil && mainPlan.UseReality && rec.Reality.Port > 0 && rec.Reality.UUID != "" {
		out.UseReality = true
		out.Reality = model.RealityConfig{
			UUID:        rec.Reality.UUID,
			PublicKey:   mainPlan.Reality.PublicKey,
			ShortID:     mainPlan.Reality.ShortID,
			SNI:         mainPlan.Reality.SNI,
			Port:        rec.Reality.Port,
			Flow:        mainPlan.Reality.Flow,
			Fingerprint: mainPlan.Reality.Fingerprint,
		}
	}
	if rec.Hy2 != nil && mainPlan.UseHy2 && rec.Hy2.Port > 0 && rec.Hy2.Password != "" {
		out.UseHy2 = true
		out.Hy2 = model.Hy2Config{
			Password:      rec.Hy2.Password,
			Port:          rec.Hy2.Port,
			CertPinSHA256: mainPlan.Hy2.CertPinSHA256,
			CertSHA256:    mainPlan.Hy2.CertSHA256,
		}
	}
	return out
}

// ComputeShareStatus 根据启用状态、有效期、配额与实时用量计算展示状态。
func ComputeShareStatus(rec model.ShareRecord, usage model.ShareUsage, now int64, backend string) (status, reason string) {
	if !rec.Enabled {
		return "paused", "manual"
	}
	if rec.ExpiresAt > 0 && now >= rec.ExpiresAt {
		return "expired", "expired"
	}
	total := usage.AccUp + usage.AccDown
	if backend != "none" && rec.QuotaBytes > 0 && total >= rec.QuotaBytes {
		return "over_quota", "over_quota"
	}
	if usage.Blocked && usage.Reason != "" {
		switch usage.Reason {
		case "expired", "over_quota":
			return usage.Reason, usage.Reason
		default:
			return "paused", usage.Reason
		}
	}
	return "active", ""
}

// NeedsGuardTimer 判断远端是否需要启用周期性分享守护 timer。
// V1: 存在停用（手动暂停）、流量配额或有效期任一条件时启用 timer；仅当全部分享均为“启用 + 无限额 + 永久”时休眠。
func NeedsGuardTimer(shares []model.ShareRecord) bool {
	for _, s := range shares {
		if !s.Enabled || s.QuotaBytes > 0 || s.ExpiresAt > 0 {
			return true
		}
	}
	return false
}

// ValidateShareLabel 校验分享备注长度与合法字符。
func ValidateShareLabel(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if utf8.RuneCountInString(s) > 64 {
		return "", errors.New("分享备注不能超过 64 个字符")
	}
	if strings.ContainsAny(s, "\r\n\t\x00") {
		return "", errors.New("分享备注不能包含换行或制表符")
	}
	return s, nil
}

// ValidateShareNote 校验补充说明。
func ValidateShareNote(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if utf8.RuneCountInString(s) > 200 {
		return "", errors.New("补充说明不能超过 200 个字符")
	}
	if strings.ContainsAny(s, "\r\n\t\x00") {
		return "", errors.New("补充说明不能包含换行或制表符")
	}
	return s, nil
}

// ValidateShareID 严格校验分享 ID 格式，防止任何异常字符进入远端脚本。
func ValidateShareID(id string) error {
	if len(id) < 8 || len(id) > 14 || !strings.HasPrefix(id, "s-") {
		return fmt.Errorf("非法的分享 ID：%q", id)
	}
	for i := 2; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return fmt.Errorf("非法的分享 ID：%q", id)
		}
	}
	return nil
}

func resolveShareProtocols(mainPlan model.Plan, reqProtos []string) (useR, useH bool, err error) {
	if len(reqProtos) == 0 {
		useR, useH = mainPlan.UseReality, mainPlan.UseHy2
	} else {
		wantR, wantH, err := plan.Normalize(reqProtos)
		if err != nil {
			return false, false, err
		}
		useR = wantR && mainPlan.UseReality
		useH = wantH && mainPlan.UseHy2
	}
	if !useR && !useH {
		return false, false, errors.New("所选协议在主节点中未启用，无法创建分享")
	}
	return useR, useH, nil
}

func newShareID(existing []model.ShareRecord) (string, error) {
	used := map[string]bool{}
	for _, s := range existing {
		used[s.ID] = true
	}
	for i := 0; i < 16; i++ {
		var buf [3]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return "", err
		}
		id := "s-" + hex.EncodeToString(buf[:])
		if !used[id] {
			return id, nil
		}
	}
	return "", errors.New("生成唯一分享 ID 失败")
}

func portUsedByShares(shares []model.ShareRecord, port int) bool {
	for _, s := range shares {
		if s.Port == port || (s.Reality != nil && s.Reality.Port == port) || (s.Hy2 != nil && s.Hy2.Port == port) {
			return true
		}
	}
	return false
}

func buildSharesSnapshot(prof model.Profile, records []model.ShareRecord, usage map[string]model.ShareUsage, backend string, timerActive bool, now int64) model.SharesSnapshot {
	views := make([]model.ShareView, 0, len(records))
	for _, rec := range records {
		u := usage[rec.ID]
		st, reason := ComputeShareStatus(rec, u, now, backend)
		sp := BuildSharePlan(prof.Plan, rec)
		appLink, _ := share.EncodeAppLink(sp)
		genLinks := report.URIs(sp)
		port := rec.Port
		if port == 0 && rec.Reality != nil {
			port = rec.Reality.Port
		}
		if port == 0 && rec.Hy2 != nil {
			port = rec.Hy2.Port
		}
		views = append(views, model.ShareView{
			ID:             rec.ID,
			Label:          rec.Label,
			Note:           rec.Note,
			CreatedAt:      rec.CreatedAt,
			ExpiresAt:      rec.ExpiresAt,
			QuotaBytes:     rec.QuotaBytes,
			Enabled:        rec.Enabled,
			Status:         st,
			PausedReason:   reason,
			Port:           port,
			HasReality:     rec.Reality != nil && prof.Plan.UseReality,
			HasHy2:         rec.Hy2 != nil && prof.Plan.UseHy2,
			Hy2Pinned:      rec.Hy2 != nil && prof.Plan.UseHy2 && prof.Plan.Hy2.CertPinSHA256 != "",
			UsedUp:         u.AccUp,
			UsedDown:       u.AccDown,
			UsedTotal:      u.AccUp + u.AccDown,
			BlockedByGuard: u.Blocked,
			AppLink:        appLink,
			GeneralLinks:   genLinks,
		})
	}
	return model.SharesSnapshot{
		Node:             prof.Connection.Name,
		Host:             prof.Connection.Host,
		Layout:           prof.Plan.EffectiveLayout(),
		CounterBackend:   backend,
		GuardTimerActive: timerActive,
		PortPool:         fmt.Sprintf("%d-%d", model.SharePortMin, model.SharePortMax),
		MaxShares:        model.MaxShares,
		Shares:           views,
	}
}
