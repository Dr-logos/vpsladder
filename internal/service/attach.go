package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"vpsladder/internal/apply"
	"vpsladder/internal/model"
	"vpsladder/internal/probe"
	"vpsladder/internal/qr"
	"vpsladder/internal/report"
	"vpsladder/internal/sshx"
)

// AttachRequest 描述一次只读挂接已有节点的输入参数。
type AttachRequest struct {
	Host            string `json:"host"`
	Name            string `json:"name"` // 本地名称；留空则默认使用远端 state.json 的节点名
	Port            int    `json:"port"`
	User            string `json:"user"`
	Secret          string `json:"secret"` // root 密码 / 私钥路径 / 私钥内容
	KeyFile         string `json:"keyFile"`
	Passphrase      string `json:"passphrase"`
	InsecureHostKey bool   `json:"insecureHostKey"`
	Overwrite       bool   `json:"overwrite"` // 允许覆盖本地同名档案（纯本地，不修改远端）
	TimeoutSeconds  int    `json:"timeoutSeconds"`
}

// Connection 将 AttachRequest 规范化为 model.Connection，仅允许 root 用户（§2）。
func (r AttachRequest) Connection() (model.Connection, error) {
	user := strings.TrimSpace(r.User)
	if user == "" {
		user = "root"
	}
	if user != "root" {
		return model.Connection{}, fmt.Errorf("挂接已有节点目前仅支持 root SSH 用户（当前为 %q），以读取受保护配置并管理远端守护", user)
	}
	base := Request{
		Host:       r.Host,
		Name:       r.Name,
		Port:       r.Port,
		User:       user,
		Secret:     r.Secret,
		KeyFile:    r.KeyFile,
		Passphrase: r.Passphrase,
	}
	return base.Connection()
}

// AttachPreview 是挂接前的只读预览摘要（不含任何私钥、密码或链接凭据）。
type AttachPreview struct {
	Host           string `json:"host"`
	Port           int    `json:"port"`
	User           string `json:"user"`
	RemoteName     string `json:"remoteName"`
	LocalName      string `json:"localName"`
	Layout         string `json:"layout"` // isolated | legacy
	ConfigPath     string `json:"configPath"`
	OSName         string `json:"osName"`
	Arch           string `json:"arch"`
	UseReality     bool   `json:"useReality"`
	UseHy2         bool   `json:"useHy2"`
	RealityPort    int    `json:"realityPort"`
	RealitySNI     string `json:"realitySNI"`
	Hy2Port        int    `json:"hy2Port"`
	Hy2Pinned      bool   `json:"hy2Pinned"`
	EnableBBR      bool   `json:"enableBBR"`
	ShareCount     int    `json:"shareCount"`
	ShareReadError string `json:"shareReadError,omitempty"` // 读取远端 shares.json 失败时显式展示（不阻断挂接，小项 #1）
	NameExists     bool   `json:"nameExists"`
	ExistingSource string `json:"existingSource,omitempty"` // ssh | link
	ExistingHost   string `json:"existingHost,omitempty"`
	ConflictKind   string `json:"conflictKind,omitempty"` // "" | import_upgrade | same_host_refresh | diff_host_conflict
}

// PlanDriftError 表示本地保存的主节点计划与远端现网主配置不一致（§5）。
type PlanDriftError struct {
	Reason string
}

func (e *PlanDriftError) Error() string {
	return fmt.Sprintf("远端主节点配置已变化（%s），可能已由其他设备轮换凭据或重部署；为避免用旧参数覆盖远端，已中止操作，请先执行「刷新挂接」", e.Reason)
}

// IsPlanDrift 判断错误是否为远端主配置漂移。
func IsPlanDrift(err error) bool {
	var target *PlanDriftError
	return errors.As(err, &target)
}

// ValidateAttachTarget 校验远端主机是否满足挂接前置条件（§2 / F1）：
// 必须为 root 且已被 vpsladder 完整管理（isolated 要求有效 unit 或 state.json，legacy 要求受管 unit），拒绝第三方 sing-box 与半成品残留。
func ValidateAttachTarget(hi model.HostInfo) (string, error) {
	if !hi.IsRoot {
		return "", errors.New("远端当前用户不是 root，拒绝挂接（需要 root 权限读取受保护配置并管理远端守护）")
	}
	layout := strings.TrimSpace(hi.Raw["VPSLADDER_LAYOUT"])
	switch layout {
	case model.LayoutIsolated:
		if hi.Raw["VPSLADDER_UNIT_VALID"] != "yes" && hi.Raw["EXIST_VPSLADDER_STATE"] != "yes" {
			return "", errors.New("远端 vpsladder 独立布局不完整（vpsladder-sing-box.service 为空或缺少 state.json），拒绝挂接；请先重新部署该节点")
		}
		return model.LayoutIsolated, nil
	case model.LayoutLegacy:
		return model.LayoutLegacy, nil
	default:
		if hi.Raw["EXIST_CONFIG"] == "yes" || hi.Raw["EXIST_UNIT"] == "yes" || hi.SingBoxPath != "" {
			return "", errors.New("目标服务器仅存在非 vpsladder 管理的 sing-box（布局为 none），拒绝挂接以避免后续管理操作覆盖第三方服务")
		}
		return "", errors.New("目标服务器尚未由 vpsladder 部署（未检测到 vpsladder 配置或受管 systemd 单元），请改用「通过 SSH 部署」")
	}
}

type remoteInspectBundle struct {
	HostInfo       model.HostInfo
	Layout         string
	ConfigPath     string
	RemoteName     string
	Plan           model.Plan
	ShareCount     int
	ShareReadError string
}

// inspectRemoteForAttach 全程只读探测并解析远端受管节点配置（零远端写入、零服务重启）。
func inspectRemoteForAttach(c *sshx.Client, host string, h Hooks) (*remoteInspectBundle, error) {
	h.event("stage", 15, "只读探测远端环境")
	hi, err := probe.Detect(c)
	if err != nil {
		return nil, err
	}
	layout, err := ValidateAttachTarget(hi)
	if err != nil {
		return nil, err
	}

	h.event("stage", 35, "只读读取远端状态与主配置（布局：%s）", layout)
	st, hasState, stErr := apply.ReadRemoteState(c)
	if stErr != nil {
		return nil, stErr
	}
	explicitCfg := ""
	remoteName := ""
	if hasState {
		explicitCfg = strings.TrimSpace(st.Config)
		remoteName = strings.TrimSpace(st.Name)
	}
	cfgBytes, cfgPath, err := apply.ReadRemoteConfig(c, layout, explicitCfg)
	if err != nil {
		return nil, err
	}

	parsed, err := apply.ParseServerPlan(cfgBytes, layout, remoteName, host)
	if err != nil {
		return nil, err
	}
	p := parsed.Plan
	p.EnableBBR = strings.EqualFold(strings.TrimSpace(hi.Raw["CURRENT_BBR"]), "bbr")
	if remoteName == "" {
		remoteName = p.Name
	}
	p.Name = remoteName

	if p.UseHy2 {
		h.event("stage", 60, "只读读取 Hysteria2 证书指纹")
		if spki, certHex, pinErr := apply.FetchCertPinsFromPath(c, parsed.Hy2CertPath); pinErr == nil {
			p.Hy2.CertPinSHA256 = spki
			p.Hy2.CertSHA256 = certHex
		} else {
			h.event("info", 62, "读取远端 Hysteria2 证书指纹失败（将保持兼容模式）：%v", pinErr)
		}
	}

	shareCount := 0
	shareReadErr := ""
	if shareStore, rErr := apply.ReadRemoteShares(c, remoteName); rErr == nil {
		shareCount = len(shareStore.Shares)
	} else {
		shareReadErr = rErr.Error()
	}

	return &remoteInspectBundle{
		HostInfo:       hi,
		Layout:         layout,
		ConfigPath:     cfgPath,
		RemoteName:     remoteName,
		Plan:           p,
		ShareCount:     shareCount,
		ShareReadError: shareReadErr,
	}, nil
}

func (s *Service) classifyAttachConflict(localName, host string) (exists bool, existingSource, existingHost, conflictKind string) {
	old, err := s.Store.Load(localName)
	if err != nil {
		return false, "", "", ""
	}
	existingSource = old.EffectiveSource()
	existingHost = old.Connection.Host
	if old.IsImported() {
		return true, existingSource, existingHost, "import_upgrade"
	}
	if strings.EqualFold(strings.TrimSpace(old.Connection.Host), strings.TrimSpace(host)) {
		return true, existingSource, existingHost, "same_host_refresh"
	}
	return true, existingSource, existingHost, "diff_host_conflict"
}

// AttachPreview 连接远端并只读解析受管节点，返回预览摘要（不修改远端、不写本机档案）。
func (s *Service) AttachPreview(ctx context.Context, req AttachRequest, h Hooks) (*AttachPreview, error) {
	conn, err := req.Connection()
	if err != nil {
		return nil, err
	}
	timeout := 20 * time.Second
	if req.TimeoutSeconds > 0 {
		timeout = time.Duration(req.TimeoutSeconds) * time.Second
	}
	client, err := sshx.Dial(conn, sshx.Options{
		Timeout:         timeout,
		InsecureHostKey: req.InsecureHostKey,
		KnownHostsPath:  s.Store.KnownHostsPath(),
		OnHostKey:       h.HostKey,
	})
	if err != nil {
		return nil, err
	}
	defer client.Close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	b, err := inspectRemoteForAttach(client, conn.Host, h)
	if err != nil {
		return nil, err
	}
	localName := strings.TrimSpace(req.Name)
	if localName == "" {
		localName = b.RemoteName
	}
	if localName == "" {
		localName = conn.Host
	}
	exists, existSrc, existHost, conflictKind := s.classifyAttachConflict(localName, conn.Host)

	return &AttachPreview{
		Host:           conn.Host,
		Port:           conn.Port,
		User:           conn.User,
		RemoteName:     b.RemoteName,
		LocalName:      localName,
		Layout:         b.Layout,
		ConfigPath:     b.ConfigPath,
		OSName:         b.HostInfo.OSName,
		Arch:           b.HostInfo.Arch,
		UseReality:     b.Plan.UseReality,
		UseHy2:         b.Plan.UseHy2,
		RealityPort:    b.Plan.Reality.Port,
		RealitySNI:     b.Plan.Reality.SNI,
		Hy2Port:        b.Plan.Hy2.Port,
		Hy2Pinned:      b.Plan.Hy2.CertPinSHA256 != "",
		EnableBBR:      b.Plan.EnableBBR,
		ShareCount:     b.ShareCount,
		ShareReadError: b.ShareReadError,
		NameExists:     exists,
		ExistingSource: existSrc,
		ExistingHost:   existHost,
		ConflictKind:   conflictKind,
	}, nil
}

// Attach 只读读取远端已受管节点并在本机建立 source=ssh（Attached=true）档案与客户端产物。
// 全程不修改远端任何配置、服务、防火墙或分享状态。
func (s *Service) Attach(ctx context.Context, req AttachRequest, h Hooks) (*Result, error) {
	conn, err := req.Connection()
	if err != nil {
		return nil, err
	}
	timeout := 20 * time.Second
	if req.TimeoutSeconds > 0 {
		timeout = time.Duration(req.TimeoutSeconds) * time.Second
	}
	h.event("stage", 5, "连接 %s:%d（只读挂接）", conn.Host, conn.Port)
	client, err := sshx.Dial(conn, sshx.Options{
		Timeout:         timeout,
		InsecureHostKey: req.InsecureHostKey,
		KnownHostsPath:  s.Store.KnownHostsPath(),
		OnHostKey:       h.HostKey,
	})
	if err != nil {
		return nil, err
	}
	defer client.Close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	b, err := inspectRemoteForAttach(client, conn.Host, h)
	if err != nil {
		return nil, err
	}

	localName := strings.TrimSpace(req.Name)
	if localName == "" {
		localName = b.RemoteName
	}
	if localName == "" {
		localName = conn.Host
	}
	conn.Name = localName

	exists, existSrc, existHost, conflictKind := s.classifyAttachConflict(localName, conn.Host)
	if exists && !req.Overwrite {
		return nil, &DuplicateNameError{
			Name:           localName,
			ExistingHost:   existHost,
			ExistingSource: existSrc,
			SuggestedName:  s.suggestUniqueName(localName),
		}
	}
	// 小项 #6: 覆盖同主机同名的“直接部署”SSH 档案时保留其原有的 Attached=false 标记
	attached := true
	if exists && conflictKind == "same_host_refresh" {
		if old, oErr := s.Store.Load(localName); oErr == nil && !old.IsImported() && !old.Attached {
			attached = false
		}
	}

	return s.saveAttachedProfile(conn, b, attached, h)
}

// RefreshAttach 使用本机已保存的 SSH 凭据重新只读读取远端主配置，刷新本地 Plan 与客户端产物（§5）。
// 支持所有 source=ssh 节点（包括挂接机与原始部署机），以便多设备之间同步主凭据轮换或重部署变更。
func (s *Service) RefreshAttach(ctx context.Context, name string, h Hooks) (*Result, error) {
	prof, err := s.Store.Load(name)
	if err != nil {
		return nil, err
	}
	if prof.IsImported() {
		return nil, errors.New("导入节点没有 SSH 凭据，不支持刷新挂接")
	}
	if strings.TrimSpace(prof.Connection.User) != "" && strings.TrimSpace(prof.Connection.User) != "root" {
		return nil, fmt.Errorf("刷新挂接需要 root SSH 用户（当前档案为 %q）", prof.Connection.User)
	}
	h.event("stage", 5, "连接 %s:%d（刷新远端配置）", prof.Connection.Host, prof.Connection.Port)
	client, err := sshx.Dial(prof.Connection, sshx.Options{
		Timeout:        20 * time.Second,
		KnownHostsPath: s.Store.KnownHostsPath(),
		OnHostKey:      h.HostKey,
	})
	if err != nil {
		return nil, err
	}
	defer client.Close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	b, err := inspectRemoteForAttach(client, prof.Connection.Host, h)
	if err != nil {
		return nil, err
	}
	return s.saveAttachedProfile(prof.Connection, b, prof.Attached, h)
}

// Detach 断开挂接：仅删除本机挂接档案（绝不连接或影响远端服务器，§4）。
func (s *Service) Detach(name string) error {
	prof, err := s.Store.Load(name)
	if err != nil {
		return err
	}
	if prof.IsImported() {
		return errors.New("该节点是分享链接导入节点，请使用「删除本地节点」")
	}
	if !prof.Attached {
		return errors.New("该节点为本机直接部署的 SSH 节点，不能直接断开，请使用「卸载」或先确认远端不再需要")
	}
	return s.Store.Delete(name)
}

func (s *Service) saveAttachedProfile(conn model.Connection, b *remoteInspectBundle, attached bool, h Hooks) (*Result, error) {
	h.event("stage", 80, "生成本地客户端配置与二维码")
	dir := s.Store.ProfileDir(conn.Name)
	report.CleanArtifacts(dir)
	files, uris, err := report.Write(dir, b.Plan)
	if err != nil {
		return nil, fmt.Errorf("生成本地产物失败：%w", err)
	}
	if qrFiles, err := qr.WriteFiles(dir, qr.Split(uris)); err == nil {
		for label, p := range qrFiles {
			files["qr-"+label] = p
		}
	}

	now := time.Now()
	prof := model.Profile{
		Source:     model.SourceSSH,
		Attached:   attached,
		Connection: conn,
		Plan:       b.Plan,
		HostInfo:   b.HostInfo,
		CreatedAt:  now,
		UpdatedAt:  now,
		Files:      files,
		URIs:       uris,
	}
	if old, err := s.Store.Load(conn.Name); err == nil && !old.CreatedAt.IsZero() {
		prof.CreatedAt = old.CreatedAt
	}
	if err := s.Store.Save(prof); err != nil {
		return nil, fmt.Errorf("保存本地档案失败：%w", err)
	}
	h.event("result", 100, "挂接完成（未修改远端任何配置）")
	return &Result{
		Profile: prof,
		Dir:     dir,
		Files:   files,
		URIs:    uris,
	}, nil
}

// IsSameHostManagedProfile 判断旧档案是否为“非导入的同主机 SSH 档案”（N1）。
// 导入节点（source=link）不持有服务端私钥，绝不参与凭据复用，也不触发 PLAN_DRIFT 拦截。
func IsSameHostManagedProfile(old *model.Profile, host string) bool {
	if old == nil || old.IsImported() {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(old.Connection.Host), strings.TrimSpace(host))
}

// ShouldCheckDeployDrift 判断本次 Deploy 是否应执行远端主配置漂移校验（F1）：
// - 本地存在同主机旧档案（hasSameHostOld=true）且未显式 Force 覆盖；
// - 且远端当前确实处于 vpsladder 受管布局（isolated/legacy），避免对已重装清空的空白 VPS 误拦。
func ShouldCheckDeployDrift(hi model.HostInfo, hasSameHostOld, force bool) bool {
	if !hasSameHostOld || force {
		return false
	}
	lay := strings.TrimSpace(hi.Raw["VPSLADDER_LAYOUT"])
	return lay == model.LayoutIsolated || lay == model.LayoutLegacy
}

// CompareLocalProfileWithRemote 对比本地档案与远端实际配置/布局，返回可读的 PlanDriftError（纯逻辑，便于单测验证 F2）。
func CompareLocalProfileWithRemote(local model.Plan, remoteLayout string, remote model.Plan) error {
	if strings.TrimSpace(local.Layout) == "" && remoteLayout == model.LayoutLegacy {
		return &PlanDriftError{Reason: "本地档案为旧版格式且缺少布局标记（远端为旧版 legacy 布局）"}
	}
	if ok, reason := apply.PlansMatch(local, remote); !ok {
		return &PlanDriftError{Reason: reason}
	}
	return nil
}

// EnsureRemoteMatchesProfile 在管理写操作与重部署前校验远端主配置是否与本地 Profile.Plan 一致（§5 / F1 / F2）。
func EnsureRemoteMatchesProfile(c *sshx.Client, prof model.Profile) error {
	st, hasState, err := apply.ReadRemoteState(c)
	if err != nil {
		return err
	}
	explicitCfg := ""
	remoteName := prof.Plan.Name
	layout := ""
	if hasState {
		if st.Layout == model.LayoutIsolated || st.Layout == model.LayoutLegacy {
			layout = st.Layout
		}
		explicitCfg = strings.TrimSpace(st.Config)
		// N3: 若旧版 state.json 无 layout 字段但记录了 config 路径，直接据此推断布局
		if layout == "" {
			switch explicitCfg {
			case "/etc/vpsladder/config.json":
				layout = model.LayoutIsolated
			case "/etc/sing-box/config.json":
				layout = model.LayoutLegacy
			}
		}
		if strings.TrimSpace(st.Name) != "" {
			remoteName = strings.TrimSpace(st.Name)
		}
	}
	// F2: 本地/远端 state.json 均未提供明确 layout 时，只读探测远端实际存在的配置文件布局，避免把旧版 legacy 档案误当 isolated
	if layout == "" {
		if detected, dErr := apply.DetectRemoteConfigLayout(c); dErr == nil && (detected == model.LayoutIsolated || detected == model.LayoutLegacy) {
			layout = detected
		}
	}
	if layout == "" {
		layout = prof.Plan.EffectiveLayout()
	}

	cfgBytes, _, err := apply.ReadRemoteConfig(c, layout, explicitCfg)
	if err != nil {
		if strings.TrimSpace(prof.Plan.Layout) == "" {
			return &PlanDriftError{Reason: "本地档案缺少布局信息且无法按默认路径读取远端配置"}
		}
		return err
	}
	parsed, err := apply.ParseServerPlan(cfgBytes, layout, remoteName, prof.Connection.Host)
	if err != nil {
		return fmt.Errorf("解析远端当前配置失败：%w", err)
	}
	remotePlan := parsed.Plan
	if remotePlan.UseHy2 && strings.TrimSpace(prof.Plan.Hy2.CertPinSHA256) != "" {
		if spki, certHex, pinErr := apply.FetchCertPinsFromPath(c, parsed.Hy2CertPath); pinErr == nil {
			remotePlan.Hy2.CertPinSHA256 = spki
			remotePlan.Hy2.CertSHA256 = certHex
		}
	}
	return CompareLocalProfileWithRemote(prof.Plan, layout, remotePlan)
}
