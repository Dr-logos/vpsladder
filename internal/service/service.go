// Package service 是 CLI 与 GUI 共用的编排层：连接、探测、规划、部署、产物、验证。
package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"vpsladder/internal/apply"
	"vpsladder/internal/model"
	"vpsladder/internal/plan"
	"vpsladder/internal/probe"
	"vpsladder/internal/qr"
	"vpsladder/internal/report"
	"vpsladder/internal/sshx"
	"vpsladder/internal/store"
	"vpsladder/internal/verify"
)

// Request 是一次部署请求，字段与命令行参数一一对应。
type Request struct {
	Host            string   `json:"host"`
	Name            string   `json:"name"`
	Port            int      `json:"port"`
	User            string   `json:"user"`
	Secret          string   `json:"secret"`
	KeyFile         string   `json:"keyFile"`
	Passphrase      string   `json:"passphrase"`
	Protocols       []string `json:"protocols"`
	RealityPort     int      `json:"realityPort"`
	Hy2Port         int      `json:"hy2Port"`
	SNI             string   `json:"sni"`
	NoBBR           bool     `json:"noBBR"`
	InsecureHostKey bool     `json:"insecureHostKey"`
	Overwrite       bool     `json:"overwrite"`
	Force           bool     `json:"force"`  // 显式跳过多设备配置漂移拦截（F1，仅用户二次确认强制覆盖远端时使用）
	Rotate          bool     `json:"rotate"` // 重新生成凭据，旧客户端配置失效
	TimeoutSeconds  int      `json:"timeoutSeconds"`
}

// Event 是部署过程中的进度事件。
type Event struct {
	Kind    string `json:"kind"` // stage / log / error / info
	Percent int    `json:"percent"`
	Message string `json:"message"`
}

// Hooks 是编排层向外回报的钩子。
type Hooks struct {
	Event   func(Event)
	HostKey func(host, fingerprint string, isNew bool)
}

func (h Hooks) event(kind string, pct int, format string, a ...any) {
	if h.Event == nil {
		return
	}
	h.Event(Event{Kind: kind, Percent: pct, Message: fmt.Sprintf(format, a...)})
}

// Result 是部署结果。
type Result struct {
	Profile  model.Profile     `json:"profile"`
	Dir      string            `json:"dir"`
	Files    map[string]string `json:"files"`
	URIs     []string          `json:"uris"`
	Verify   map[string]string `json:"verify"`
	Warnings []string          `json:"warnings"`
}

// NeedConfirmError 表示远端已有服务/配置，需要用户确认风险摘要后才会继续部署。
type NeedConfirmError struct {
	Host string
	Risk RemoteRisk
}

func (e *NeedConfirmError) Error() string {
	if e.Risk.Title != "" {
		return e.Risk.FormatSummary()
	}
	return "远端已存在 sing-box 配置，覆盖前需要确认（会先备份）"
}

// Service 持有本地档案库。
type Service struct {
	Store *store.Store
}

// New 构造 Service。
func New(root string) (*Service, error) {
	st, err := store.New(root)
	if err != nil {
		return nil, err
	}
	return &Service{Store: st}, nil
}

// Connection 把请求解析成 SSH 连接参数（密码/私钥自动识别）。
func (r Request) Connection() (model.Connection, error) {
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return model.Connection{}, fmt.Errorf("VPS 地址不能为空")
	}
	port := r.Port
	if port == 0 {
		port = 22
	}
	if port < 1 || port > 65535 {
		return model.Connection{}, fmt.Errorf("SSH 端口必须在 1-65535 之间")
	}
	user := strings.TrimSpace(r.User)
	if user == "" {
		user = "root"
	}
	name := strings.TrimSpace(r.Name)
	if name == "" {
		name = host
	}

	c := model.Connection{
		Name:       name,
		Host:       host,
		Port:       port,
		User:       user,
		Auth:       model.AuthPassword,
		Passphrase: r.Passphrase,
	}

	if keyFile := strings.TrimSpace(r.KeyFile); keyFile != "" {
		if _, err := os.Stat(keyFile); err != nil {
			return c, fmt.Errorf("私钥文件不存在：%s", keyFile)
		}
		c.Auth = model.AuthKey
		c.KeyPath = keyFile
		return c, nil
	}

	secret := strings.TrimSpace(r.Secret)
	if secret == "" {
		secret = strings.TrimSpace(os.Getenv("VPSLADDER_SECRET"))
	}
	switch {
	case secret == "":
		return c, fmt.Errorf("需要 root 密码或 SSH 私钥")
	case strings.Contains(secret, "PRIVATE KEY"):
		c.Auth = model.AuthKey
		c.KeyInline = secret
	case looksLikeFile(secret):
		c.Auth = model.AuthKey
		c.KeyPath = secret
	default:
		c.Password = secret
	}
	return c, nil
}

func looksLikeFile(s string) bool {
	if strings.ContainsAny(s, "\n\r") || len(s) > 512 {
		return false
	}
	fi, err := os.Stat(s)
	return err == nil && !fi.IsDir()
}

// Preview 只做本地渲染，不连接服务器。
type Preview struct {
	Plan          model.Plan `json:"plan"`
	Description   string     `json:"description"`
	ServerConfig  string     `json:"serverConfig"`
	Bootstrap     string     `json:"bootstrap"`
	Apply         string     `json:"apply"`
	Mihomo        string     `json:"mihomo"`
	SingBoxClient string     `json:"singBoxClient"`
	URIs          []string   `json:"uris"`
}

// Preview 生成预演内容。
func (s *Service) Preview(req Request) (*Preview, error) {
	conn, err := req.Connection()
	if err != nil {
		return nil, err
	}
	p, err := plan.Build(conn.Name, conn.Host, model.HostInfo{}, conn.Port, plan.Options{
		Protocols:   req.Protocols,
		RealityPort: req.RealityPort,
		Hy2Port:     req.Hy2Port,
		SNI:         req.SNI,
		NoBBR:       req.NoBBR,
	})
	if err != nil {
		return nil, err
	}
	cfg, err := apply.SingBoxConfig(p)
	if err != nil {
		return nil, err
	}
	client, err := report.SingBoxClient(p)
	if err != nil {
		return nil, err
	}
	return &Preview{
		Plan:          p,
		Description:   apply.Describe(p),
		ServerConfig:  string(cfg),
		Bootstrap:     apply.RenderBootstrap(p),
		Apply:         apply.RenderApply(p),
		Mihomo:        report.Mihomo(p),
		SingBoxClient: string(client),
		URIs:          report.URIs(p),
	}, nil
}

// Inspect 只连接并读取环境事实，不修改远端任何文件。用于接手已有服务的机器。
func (s *Service) Inspect(ctx context.Context, req Request, h Hooks) (model.HostInfo, error) {
	conn, err := req.Connection()
	if err != nil {
		return model.HostInfo{}, err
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
		return model.HostInfo{}, err
	}
	defer client.Close()
	if err := ctx.Err(); err != nil {
		return model.HostInfo{}, err
	}
	h.event("stage", 10, "已连接，开始只读探测")
	return probe.Detect(client)
}

// Deploy 执行完整部署。
func (s *Service) Deploy(ctx context.Context, req Request, h Hooks) (*Result, error) {
	conn, err := req.Connection()
	if err != nil {
		return nil, err
	}
	h.event("stage", 2, "连接 %s:%d", conn.Host, conn.Port)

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
	h.event("stage", 6, "SSH 已连接")

	h.event("stage", 10, "探测远端环境")
	hi, err := probe.Detect(client)
	if err != nil {
		return nil, err
	}
	h.event("info", 16, "%s %s | 内存 %dMB | 443占用 TCP=%v UDP=%v",
		hi.OSName, hi.Arch, hi.MemMB, hi.TCP443Busy, hi.UDP443Busy)

	layout := ChooseRemoteLayout(hi)

	// 已有同名节点且同一服务器地址时：
	// - 普通重部署：复用全部凭据与端口；
	// - 轮换主凭据（V12）：保留 REALITY X25519 密钥对/ShortID/SNI 与端口，仅生成新的主 REALITY UUID 与主 Hysteria2 密码，
	//   从而作废所有旧版主凭据链接的同时，保证已发出的受控分享链接（含 REALITY 与 HY2）继续可用无需重发。
	var prev *model.Plan
	var prevAttached bool
	if old, err := s.Get(conn.Name); err == nil && !old.IsImported() {
		if IsSameHostManagedProfile(&old, conn.Host) {
			// F1/N1: 仅对非导入的同主机 SSH 档案执行漂移校验；导入节点不持有服务端私钥，不参与凭据复用与漂移拦截。
			if ShouldCheckDeployDrift(hi, true, req.Force) {
				if err := EnsureRemoteMatchesProfile(client, old); err != nil {
					return nil, err
				}
			}
			prev = &old.Plan
			prevAttached = old.Attached
		}
	}
	previewPlan, err := plan.Build(conn.Name, conn.Host, hi, conn.Port, plan.Options{
		Protocols:      req.Protocols,
		RealityPort:    req.RealityPort,
		Hy2Port:        req.Hy2Port,
		SNI:            strings.TrimSpace(req.SNI),
		NoBBR:          req.NoBBR,
		Layout:         layout,
		Previous:       prev,
		RotateMainOnly: req.Rotate && prev != nil,
	})
	if err != nil {
		return nil, err
	}
	if risk, need := AnalyzeRemoteRisk(hi, previewPlan); need && !req.Overwrite {
		return nil, &NeedConfirmError{Host: conn.Host, Risk: risk}
	}

	useReality, _, err := plan.Normalize(req.Protocols)
	if err != nil {
		return nil, err
	}
	sni := strings.TrimSpace(req.SNI)
	if sni == "" && useReality {
		h.event("stage", 20, "实测 REALITY 伪装目标")
		target, detail, err := probe.VerifyTargets(client, nil)
		if err != nil {
			sni = "gateway.icloud.com"
			h.event("info", 22, "候选目标都不可用，回退 %s：%v", sni, err)
		} else {
			sni = target
			h.event("info", 22, "伪装目标 %s（%s）", target, detail)
		}
	}

	if old, err := s.Get(conn.Name); err == nil {
		switch {
		case old.IsImported():
			h.event("info", 24, "本地同名导入节点将替换为全新 SSH 部署档案")
		case req.Rotate && prev != nil:
			h.event("info", 24, "轮换主节点凭据（更换主 REALITY UUID 与 Hysteria2 密码，保留 REALITY 密钥对与受控分享链接继续可用）")
		case !req.Rotate && prev != nil:
			h.event("info", 24, "复用已有节点凭据（客户端配置保持不变）")
		case !req.Rotate:
			h.event("info", 24, "本地同名节点服务器地址已变更（%s → %s），将生成全新凭据与端口", old.Connection.Host, conn.Host)
		}
	}
	p, err := plan.Build(conn.Name, conn.Host, hi, conn.Port, plan.Options{
		Protocols:      req.Protocols,
		RealityPort:    req.RealityPort,
		Hy2Port:        req.Hy2Port,
		SNI:            sni,
		NoBBR:          req.NoBBR,
		Layout:         layout,
		Previous:       prev,
		RotateMainOnly: req.Rotate && prev != nil,
	})
	if err != nil {
		return nil, err
	}
	h.event("stage", 24, "方案：%s（布局：%s）", apply.Describe(p), p.EffectiveLayout())

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// B1/V3: 重部署或轮换主凭据前读取远端已有受控分享；读失败/文件损坏时必须中止，绝不静默丢弃分享。
	shareStore, rErr := apply.ReadRemoteShares(client, conn.Name)
	if rErr != nil {
		return nil, fmt.Errorf("读取远端受控分享配置失败，已中止部署以避免冲掉已有分享（请先检查 /etc/vpsladder/shares.json）：%w", rErr)
	}
	existingShares := shareStore.Shares
	if len(existingShares) > 0 {
		// V4: 阻止协议缩减或主端口与已有受控分享冲突
		if err := ValidatePlanAgainstShares(p, existingShares); err != nil {
			return nil, err
		}
		h.event("info", 26, "保留远端已有 %d 条受控分享配置", len(existingShares))
	}

	applyHooks := apply.Hooks{
		Line: func(l string) { h.event("log", -1, "%s", l) },
		Stage: func(stage string, pct int, msg string) {
			kind := "stage"
			if stage == "error" {
				kind = "error"
			}
			h.event(kind, pct, "%s", msg)
		},
	}
	if err := apply.DeployWithShares(client, p, hi, existingShares, applyHooks); err != nil {
		return nil, err
	}
	// V1: 若存在受控分享，部署完成后同步守护脚本、开机前 oneshot 服务与按需 timer
	if len(existingShares) > 0 {
		if _, _, _, gErr := apply.EnsureAndRunShareGuard(client, true, NeedsGuardTimer(existingShares)); gErr != nil {
			h.event("info", 92, "同步远端受控分享守护状态失败（可在分享管理页刷新重试）：%v", gErr)
		}
	}
	// 部署完成后经已验指纹的 SSH 通道读取 Hysteria2 证书指纹，用于客户端证书固定（SEC-02）
	if p.UseHy2 {
		if spki, certHex, err := apply.FetchHy2CertPins(client); err == nil {
			p.Hy2.CertPinSHA256 = spki
			p.Hy2.CertSHA256 = certHex
			h.event("info", 94, "已获取 Hysteria2 证书指纹并启用证书固定")
		} else {
			h.event("info", 94, "读取远端 Hysteria2 证书指纹失败（将回退兼容模式）：%v", err)
		}
	}

	dir := s.Store.ProfileDir(conn.Name)
	report.CleanArtifacts(dir)
	files, uris, err := report.Write(dir, p)
	if err != nil {
		return nil, fmt.Errorf("生成本地产物失败：%w", err)
	}
	// 顺手出二维码，手机直接扫
	if qrFiles, err := qr.WriteFiles(dir, qr.Split(uris)); err == nil {
		for label, path := range qrFiles {
			files["qr-"+label] = path
		}
	} else {
		h.event("info", 95, "二维码生成失败：%v", err)
	}

	res := &Result{Profile: model.Profile{}, Dir: dir, Files: files, URIs: uris}
	h.event("stage", 96, "远端复查")
	if vres, err := verify.Remote(client, p); err != nil {
		res.Warnings = append(res.Warnings, err.Error())
	} else {
		res.Verify = vres
	}
	if p.UseReality {
		if err := verify.Reality(conn.Host, p.Reality.SNI, p.Reality.Port, 12*time.Second); err != nil {
			res.Warnings = append(res.Warnings, "REALITY 握手自测未通过："+err.Error())
		} else {
			h.event("info", 98, "REALITY 握手成功")
		}
	}

	now := time.Now()
	prof := model.Profile{
		Source:     model.SourceSSH,
		Attached:   prevAttached,
		Connection: conn,
		Plan:       p,
		HostInfo:   hi,
		CreatedAt:  now,
		UpdatedAt:  now,
		Files:      files,
		URIs:       uris,
		Verify:     res.Verify,
	}
	if old, err := s.Store.Load(conn.Name); err == nil && !old.CreatedAt.IsZero() {
		prof.CreatedAt = old.CreatedAt
	}
	if err := s.Store.Save(prof); err != nil {
		return nil, fmt.Errorf("保存档案失败：%w", err)
	}
	res.Profile = prof
	h.event("stage", 100, "部署完成")
	return res, nil
}

// List 列出全部档案。
func (s *Service) List() ([]model.Profile, error) { return s.Store.List() }

// Get 读取单个档案。
func (s *Service) Get(name string) (model.Profile, error) { return s.Store.Load(name) }

// ProfileDir 返回档案目录。
func (s *Service) ProfileDir(name string) string { return s.Store.ProfileDir(name) }

// KnownHostsPath 返回指纹库路径。
func (s *Service) KnownHostsPath() string { return s.Store.KnownHostsPath() }

// Verify 复查远端服务并做一次 REALITY 握手。
func (s *Service) Verify(ctx context.Context, name string, h Hooks) (map[string]string, error) {
	p, err := s.Store.Load(name)
	if err != nil {
		return nil, err
	}
	if p.IsImported() {
		return nil, errors.New("该节点是从分享链接导入的，没有 SSH 凭据，无法验证远端服务")
	}
	client, err := sshx.Dial(p.Connection, sshx.Options{
		Timeout:        20 * time.Second,
		KnownHostsPath: s.Store.KnownHostsPath(),
	})
	if err != nil {
		return nil, err
	}
	defer client.Close()

	res, err := verify.Remote(client, p.Plan)
	if err != nil {
		return res, err
	}
	if p.Plan.UseReality {
		if err := verify.Reality(p.Connection.Host, p.Plan.Reality.SNI, p.Plan.Reality.Port, 12*time.Second); err != nil {
			return res, err
		}
		h.event("info", 100, "REALITY 握手成功")
	}
	if p.Plan.UseHy2 && p.Plan.Hy2.CertPinSHA256 == "" {
		if spki, certHex, err := apply.FetchHy2CertPins(client); err == nil {
			p.Plan.Hy2.CertPinSHA256 = spki
			p.Plan.Hy2.CertSHA256 = certHex
			if files, uris, err := report.Write(s.Store.ProfileDir(p.Connection.Name), p.Plan); err == nil {
				p.Files = files
				p.URIs = uris
			}
			h.event("info", 99, "已为旧节点自动补齐 Hysteria2 证书固定指纹")
		}
	}
	p.Verify = res
	p.UpdatedAt = time.Now()
	_ = s.Store.Save(p)
	return res, nil
}

// Uninstall 卸载远端服务。
func (s *Service) Uninstall(ctx context.Context, name string, purge bool, h Hooks) error {
	p, err := s.Store.Load(name)
	if err != nil {
		return err
	}
	if p.IsImported() {
		return errors.New("该节点是从分享链接导入的，没有 SSH 凭据，无法卸载远端服务（请改用删除本地节点）")
	}
	client, err := sshx.Dial(p.Connection, sshx.Options{
		Timeout:        20 * time.Second,
		KnownHostsPath: s.Store.KnownHostsPath(),
	})
	if err != nil {
		return err
	}
	defer client.Close()
	err = apply.Uninstall(client, purge, apply.Hooks{
		Line: func(l string) { h.event("log", -1, "%s", l) },
		Stage: func(stage string, pct int, msg string) {
			kind := "stage"
			if stage == "error" {
				kind = "error"
			}
			h.event(kind, pct, "%s", msg)
		},
	})
	if err != nil {
		return err
	}
	return s.Store.Delete(name)
}

// Export 重新导出客户端产物；仅当写入本工具管理的默认档案目录时清理旧协议残留，自定义 outDir 不删除其它文件（H3）。
func (s *Service) Export(name, outDir string) (map[string]string, []string, error) {
	p, err := s.Store.Load(name)
	if err != nil {
		return nil, nil, err
	}
	if outDir == "" {
		outDir = s.Store.ProfileDir(p.Connection.Name)
		report.CleanArtifacts(outDir)
	}
	files, uris, err := report.Write(outDir, p.Plan)
	if err != nil {
		return nil, nil, err
	}
	if qrFiles, err := qr.WriteFiles(outDir, qr.Split(uris)); err == nil {
		for label, path := range qrFiles {
			files["qr-"+label] = path
		}
	}
	p.Files = files
	p.URIs = uris
	_ = s.Store.Save(p)
	return files, uris, nil
}

// RemoveLocal 只删本地档案。
func (s *Service) RemoveLocal(name string) error { return s.Store.Delete(name) }

// IsNeedConfirm 判断错误是否为需要覆盖确认。
func IsNeedConfirm(err error) bool {
	var target *NeedConfirmError
	return errors.As(err, &target)
}
