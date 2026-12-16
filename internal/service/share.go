package service

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"vpsladder/internal/model"
	"vpsladder/internal/qr"
	"vpsladder/internal/report"
	"vpsladder/internal/share"
)

// ShareBundle 是导出给用户复制的节点分享信息（通用链接 + 本软件专用链接）。
type ShareBundle struct {
	Name       string   `json:"name"`
	Source     string   `json:"source"`
	General    []string `json:"general"`
	AppLink    string   `json:"appLink"`
	HasReality bool     `json:"hasReality"`
	HasHy2     bool     `json:"hasHy2"`
	Hy2Pinned  bool     `json:"hy2Pinned"`
}

// ImportPreview 是导入链接前的安全预览信息（不含敏感凭据）。
type ImportPreview struct {
	Kind           string `json:"kind"` // "app" | "vless"
	Name           string `json:"name"`
	Host           string `json:"host"`
	UseReality     bool   `json:"useReality"`
	UseHy2         bool   `json:"useHy2"`
	RealityPort    int    `json:"realityPort,omitempty"`
	RealitySNI     string `json:"realitySNI,omitempty"`
	Hy2Port        int    `json:"hy2Port,omitempty"`
	Hy2Pinned      bool   `json:"hy2Pinned"`
	NameExists     bool   `json:"nameExists"`
	ExistingSource string `json:"existingSource,omitempty"` // "ssh" | "link"
	SuggestedName  string `json:"suggestedName,omitempty"`
}

// ImportRequest 是从分享链接导入本地节点的请求参数。
type ImportRequest struct {
	Link      string `json:"link"`
	Name      string `json:"name"`
	Overwrite bool   `json:"overwrite"`
}

// DuplicateNameError 表示本地已存在同名节点，需要改名或显式确认覆盖。
type DuplicateNameError struct {
	Name           string
	ExistingHost   string
	ExistingSource string
	SuggestedName  string
}

func (e *DuplicateNameError) Error() string {
	return fmt.Sprintf("本地已存在同名节点 %q（原地址 %s），建议改名为 %q 或显式确认覆盖", e.Name, e.ExistingHost, e.SuggestedName)
}

// IsDuplicateName 判断错误是否为本地同名冲突。
func IsDuplicateName(err error) bool {
	var target *DuplicateNameError
	return errors.As(err, &target)
}

// ShareLinks 生成指定节点的通用链接（vless/hysteria2）与本软件专用链接（vpsladder://）。
// protocols 为空时包含该节点启用的全部协议。
func (s *Service) ShareLinks(name string, protocols []string) (*ShareBundle, error) {
	prof, err := s.Store.Load(name)
	if err != nil {
		return nil, err
	}
	filtered, err := share.FilterPlan(prof.Plan, protocols)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(filtered.Name) == "" {
		filtered.Name = prof.Connection.Name
	}
	if strings.TrimSpace(filtered.Host) == "" {
		filtered.Host = prof.Connection.Host
	}
	appLink, err := share.EncodeAppLink(filtered)
	if err != nil {
		return nil, err
	}
	return &ShareBundle{
		Name:       prof.Connection.Name,
		Source:     prof.EffectiveSource(),
		General:    report.URIs(filtered),
		AppLink:    appLink,
		HasReality: filtered.UseReality,
		HasHy2:     filtered.UseHy2,
		Hy2Pinned:  filtered.UseHy2 && filtered.Hy2.CertPinSHA256 != "",
	}, nil
}

// PreviewShareLink 解析一条分享链接并返回前端/CLI 预览（不落盘、不连网）。
func (s *Service) PreviewShareLink(raw string) (*ImportPreview, error) {
	parsed, err := share.Decode(raw)
	if err != nil {
		return nil, err
	}
	p := parsed.Plan
	name := strings.TrimSpace(p.Name)
	if name == "" {
		name = p.Host
	}
	exists := false
	existingSource := ""
	suggested := ""
	if old, err := s.Store.Load(name); err == nil {
		exists = true
		existingSource = old.EffectiveSource()
		suggested = s.suggestUniqueName(name)
	}
	return &ImportPreview{
		Kind:           parsed.Kind,
		Name:           name,
		Host:           p.Host,
		UseReality:     p.UseReality,
		UseHy2:         p.UseHy2,
		RealityPort:    p.Reality.Port,
		RealitySNI:     p.Reality.SNI,
		Hy2Port:        p.Hy2.Port,
		Hy2Pinned:      p.UseHy2 && p.Hy2.CertPinSHA256 != "",
		NameExists:     exists,
		ExistingSource: existingSource,
		SuggestedName:  suggested,
	}, nil
}

// ImportShareLink 解析分享链接并保存为纯本地节点档案（Source="link"，绝不写入 SSH 凭据）。
func (s *Service) ImportShareLink(req ImportRequest) (*Result, error) {
	parsed, err := share.Decode(req.Link)
	if err != nil {
		return nil, err
	}
	p := parsed.Plan
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = strings.TrimSpace(p.Name)
	}
	if name == "" {
		name = p.Host
	}
	if utf8.RuneCountInString(name) > 128 || strings.ContainsAny(name, "\r\n\x00") {
		return nil, errors.New("节点名称不合法（不得超过 128 个字符或包含控制字符）")
	}

	if old, err := s.Store.Load(name); err == nil && !req.Overwrite {
		return nil, &DuplicateNameError{
			Name:           name,
			ExistingHost:   old.Connection.Host,
			ExistingSource: old.EffectiveSource(),
			SuggestedName:  s.suggestUniqueName(name),
		}
	}

	p.Name = name
	p.Reality.PrivateKey = "" // 双重保险：导入节点永不持有服务端私钥

	dir := s.Store.ProfileDir(name)
	report.CleanArtifacts(dir)
	files, uris, err := report.Write(dir, p)
	if err != nil {
		return nil, fmt.Errorf("生成本地客户端配置失败：%w", err)
	}
	if qrFiles, err := qr.WriteFiles(dir, qr.Split(uris)); err == nil {
		for label, path := range qrFiles {
			files["qr-"+label] = path
		}
	}

	now := time.Now()
	prof := model.Profile{
		Source: model.SourceLink,
		Connection: model.Connection{
			Name: name,
			Host: p.Host,
		},
		Plan:      p,
		CreatedAt: now,
		UpdatedAt: now,
		Files:     files,
		URIs:      uris,
	}
	if old, err := s.Store.Load(name); err == nil && !old.CreatedAt.IsZero() {
		prof.CreatedAt = old.CreatedAt
	}
	if err := s.Store.Save(prof); err != nil {
		return nil, fmt.Errorf("保存本地导入档案失败：%w", err)
	}
	return &Result{
		Profile: prof,
		Dir:     dir,
		Files:   files,
		URIs:    uris,
	}, nil
}

func (s *Service) suggestUniqueName(base string) string {
	for i := 2; i < 1000; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !s.Store.Exists(cand) {
			return cand
		}
	}
	return fmt.Sprintf("%s-%d", base, time.Now().Unix()%10000)
}
