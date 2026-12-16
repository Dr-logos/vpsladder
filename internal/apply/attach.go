package apply

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"vpsladder/internal/creds"
	"vpsladder/internal/model"
	"vpsladder/internal/sshx"
)

const RemoteStatePath = "/etc/vpsladder/state.json"

// RemoteState 是远端 /etc/vpsladder/state.json 的只读结构。
type RemoteState struct {
	Name     string `json:"name"`
	Layout   string `json:"layout"`
	Unit     string `json:"unit"`
	Config   string `json:"config"`
	TookOver bool   `json:"took_over"`
	Ports    string `json:"ports"`
	Updated  int64  `json:"updated"`
	SingBox  string `json:"singbox"`
}

// ParsedServerConfig 保存从远端 sing-box config.json 逆向解析出的主节点计划与证书路径。
type ParsedServerConfig struct {
	Plan        model.Plan
	Hy2CertPath string
}

// ReadRemoteState 只读读取远端 /etc/vpsladder/state.json；文件不存在时返回 exists=false, err=nil。
func ReadRemoteState(c *sshx.Client) (RemoteState, bool, error) {
	out, err := c.Run("if [ -f "+RemoteStatePath+" ]; then cat "+RemoteStatePath+"; fi", 20*time.Second, nil)
	if err != nil {
		return RemoteState{}, false, fmt.Errorf("读取远端 state.json 失败：%w", err)
	}
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return RemoteState{}, false, nil
	}
	var st RemoteState
	if err := json.Unmarshal([]byte(trimmed), &st); err != nil {
		return RemoteState{}, true, fmt.Errorf("解析远端 state.json 失败：%w", err)
	}
	return st, true, nil
}

// DetectRemoteConfigLayout 只读探测远端实际生效的布局（N3 + P1：优先结合非空有效受管 systemd 单元而非 0 字节残留文件）。
func DetectRemoteConfigLayout(c *sshx.Client) (string, error) {
	script := `if [ -s /etc/systemd/system/vpsladder-sing-box.service ] && grep -q '^ExecStart=' /etc/systemd/system/vpsladder-sing-box.service 2>/dev/null; then
  echo isolated
elif [ -s /etc/systemd/system/sing-box.service ] && grep -q 'managed by vpsladder' /etc/systemd/system/sing-box.service 2>/dev/null && [ -s ` + legacyRemoteConfig + ` ]; then
  echo legacy
elif [ -s ` + isolatedRemoteConfig + ` ]; then
  echo isolated
elif [ -s ` + legacyRemoteConfig + ` ]; then
  echo legacy
else
  echo none
fi`
	out, err := c.RunScript(script, 15*time.Second, nil)
	if err != nil {
		return "", fmt.Errorf("探测远端配置文件布局失败：%w", err)
	}
	return strings.TrimSpace(out), nil
}

// ReadRemoteConfig 只读读取远端主 sing-box 配置文件。
// 仅允许读取受管路径（/etc/vpsladder/config.json 或 /etc/sing-box/config.json），不修改远端任何文件。
func ReadRemoteConfig(c *sshx.Client, layout, explicitPath string) ([]byte, string, error) {
	cfgPath, _, _ := remotePathsFor(layout)
	if p := strings.TrimSpace(explicitPath); p == isolatedRemoteConfig || p == legacyRemoteConfig {
		cfgPath = p
	}
	out, err := c.Run("if [ -f "+cfgPath+" ]; then cat "+cfgPath+"; else echo __MISSING__; fi", 20*time.Second, nil)
	if err != nil {
		return nil, cfgPath, fmt.Errorf("读取远端配置 %s 失败：%w", cfgPath, err)
	}
	if strings.TrimSpace(out) == "__MISSING__" || strings.TrimSpace(out) == "" {
		return nil, cfgPath, fmt.Errorf("远端配置文件 %s 不存在或为空", cfgPath)
	}
	return []byte(out), cfgPath, nil
}

// FetchCertPinsFromPath 只读读取指定远端证书 PEM 并计算 SPKI SHA-256 与 DER SHA-256 指纹。
func FetchCertPinsFromPath(c *sshx.Client, remoteCertPath string) (spkiB64, certHex string, err error) {
	p := strings.TrimSpace(remoteCertPath)
	if p == "" {
		p = certPath
	}
	p = path.Clean(p)
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " \t\r\n'\"`$;&|<>\\") {
		return "", "", fmt.Errorf("非法的远端证书路径：%q", remoteCertPath)
	}
	out, err := c.Run("cat '"+p+"'", 15*time.Second, nil)
	if err != nil {
		return "", "", fmt.Errorf("读取远端证书 %s 失败：%w", p, err)
	}
	return ParseCertPins([]byte(out))
}

type rawServerConfig struct {
	Inbounds []rawInbound `json:"inbounds"`
}

type rawInbound struct {
	Type       string    `json:"type"`
	Tag        string    `json:"tag"`
	Listen     string    `json:"listen"`
	ListenPort int       `json:"listen_port"`
	Users      []rawUser `json:"users"`
	TLS        *rawTLS   `json:"tls"`
}

type rawUser struct {
	Name     string `json:"name"`
	UUID     string `json:"uuid"`
	Flow     string `json:"flow"`
	Password string `json:"password"`
}

type rawTLS struct {
	Enabled         bool        `json:"enabled"`
	ServerName      string      `json:"server_name"`
	CertificatePath string      `json:"certificate_path"`
	Reality         *rawReality `json:"reality"`
}

type rawReality struct {
	Enabled    bool     `json:"enabled"`
	PrivateKey string   `json:"private_key"`
	ShortID    []string `json:"short_id"`
}

// ParseServerPlan 将远端 sing-box 服务端 config.json 严格解析为主节点 model.Plan：
// - 自动忽略 vpsladder-share-* 受控分享入站；
// - 优先按标准 tag（vless-reality / hysteria2）识别，旧版兼容回退到非分享候选入站（多候选报错）；
// - 由 REALITY 私钥自动推导 X25519 公钥（不依赖配置中保存公钥）。
func ParseServerPlan(cfgBytes []byte, layout, name, host string) (ParsedServerConfig, error) {
	var raw rawServerConfig
	if err := json.Unmarshal(cfgBytes, &raw); err != nil {
		return ParsedServerConfig{}, fmt.Errorf("解析远端 sing-box 配置 JSON 失败：%w", err)
	}
	if len(raw.Inbounds) == 0 {
		return ParsedServerConfig{}, errors.New("远端 sing-box 配置不包含任何 inbound")
	}

	var vlessExact, hy2Exact *rawInbound
	var vlessCands, hy2Cands []*rawInbound

	for i := range raw.Inbounds {
		ib := &raw.Inbounds[i]
		if strings.HasPrefix(ib.Tag, "vpsladder-share-") {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(ib.Type)) {
		case "vless":
			if ib.Tag == "vless-reality" {
				vlessExact = ib
			}
			vlessCands = append(vlessCands, ib)
		case "hysteria2":
			if ib.Tag == "hysteria2" {
				hy2Exact = ib
			}
			hy2Cands = append(hy2Cands, ib)
		}
	}

	var vlessMain *rawInbound
	switch {
	case vlessExact != nil:
		vlessMain = vlessExact
	case len(vlessCands) == 1:
		vlessMain = vlessCands[0]
	case len(vlessCands) > 1:
		return ParsedServerConfig{}, fmt.Errorf("远端配置存在 %d 个非分享 VLESS 入站且缺少标准 tag \"vless-reality\"，无法自动识别主入站，请人工核对", len(vlessCands))
	}

	var hy2Main *rawInbound
	switch {
	case hy2Exact != nil:
		hy2Main = hy2Exact
	case len(hy2Cands) == 1:
		hy2Main = hy2Cands[0]
	case len(hy2Cands) > 1:
		return ParsedServerConfig{}, fmt.Errorf("远端配置存在 %d 个非分享 Hysteria2 入站且缺少标准 tag \"hysteria2\"，无法自动识别主入站，请人工核对", len(hy2Cands))
	}

	if vlessMain == nil && hy2Main == nil {
		return ParsedServerConfig{}, errors.New("远端配置中未找到 VLESS-REALITY 或 Hysteria2 主入站")
	}

	normLayout := model.LayoutIsolated
	if layout == model.LayoutLegacy {
		normLayout = model.LayoutLegacy
	}
	p := model.Plan{
		Name:   strings.TrimSpace(name),
		Host:   strings.TrimSpace(host),
		Layout: normLayout,
	}

	listenIPv6 := false
	listenKnown := false
	updateListen := func(addr string) {
		a := strings.TrimSpace(addr)
		if a == "::" {
			listenIPv6 = true
			listenKnown = true
		} else if a == "0.0.0.0" && !listenKnown {
			listenIPv6 = false
			listenKnown = true
		}
	}

	if vlessMain != nil {
		if vlessMain.ListenPort < 1 || vlessMain.ListenPort > 65535 {
			return ParsedServerConfig{}, fmt.Errorf("主 REALITY 入站端口非法：%d", vlessMain.ListenPort)
		}
		if len(vlessMain.Users) == 0 {
			return ParsedServerConfig{}, errors.New("主 REALITY 入站缺少用户凭据")
		}
		u := vlessMain.Users[0]
		uuid := strings.TrimSpace(u.UUID)
		if !isStrictUUID(uuid) {
			return ParsedServerConfig{}, fmt.Errorf("主 REALITY 入站 UUID 格式非法：%q", uuid)
		}
		flow := strings.TrimSpace(u.Flow)
		if flow != "" && flow != "xtls-rprx-vision" {
			return ParsedServerConfig{}, fmt.Errorf("主 REALITY 入站包含不支持的 flow：%q", flow)
		}
		if vlessMain.TLS == nil || !vlessMain.TLS.Enabled || vlessMain.TLS.Reality == nil || !vlessMain.TLS.Reality.Enabled {
			return ParsedServerConfig{}, errors.New("主 VLESS 入站未启用 REALITY")
		}
		sni := strings.TrimSpace(vlessMain.TLS.ServerName)
		if sni == "" {
			return ParsedServerConfig{}, errors.New("主 REALITY 入站缺少 tls.server_name（SNI）")
		}
		priv := strings.TrimSpace(vlessMain.TLS.Reality.PrivateKey)
		pub, err := creds.RealityPublicKey(priv)
		if err != nil {
			return ParsedServerConfig{}, fmt.Errorf("主 REALITY 入站私钥非法：%w", err)
		}
		if len(vlessMain.TLS.Reality.ShortID) == 0 {
			return ParsedServerConfig{}, errors.New("主 REALITY 入站缺少 short_id")
		}
		sid := strings.TrimSpace(vlessMain.TLS.Reality.ShortID[0])
		if !isValidShortID(sid) {
			return ParsedServerConfig{}, fmt.Errorf("主 REALITY 入站 short_id 格式非法：%q", sid)
		}

		p.UseReality = true
		p.Reality = model.RealityConfig{
			UUID:       uuid,
			PrivateKey: priv,
			PublicKey:  pub,
			ShortID:    sid,
			SNI:        sni,
			Port:       vlessMain.ListenPort,
		}
		if flow == "" {
			p.Reality.Flow = "none"
		}
		if p.Name == "" && strings.TrimSpace(u.Name) != "" {
			p.Name = strings.TrimSpace(u.Name)
		}
		updateListen(vlessMain.Listen)
	}

	hy2Cert := ""
	if hy2Main != nil {
		if hy2Main.ListenPort < 1 || hy2Main.ListenPort > 65535 {
			return ParsedServerConfig{}, fmt.Errorf("主 Hysteria2 入站端口非法：%d", hy2Main.ListenPort)
		}
		if len(hy2Main.Users) == 0 || strings.TrimSpace(hy2Main.Users[0].Password) == "" {
			return ParsedServerConfig{}, errors.New("主 Hysteria2 入站缺少密码")
		}
		p.UseHy2 = true
		p.Hy2 = model.Hy2Config{
			Password: hy2Main.Users[0].Password,
			Port:     hy2Main.ListenPort,
		}
		if hy2Main.TLS != nil && strings.TrimSpace(hy2Main.TLS.CertificatePath) != "" {
			hy2Cert = strings.TrimSpace(hy2Main.TLS.CertificatePath)
		} else {
			hy2Cert = certPath
		}
		if p.Name == "" && strings.TrimSpace(hy2Main.Users[0].Name) != "" {
			p.Name = strings.TrimSpace(hy2Main.Users[0].Name)
		}
		updateListen(hy2Main.Listen)
	}

	p.ListenIPv6 = listenIPv6
	if p.Name == "" {
		p.Name = p.Host
	}
	return ParsedServerConfig{Plan: p, Hy2CertPath: hy2Cert}, nil
}

// PlansMatch 比较本地档案的主节点计划与远端现网解析出的主节点计划是否一致（§5 过期计划防护）。
// 返回 (true, "") 表示一致；否则返回 (false, 差异说明)。
func PlansMatch(local, remote model.Plan) (bool, string) {
	if local.EffectiveLayout() != remote.EffectiveLayout() {
		return false, fmt.Sprintf("布局不一致（本地 %s，远端 %s）", local.EffectiveLayout(), remote.EffectiveLayout())
	}
	if local.UseReality != remote.UseReality {
		return false, fmt.Sprintf("VLESS-REALITY 启用状态不一致（本地 %v，远端 %v）", local.UseReality, remote.UseReality)
	}
	if local.UseHy2 != remote.UseHy2 {
		return false, fmt.Sprintf("Hysteria2 启用状态不一致（本地 %v，远端 %v）", local.UseHy2, remote.UseHy2)
	}
	if local.UseReality {
		if local.Reality.Port != remote.Reality.Port {
			return false, fmt.Sprintf("REALITY 端口已变更（本地 %d，远端 %d）", local.Reality.Port, remote.Reality.Port)
		}
		if !strings.EqualFold(strings.TrimSpace(local.Reality.UUID), strings.TrimSpace(remote.Reality.UUID)) {
			return false, "REALITY 主 UUID 已变更"
		}
		if strings.TrimSpace(local.Reality.PrivateKey) != strings.TrimSpace(remote.Reality.PrivateKey) {
			return false, "REALITY 私钥已变更"
		}
		localPub := strings.TrimSpace(local.Reality.PublicKey)
		if localPub == "" && local.Reality.PrivateKey != "" {
			if derived, err := creds.RealityPublicKey(local.Reality.PrivateKey); err == nil {
				localPub = derived
			}
		}
		if localPub != strings.TrimSpace(remote.Reality.PublicKey) {
			return false, "REALITY 公钥已变更"
		}
		if !strings.EqualFold(strings.TrimSpace(local.Reality.ShortID), strings.TrimSpace(remote.Reality.ShortID)) {
			return false, "REALITY ShortID 已变更"
		}
		if !strings.EqualFold(strings.TrimSpace(local.Reality.SNI), strings.TrimSpace(remote.Reality.SNI)) {
			return false, fmt.Sprintf("REALITY SNI 已变更（本地 %s，远端 %s）", local.Reality.SNI, remote.Reality.SNI)
		}
		if effectiveFlow(local.Reality.Flow) != effectiveFlow(remote.Reality.Flow) {
			return false, fmt.Sprintf("REALITY flow 已变更（本地 %s，远端 %s）", effectiveFlow(local.Reality.Flow), effectiveFlow(remote.Reality.Flow))
		}
	}
	if local.UseHy2 {
		if local.Hy2.Port != remote.Hy2.Port {
			return false, fmt.Sprintf("Hysteria2 端口已变更（本地 %d，远端 %d）", local.Hy2.Port, remote.Hy2.Port)
		}
		if local.Hy2.Password != remote.Hy2.Password {
			return false, "Hysteria2 主密码已变更"
		}
		if strings.TrimSpace(local.Hy2.CertPinSHA256) != "" && strings.TrimSpace(remote.Hy2.CertPinSHA256) != "" &&
			strings.TrimSpace(local.Hy2.CertPinSHA256) != strings.TrimSpace(remote.Hy2.CertPinSHA256) {
			return false, "Hysteria2 证书指纹已变更"
		}
	}
	return true, ""
}

func effectiveFlow(f string) string {
	switch strings.TrimSpace(f) {
	case "none":
		return "none"
	case "", "xtls-rprx-vision":
		return "xtls-rprx-vision"
	default:
		return strings.TrimSpace(f)
	}
}

func isStrictUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isValidShortID(s string) bool {
	if len(s) < 1 || len(s) > 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
