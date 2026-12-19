// Package share 实现 vpsladder 节点分享链接的编码、解码与安全校验。
//
// 支持两种链接：
//   - 本软件专用链接：vpsladder://import?d=<base64url(JSON, 无 padding)>
//     仅包含客户端连接所需字段（含 Hysteria2 SPKI 证书固定），严格剥离 SSH 凭据与 REALITY 私钥。
//   - 通用链接导入：vless://（VLESS-REALITY TCP）；通用 hysteria2:// 链接因缺少 SPKI 固定，
//     按安全策略提示改用专用链接。
package share

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"vpsladder/internal/model"
)

var (
	// extractLinkRe 匹配聊天文本中夹带的节点链接，自动避开中英文引号、括号与常见中文标点（R4）。
	extractLinkRe = regexp.MustCompile(`(?i)(?:vpsladder|vless|hysteria2|hy2)://[^\s<>"'「」『』（）【】《》，、。；：！？]+`)

	allowedFlows = map[string]bool{
		"":                         true,
		"none":                     true,
		"xtls-rprx-vision":         true,
		"xtls-rprx-vision-udp443":  true,
	}

	allowedFingerprints = map[string]bool{
		"":           true,
		"chrome":     true,
		"firefox":    true,
		"safari":     true,
		"ios":        true,
		"android":    true,
		"edge":       true,
		"360":        true,
		"qq":         true,
		"random":     true,
		"randomized": true,
	}
)

const (
	// Version 是当前专用链接载荷版本号。
	Version = 1
	// MaxLinkBytes 是导入/导出单条分享链接的最大字节数（8 KB）。
	MaxLinkBytes = 8 * 1024
	// Scheme 是本软件专用链接协议头。
	Scheme = "vpsladder"
)

type payload struct {
	V       int             `json:"v"`
	Name    string          `json:"name"`
	Host    string          `json:"host"`
	IPv6    bool            `json:"ipv6,omitempty"`
	Reality *realityPayload `json:"reality,omitempty"`
	Hy2     *hy2Payload     `json:"hy2,omitempty"`
}

type realityPayload struct {
	Port int    `json:"port"`
	UUID string `json:"uuid"`
	PBK  string `json:"pbk"`
	SID  string `json:"sid"`
	SNI  string `json:"sni"`
	Flow string `json:"flow,omitempty"`
	FP   string `json:"fp,omitempty"`
}

type hy2Payload struct {
	Port     int    `json:"port"`
	Password string `json:"password"`
	Pin      string `json:"pin,omitempty"`
	Cert     string `json:"cert,omitempty"`
}

// Parsed 表示一条已通过校验的导入链接解析结果。
type Parsed struct {
	Kind string     // "app"（本软件专用链接）| "vless"（通用 VLESS-REALITY 链接）
	Plan model.Plan // 仅含客户端连接所需字段，Reality.PrivateKey 恒为空
}

// FilterPlan 按指定协议子集裁剪 Plan（protocols 为空时保留原启用协议）。
func FilterPlan(p model.Plan, protocols []string) (model.Plan, error) {
	if len(protocols) == 0 {
		if !p.UseReality && !p.UseHy2 {
			return model.Plan{}, errors.New("节点未启用任何可分享协议")
		}
		return p, nil
	}
	wantR, wantH := false, false
	for _, raw := range protocols {
		for _, tok := range strings.Split(raw, ",") {
			switch strings.ToLower(strings.TrimSpace(tok)) {
			case "", "all":
				wantR, wantH = true, true
			case "reality", "vless", "vless-reality":
				wantR = true
			case "hy2", "hysteria2":
				wantH = true
			default:
				return model.Plan{}, fmt.Errorf("未知协议 %q", tok)
			}
		}
	}
	out := p
	out.UseReality = p.UseReality && wantR
	out.UseHy2 = p.UseHy2 && wantH
	if !out.UseReality {
		out.Reality = model.RealityConfig{}
	}
	if !out.UseHy2 {
		out.Hy2 = model.Hy2Config{}
	}
	if !out.UseReality && !out.UseHy2 {
		return model.Plan{}, errors.New("所选协议在该节点中未启用")
	}
	return out, nil
}

// EncodeAppLink 把客户端连接方案编码为本软件专用链接 vpsladder://import?d=...
// 只序列化客户端白名单字段，绝不包含 Reality.PrivateKey 或任何 SSH 凭据。
func EncodeAppLink(p model.Plan) (string, error) {
	host := strings.TrimSpace(p.Host)
	if err := validateHost(host); err != nil {
		return "", err
	}
	name := strings.TrimSpace(p.Name)
	if name == "" {
		name = host
	}
	if err := validateText("节点名称", name, 128); err != nil {
		return "", err
	}
	if !p.UseReality && !p.UseHy2 {
		return "", errors.New("节点未启用任何协议，无法生成分享链接")
	}

	pl := payload{
		V:    Version,
		Name: name,
		Host: host,
		IPv6: p.ListenIPv6,
	}
	if p.UseReality {
		if err := validatePort("REALITY", p.Reality.Port); err != nil {
			return "", err
		}
		if err := validateUUID(p.Reality.UUID); err != nil {
			return "", err
		}
		if err := validateRequiredText("REALITY 公钥", p.Reality.PublicKey, 128); err != nil {
			return "", err
		}
		if err := validateRequiredText("REALITY SNI", p.Reality.SNI, 255); err != nil {
			return "", err
		}
		if err := validateShortID(p.Reality.ShortID); err != nil {
			return "", err
		}
		if err := validateFlow(p.Reality.Flow); err != nil {
			return "", err
		}
		if err := validateFingerprint(p.Reality.Fingerprint); err != nil {
			return "", err
		}
		rp := &realityPayload{
			Port: p.Reality.Port,
			UUID: strings.TrimSpace(p.Reality.UUID),
			PBK:  strings.TrimSpace(p.Reality.PublicKey),
			SID:  strings.TrimSpace(p.Reality.ShortID),
			SNI:  strings.TrimSpace(p.Reality.SNI),
		}
		if p.Reality.Flow != "" && p.Reality.Flow != "xtls-rprx-vision" {
			rp.Flow = strings.TrimSpace(p.Reality.Flow)
		}
		if p.Reality.Fingerprint != "" && p.Reality.Fingerprint != "chrome" {
			rp.FP = strings.TrimSpace(p.Reality.Fingerprint)
		}
		pl.Reality = rp
	}
	if p.UseHy2 {
		if err := validatePort("Hysteria2", p.Hy2.Port); err != nil {
			return "", err
		}
		if err := validateRequiredText("Hysteria2 密码", p.Hy2.Password, 256); err != nil {
			return "", err
		}
		pin := strings.TrimSpace(p.Hy2.CertPinSHA256)
		if pin == "" {
			return "", errors.New("Hysteria2 缺少 SPKI 证书固定指纹（pin），无法生成安全的专用分享链接；请先刷新节点证书或仅分享 REALITY 协议")
		}
		if err := validateSPKIPin(pin); err != nil {
			return "", err
		}
		cert := strings.TrimSpace(p.Hy2.CertSHA256)
		if cert != "" {
			if err := validateCertHex(cert); err != nil {
				return "", err
			}
		}
		pl.Hy2 = &hy2Payload{
			Port:     p.Hy2.Port,
			Password: p.Hy2.Password,
			Pin:      pin,
			Cert:     cert,
		}
	}

	rawJSON, err := json.Marshal(pl)
	if err != nil {
		return "", fmt.Errorf("编码分享数据失败：%w", err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(rawJSON)
	link := Scheme + "://import?d=" + encoded
	if len(link) > MaxLinkBytes {
		return "", fmt.Errorf("生成的分享链接超出长度上限（%d 字节）", MaxLinkBytes)
	}
	return link, nil
}

// Decode 解析并严格校验一条分享链接（支持 vpsladder:// 专用链接与 vless:// REALITY 通用链接）。
func Decode(input string) (Parsed, error) {
	if len(input) > MaxLinkBytes {
		return Parsed{}, fmt.Errorf("输入内容过长（超过 %d 字节上限）", MaxLinkBytes)
	}
	link, err := extractSingleLink(input)
	if err != nil {
		return Parsed{}, err
	}
	if len(link) > MaxLinkBytes {
		return Parsed{}, fmt.Errorf("分享链接过长（超过 %d 字节上限）", MaxLinkBytes)
	}

	lower := strings.ToLower(link)
	switch {
	case strings.HasPrefix(lower, Scheme+"://"):
		p, err := decodeAppLink(link)
		if err != nil {
			return Parsed{}, err
		}
		return Parsed{Kind: "app", Plan: p}, nil
	case strings.HasPrefix(lower, "vless://"):
		p, err := decodeVLESSLink(link)
		if err != nil {
			return Parsed{}, err
		}
		return Parsed{Kind: "vless", Plan: p}, nil
	case strings.HasPrefix(lower, "hysteria2://"), strings.HasPrefix(lower, "hy2://"):
		return Parsed{}, errors.New("通用 Hysteria2 链接缺少 SPKI 证书固定信息，导入会降低安全性；请让对方在节点详情点「分享」复制本软件专用链接（vpsladder://）")
	default:
		return Parsed{}, errors.New("不支持的链接类型：请输入 vpsladder:// 专用链接或 vless://（REALITY）通用链接")
	}
}

func extractSingleLink(input string) (string, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return "", errors.New("请先粘贴分享链接")
	}
	matches := extractLinkRe.FindAllString(trimmed, -1)
	var found []string
	for _, m := range matches {
		// 去除聊天复制时常粘在末尾的英文标点或右括号
		cleaned := strings.TrimRight(m, ",.;:!?)]}'\"")
		if cleaned != "" {
			found = append(found, cleaned)
		}
	}
	if len(found) == 0 {
		return "", errors.New("未识别到有效链接：请输入 vpsladder:// 专用链接或 vless://（REALITY）通用链接")
	}
	if len(found) > 1 {
		return "", fmt.Errorf("检测到 %d 条链接，请每次只导入一条（若要一次导入全部协议，请使用本软件专用链接）", len(found))
	}
	return found[0], nil
}

func decodeAppLink(raw string) (model.Plan, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return model.Plan{}, errors.New("专用链接格式不合法")
	}
	if !strings.EqualFold(u.Scheme, Scheme) || !strings.EqualFold(u.Host, "import") {
		return model.Plan{}, errors.New("专用链接必须以 vpsladder://import?d=... 开头")
	}
	if u.Path != "" && u.Path != "/" {
		return model.Plan{}, errors.New("专用链接路径不合法")
	}
	d := u.Query().Get("d")
	if d == "" {
		return model.Plan{}, errors.New("专用链接缺少数据参数 d")
	}
	data, err := base64.RawURLEncoding.DecodeString(d)
	if err != nil {
		return model.Plan{}, errors.New("专用链接编码损坏（base64url 解码失败）")
	}
	if len(data) == 0 || len(data) > MaxLinkBytes {
		return model.Plan{}, errors.New("专用链接载荷大小异常")
	}

	var pl payload
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pl); err != nil {
		return model.Plan{}, fmt.Errorf("专用链接内容无效或包含未知字段：%v", err)
	}
	// 拒绝 JSON 后面夹带多余数据
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return model.Plan{}, errors.New("专用链接包含多余的尾部数据")
	}

	if pl.V != Version {
		return model.Plan{}, fmt.Errorf("不支持的专用链接版本 v=%d（当前仅支持 v=%d）", pl.V, Version)
	}
	host := strings.TrimSpace(pl.Host)
	if err := validateHost(host); err != nil {
		return model.Plan{}, err
	}
	name := strings.TrimSpace(pl.Name)
	if name == "" {
		name = host
	}
	if err := validateText("节点名称", name, 128); err != nil {
		return model.Plan{}, err
	}
	if pl.Reality == nil && pl.Hy2 == nil {
		return model.Plan{}, errors.New("专用链接中不包含任何协议配置（至少需要 REALITY 或 Hysteria2）")
	}

	plan := model.Plan{
		Name:       name,
		Host:       host,
		ListenIPv6: pl.IPv6,
	}
	if pl.Reality != nil {
		if err := validatePort("REALITY", pl.Reality.Port); err != nil {
			return model.Plan{}, err
		}
		if err := validateUUID(pl.Reality.UUID); err != nil {
			return model.Plan{}, err
		}
		if err := validateRequiredText("REALITY 公钥", pl.Reality.PBK, 128); err != nil {
			return model.Plan{}, err
		}
		if err := validateRequiredText("REALITY SNI", pl.Reality.SNI, 255); err != nil {
			return model.Plan{}, err
		}
		if err := validateShortID(pl.Reality.SID); err != nil {
			return model.Plan{}, err
		}
		if err := validateFlow(pl.Reality.Flow); err != nil {
			return model.Plan{}, err
		}
		if err := validateFingerprint(pl.Reality.FP); err != nil {
			return model.Plan{}, err
		}
		plan.UseReality = true
		plan.Reality = model.RealityConfig{
			UUID:        strings.TrimSpace(pl.Reality.UUID),
			PublicKey:   strings.TrimSpace(pl.Reality.PBK),
			ShortID:     strings.TrimSpace(pl.Reality.SID),
			SNI:         strings.TrimSpace(pl.Reality.SNI),
			Port:        pl.Reality.Port,
			Flow:        strings.TrimSpace(pl.Reality.Flow),
			Fingerprint: strings.TrimSpace(pl.Reality.FP),
		}
	}
	if pl.Hy2 != nil {
		if err := validatePort("Hysteria2", pl.Hy2.Port); err != nil {
			return model.Plan{}, err
		}
		if err := validateRequiredText("Hysteria2 密码", pl.Hy2.Password, 256); err != nil {
			return model.Plan{}, err
		}
		pin := strings.TrimSpace(pl.Hy2.Pin)
		if pin == "" {
			return model.Plan{}, errors.New("专用链接中的 Hysteria2 配置缺少 SPKI 证书固定指纹（pin），为防止未固定证书降级为不安全模式（insecure），已拒绝导入；请让对方使用新版重新导出")
		}
		if err := validateSPKIPin(pin); err != nil {
			return model.Plan{}, err
		}
		cert := strings.TrimSpace(pl.Hy2.Cert)
		if cert != "" {
			if err := validateCertHex(cert); err != nil {
				return model.Plan{}, err
			}
		}
		plan.UseHy2 = true
		plan.Hy2 = model.Hy2Config{
			Password:      pl.Hy2.Password,
			Port:          pl.Hy2.Port,
			CertPinSHA256: pin,
			CertSHA256:    cert,
		}
	}
	return plan, nil
}

func decodeVLESSLink(raw string) (model.Plan, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return model.Plan{}, errors.New("VLESS 链接格式不合法")
	}
	uuid := ""
	if u.User != nil {
		uuid = strings.TrimSpace(u.User.Username())
	}
	if err := validateUUID(uuid); err != nil {
		return model.Plan{}, err
	}
	host := strings.TrimSpace(u.Hostname())
	if err := validateHost(host); err != nil {
		return model.Plan{}, err
	}
	portStr := strings.TrimSpace(u.Port())
	if portStr == "" {
		return model.Plan{}, errors.New("VLESS 链接缺少端口")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return model.Plan{}, errors.New("VLESS 端口格式不合法")
	}
	if err := validatePort("REALITY", port); err != nil {
		return model.Plan{}, err
	}

	q := u.Query()
	netType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if netType != "" && netType != "tcp" && netType != "raw" {
		return model.Plan{}, fmt.Errorf("暂不支持 VLESS 传输方式 %q（当前仅支持 TCP REALITY）", netType)
	}
	security := strings.ToLower(strings.TrimSpace(q.Get("security")))
	pbk := strings.TrimSpace(q.Get("pbk"))
	if security != "reality" && !(security == "" && pbk != "") {
		return model.Plan{}, errors.New("仅支持 VLESS-REALITY 链接（缺少 security=reality）")
	}
	if err := validateRequiredText("REALITY 公钥（pbk）", pbk, 128); err != nil {
		return model.Plan{}, err
	}
	sni := strings.TrimSpace(q.Get("sni"))
	if err := validateRequiredText("REALITY 伪装域名（sni）", sni, 255); err != nil {
		return model.Plan{}, err
	}
	sid := strings.TrimSpace(q.Get("sid"))
	if err := validateShortID(sid); err != nil {
		return model.Plan{}, err
	}
	fp := strings.TrimSpace(q.Get("fp"))
	if err := validateFingerprint(fp); err != nil {
		return model.Plan{}, err
	}
	flow := strings.TrimSpace(q.Get("flow"))
	if err := validateFlow(flow); err != nil {
		return model.Plan{}, err
	}
	if flow == "" {
		// 外部 VLESS 链接未指定 flow 时明确记为 "none"，避免强制加上 xtls-rprx-vision
		flow = "none"
	}

	name := cleanImportedName(u.Fragment, host)
	if err := validateText("节点名称", name, 128); err != nil {
		return model.Plan{}, err
	}

	return model.Plan{
		Name:       name,
		Host:       host,
		UseReality: true,
		Reality: model.RealityConfig{
			UUID:        uuid,
			PublicKey:   pbk,
			ShortID:     sid,
			SNI:         sni,
			Port:        port,
			Flow:        flow,
			Fingerprint: fp,
		},
	}, nil
}

func cleanImportedName(fragment, fallbackHost string) string {
	name := strings.TrimSpace(fragment)
	if name != "" {
		lower := strings.ToLower(name)
		if strings.HasSuffix(lower, "-reality") && len(name) > len("-reality") {
			name = strings.TrimSpace(name[:len(name)-len("-reality")])
		}
	}
	if name == "" {
		return fallbackHost
	}
	return name
}

func validateHost(host string) error {
	if host == "" {
		return errors.New("节点地址（host）不能为空")
	}
	if len(host) > 255 {
		return errors.New("节点地址过长")
	}
	if hasControlChar(host) {
		return errors.New("节点地址包含非法字符")
	}

	// 可选方括号仅用于包裹合法 IPv6 字面量（且禁止携带网卡作用域 %zone）
	if strings.HasPrefix(host, "[") || strings.HasSuffix(host, "]") {
		if !strings.HasPrefix(host, "[") || !strings.HasSuffix(host, "]") {
			return errors.New("节点地址格式不合法")
		}
		inner := host[1 : len(host)-1]
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return errors.New("节点地址必须是合法的 IPv6 地址")
		}
		return nil
	}

	// 合法 IPv4 / IPv6 字面量（禁止携带网卡作用域 %zone）
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return errors.New("节点地址不允许包含网卡作用域标识")
		}
		return nil
	}

	// 严格白名单：仅允许标准域名或 punycode 主机名（RFC 1035 / RFC 1123）
	if len(host) > 253 {
		return errors.New("节点域名过长")
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return errors.New("节点地址格式不合法（须为合法 IP 或标准域名）")
		}
		if !isASCIIAlphaNum(label[0]) || !isASCIIAlphaNum(label[len(label)-1]) {
			return errors.New("节点地址格式不合法（域名标签首尾须为字母或数字）")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !isASCIIAlphaNum(c) && c != '-' {
				return errors.New("节点地址包含非法字符（仅允许合法 IP 或标准域名）")
			}
		}
	}
	// 末级标签（TLD / 主机名）不能全为数字，避免将非法 IPv4（如 999.999.999.999）误判为域名
	last := labels[len(labels)-1]
	hasAlpha := false
	for i := 0; i < len(last); i++ {
		if isASCIIAlpha(last[i]) {
			hasAlpha = true
			break
		}
	}
	if !hasAlpha {
		return errors.New("节点地址格式不合法（须为合法 IP 或标准域名）")
	}
	return nil
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIAlphaNum(c byte) bool {
	return isASCIIAlpha(c) || (c >= '0' && c <= '9')
}

func validatePort(label string, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%s 端口不合法（必须在 1-65535 之间）", label)
	}
	return nil
}

func validateRequiredText(label, s string, maxLen int) error {
	if strings.TrimSpace(s) == "" {
		return fmt.Errorf("缺少必要字段：%s", label)
	}
	return validateText(label, s, maxLen)
}

func validateText(label, s string, maxRunes int) error {
	if utf8.RuneCountInString(s) > maxRunes {
		return fmt.Errorf("%s 超出长度上限（%d 字符）", label, maxRunes)
	}
	if hasControlChar(s) {
		return fmt.Errorf("%s 包含非法控制字符", label)
	}
	return nil
}

func validateUUID(s string) error {
	s = strings.TrimSpace(s)
	if len(s) != 36 {
		return errors.New("REALITY UUID 格式不合法（应为 36 位标准 UUID）")
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return errors.New("REALITY UUID 格式不合法（应为 36 位标准 UUID）")
			}
			continue
		}
		if !isHexDigit(c) {
			return errors.New("REALITY UUID 格式不合法（应为 36 位标准 UUID）")
		}
	}
	return nil
}

func validateShortID(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if len(s) > 16 || len(s)%2 != 0 {
		return errors.New("REALITY ShortID（sid）格式不合法（须为不超过 16 位的偶数长度十六进制字符串）")
	}
	for i := 0; i < len(s); i++ {
		if !isHexDigit(s[i]) {
			return errors.New("REALITY ShortID（sid）格式不合法（仅允许十六进制字符）")
		}
	}
	return nil
}

func validateFlow(s string) error {
	s = strings.TrimSpace(s)
	if hasControlChar(s) || !allowedFlows[s] {
		return fmt.Errorf("不支持的 REALITY flow 值 %q（允许：空、none、xtls-rprx-vision、xtls-rprx-vision-udp443）", s)
	}
	return nil
}

func validateFingerprint(s string) error {
	s = strings.TrimSpace(s)
	if hasControlChar(s) || !allowedFingerprints[s] {
		return fmt.Errorf("不支持的 REALITY uTLS 指纹（fp）%q（允许：chrome/firefox/safari/ios/android/edge/360/qq/random/randomized）", s)
	}
	return nil
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateSPKIPin(pin string) error {
	if hasControlChar(pin) || len(pin) > 128 {
		return errors.New("Hysteria2 SPKI 证书指纹格式不合法")
	}
	raw, err := base64.StdEncoding.DecodeString(pin)
	if err != nil || len(raw) != 32 {
		return errors.New("Hysteria2 SPKI 证书指纹必须为 32 字节 Base64（SHA-256）")
	}
	return nil
}

func validateCertHex(cert string) error {
	if hasControlChar(cert) || len(cert) != 64 {
		return errors.New("Hysteria2 证书指纹（cert）必须为 64 位十六进制 SHA-256")
	}
	if _, err := hex.DecodeString(cert); err != nil {
		return errors.New("Hysteria2 证书指纹（cert）不是合法的十六进制字符串")
	}
	return nil
}
