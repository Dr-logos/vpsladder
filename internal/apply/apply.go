// Package apply 负责把部署方案落到远端：装依赖、装 sing-box、写配置、起服务。
package apply

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"vpsladder/internal/model"
	"vpsladder/internal/sshx"
)

//go:embed assets/bootstrap.sh
var bootstrapScript string

//go:embed assets/apply.sh
var applyScript string

const (
	isolatedRemoteConfig   = "/etc/vpsladder/config.json"
	isolatedRemoteNewCfg   = "/etc/vpsladder/config.json.new"
	isolatedRemoteBin      = "/usr/local/bin/vpsladder-sing-box"
	legacyRemoteConfig     = "/etc/sing-box/config.json"
	legacyRemoteNewCfg     = "/etc/sing-box/config.json.new"
	legacyRemoteBin        = "/usr/local/bin/sing-box"
	certPath               = "/etc/vpsladder/cert/server.crt"
	keyPath                = "/etc/vpsladder/cert/server.key"
	pinnedSingBoxVersion   = "1.14.9"
	maxSingBoxArchiveBytes = 128 << 20 // 128 MB 下载归档上限
	maxSingBoxExtractBytes = 200 << 20 // 200 MB 解压单文件上限
)

func remotePathsFor(layout string) (cfgPath, newCfgPath, binPath string) {
	if layout == model.LayoutLegacy {
		return legacyRemoteConfig, legacyRemoteNewCfg, legacyRemoteBin
	}
	return isolatedRemoteConfig, isolatedRemoteNewCfg, isolatedRemoteBin
}

// pinnedSingBoxSHA256 是与内嵌内核对齐的 sing-box v1.14.9 各 Linux 架构官方发布包 SHA-256。
var pinnedSingBoxSHA256 = map[string]string{
	"amd64":   "24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33",
	"arm64":   "4b5430e10694163a03abe0781213a4e1d9120394c21b65edcd6337d1b3a0d505",
	"armv7":   "10c9e594182f92185281fd7c860d50541ccbff7c2b95bfb141e7c006ab8a3cba",
	"armv6":   "3328a6a92a3b9a35f94a39977b688561070958a7666cfb44c9b7be55767f486d",
	"386":     "b398d04fd8a63041278f01994c86394a2daf5f66cdabfded2887ea25a01e74ad",
	"riscv64": "57866ecbc89e555e373bed8cdac946c98f5b0cd5662a94a46fa62899535c31a1",
}

// Hooks 收集远端输出。
type Hooks struct {
	Line  func(string)
	Stage func(stage string, percent int, msg string)
}

func (h Hooks) emit(line string) {
	if h.Line == nil {
		return
	}
	if stage, pct, msg, ok := ParseMarker(line); ok {
		if h.Stage != nil {
			h.Stage(stage, pct, msg)
		}
		return
	}
	h.Line(line)
}

// ParseMarker 解析 __LADDER__|stage|percent|msg 协议行。
func ParseMarker(line string) (stage string, percent int, msg string, ok bool) {
	const prefix = "__LADDER__|"
	if !strings.HasPrefix(line, prefix) {
		return "", 0, "", false
	}
	parts := strings.SplitN(strings.TrimPrefix(line, prefix), "|", 3)
	if len(parts) != 3 {
		return "", 0, "", false
	}
	p, _ := strconv.Atoi(parts[1])
	return parts[0], p, parts[2], true
}

// Bootstrap 安装依赖、建目录、生成自签证书，并尽力安装 sing-box。
func Bootstrap(c *sshx.Client, p model.Plan, h Hooks) (bool, error) {
	cn, san := certNames(p.Host)
	script := strings.NewReplacer(
		"__CN__", cn,
		"__SAN__", san,
		"__LAYOUT__", p.EffectiveLayout(),
	).Replace(bootstrapScript)

	out, err := c.RunScript(script, 10*time.Minute, h.emit)
	if err != nil {
		return false, err
	}
	installed := strings.Contains(out, "SINGBOX=ok")
	if !installed && strings.Contains(out, "SINGBOX=missing") {
		return false, nil
	}
	return installed, nil
}

func certNames(host string) (cn, san string) {
	safe := sanitizeHost(host)
	if net.ParseIP(safe) != nil {
		return safe, "IP:" + safe
	}
	return safe, "DNS:" + safe
}

// sanitizeHost 仅保留合法的 IP/域名字符，防止异常输入拼入 bootstrap.sh 双引号模板（SEC-10）。
func sanitizeHost(host string) string {
	trimmed := strings.TrimSpace(host)
	trimmed = strings.TrimPrefix(trimmed, "[")
	trimmed = strings.TrimSuffix(trimmed, "]")
	var b strings.Builder
	for _, r := range trimmed {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == ':':
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" {
		return "vpsladder.local"
	}
	return out
}

// FetchHy2CertPins 经已验指纹的 SSH 连接读取远端自签证书并计算固定指纹（SEC-02）。
func FetchHy2CertPins(c *sshx.Client) (spkiB64, certHex string, err error) {
	out, err := c.Run("cat "+certPath, 15*time.Second, nil)
	if err != nil {
		return "", "", fmt.Errorf("读取远端证书失败：%w", err)
	}
	return ParseCertPins([]byte(out))
}

// ParseCertPins 解析 PEM 证书并返回 SPKI SHA-256（Base64，sing-box 用）与证书 DER SHA-256（十六进制，URI/Mihomo 用）。
func ParseCertPins(pemBytes []byte) (spkiB64, certHex string, err error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return "", "", fmt.Errorf("无法解析 PEM 证书内容")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", "", fmt.Errorf("解析 X.509 证书失败：%w", err)
	}
	spkiSum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	certSum := sha256.Sum256(cert.Raw)
	return base64.StdEncoding.EncodeToString(spkiSum[:]), hex.EncodeToString(certSum[:]), nil
}

// InstallSingBoxLocally 在远端装不上时，由本机下载对应架构固定版本二进制、校验 SHA-256 后上传。
func InstallSingBoxLocally(c *sshx.Client, p model.Plan, arch string, h Hooks) error {
	asset, wantSHA, err := pinnedSingBoxURL(arch)
	if err != nil {
		return err
	}
	if h.Line != nil {
		h.Line("本机下载 " + asset)
	}
	bin, err := downloadAndExtract(asset, wantSHA)
	if err != nil {
		return err
	}
	_, _, remoteBin := remotePathsFor(p.EffectiveLayout())
	if h.Line != nil {
		h.Line(fmt.Sprintf("上传 sing-box 二进制到 %s（%d KB，SHA-256 已校验）", remoteBin, len(bin)/1024))
	}
	if err := c.Upload(remoteBin, bin, "0755"); err != nil {
		return err
	}
	out, err := c.Run(remoteBin+" version 2>&1 | head -n 1", 30*time.Second, nil)
	if err != nil {
		return fmt.Errorf("上传后 sing-box 无法执行：%w", err)
	}
	if h.Line != nil {
		h.Line("已安装：" + strings.TrimSpace(out))
	}
	return nil
}

func pinnedSingBoxURL(arch string) (string, string, error) {
	wantSHA, ok := pinnedSingBoxSHA256[arch]
	if !ok {
		return "", "", fmt.Errorf("sing-box %s 不支持 linux-%s 架构", pinnedSingBoxVersion, arch)
	}
	u := fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/sing-box-%s-linux-%s.tar.gz",
		pinnedSingBoxVersion, pinnedSingBoxVersion, arch)
	return u, wantSHA, nil
}

func downloadAndExtract(url, wantSHA string) ([]byte, error) {
	client := &http.Client{Timeout: 5 * time.Minute}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "vpsladder")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("下载 sing-box 失败：%w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("下载 sing-box 失败：HTTP %d", resp.StatusCode)
	}
	archive, err := io.ReadAll(io.LimitReader(resp.Body, maxSingBoxArchiveBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取 sing-box 压缩包失败：%w", err)
	}
	if int64(len(archive)) > maxSingBoxArchiveBytes {
		return nil, fmt.Errorf("sing-box 压缩包超出大小上限")
	}
	if wantSHA != "" {
		sum := sha256.Sum256(archive)
		gotSHA := hex.EncodeToString(sum[:])
		if !strings.EqualFold(gotSHA, wantSHA) {
			return nil, fmt.Errorf("sing-box 压缩包 SHA-256 校验失败：期望 %s，实际 %s", wantSHA, gotSHA)
		}
	}
	return extractFromTarGz(bytes.NewReader(archive))
}

// extractFromTarGz 从 .tar.gz 流里取出 sing-box 可执行文件（带解压大小上限）。
func extractFromTarGz(r io.Reader) ([]byte, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if strings.HasSuffix(hdr.Name, "/sing-box") || hdr.Name == "sing-box" {
			data, err := io.ReadAll(io.LimitReader(tr, maxSingBoxExtractBytes+1))
			if err != nil {
				return nil, err
			}
			if int64(len(data)) > maxSingBoxExtractBytes {
				return nil, fmt.Errorf("sing-box 可执行文件超出解压大小上限")
			}
			return data, nil
		}
	}
	return nil, fmt.Errorf("发布包里没有找到 sing-box 可执行文件")
}

// hy2StaticMasquerade 是零外网回源的本地 404 静态伪装响应，避免公网扫描触发外部反代流量放大（A1）。
func hy2StaticMasquerade() map[string]any {
	return map[string]any{
		"type":        "string",
		"status_code": 404,
		"headers": map[string]any{
			"content-type": "text/html; charset=utf-8",
		},
		"content": "<html><body><h1>404 Not Found</h1></body></html>",
	}
}

// GoMemLimitLine 按远端物理内存计算 Go 运行时软内存上限（A3）；未知或 <=0 时返回空串。
func GoMemLimitLine(memMB int) string {
	if memMB <= 0 {
		return ""
	}
	var limitMiB int
	switch {
	case memMB <= 640:
		limitMiB = 256
	case memMB <= 1280:
		limitMiB = 512
	default:
		limitMiB = memMB * 65 / 100
	}
	return fmt.Sprintf("Environment=GOMEMLIMIT=%dMiB\n", limitMiB)
}

// SingBoxConfig 渲染仅含主节点入站的 sing-box 服务端配置（兼容既有调用）。
func SingBoxConfig(p model.Plan) ([]byte, error) {
	return BuildServerConfig(p, nil)
}

// BuildServerConfig 统一渲染完整 sing-box 服务端配置：主节点入站 + 所有已启用受控分享入站（B1）。
// 包含 A1 本地静态伪装、A2 私网与 CGNAT SSRF 阻断、A4 分享 HY2 默认 ignore_client_bandwidth。
func BuildServerConfig(p model.Plan, shares []model.ShareRecord) ([]byte, error) {
	listen := "::"
	if !p.ListenIPv6 {
		listen = "0.0.0.0"
	}
	baseTLS := map[string]any{
		"enabled":          true,
		"certificate_path": certPath,
		"key_path":         keyPath,
	}

	makeRealityInbound := func(tag, userName, uuid, flow string, port int) map[string]any {
		user := map[string]any{
			"name": userName,
			"uuid": uuid,
		}
		if flow != "none" {
			if flow == "" {
				flow = "xtls-rprx-vision"
			}
			user["flow"] = flow
		}
		return map[string]any{
			"type":        "vless",
			"tag":         tag,
			"listen":      listen,
			"listen_port": port,
			"users":       []any{user},
			"tls": map[string]any{
				"enabled":     true,
				"server_name": p.Reality.SNI,
				"reality": map[string]any{
					"enabled": true,
					"handshake": map[string]any{
						"server":      p.Reality.SNI,
						"server_port": 443,
					},
					"private_key": p.Reality.PrivateKey,
					"short_id":    []string{p.Reality.ShortID},
				},
			},
		}
	}

	makeHy2Inbound := func(tag, userName, password string, port int, ignoreClientBW bool) map[string]any {
		hy2TLS := map[string]any{}
		for k, v := range baseTLS {
			hy2TLS[k] = v
		}
		hy2TLS["alpn"] = []string{"h3"}
		ob := map[string]any{
			"type":        "hysteria2",
			"tag":         tag,
			"listen":      listen,
			"listen_port": port,
			"users": []any{map[string]any{
				"name":     userName,
				"password": password,
			}},
			"tls":        hy2TLS,
			"masquerade": hy2StaticMasquerade(),
		}
		if ignoreClientBW {
			ob["ignore_client_bandwidth"] = true
		}
		return ob
	}

	inbounds := []any{}
	if p.UseReality {
		inbounds = append(inbounds, makeRealityInbound("vless-reality", p.Name, p.Reality.UUID, p.Reality.Flow, p.Reality.Port))
	}
	if p.UseHy2 {
		inbounds = append(inbounds, makeHy2Inbound("hysteria2", p.Name, p.Hy2.Password, p.Hy2.Port, false))
	}

	for _, s := range shares {
		if !s.Enabled {
			continue
		}
		if s.Reality != nil && p.UseReality && s.Reality.Port > 0 && s.Reality.UUID != "" {
			inbounds = append(inbounds, makeRealityInbound(
				"vpsladder-share-"+s.ID+"-reality",
				"share-"+s.ID,
				s.Reality.UUID,
				p.Reality.Flow, // N2: 与主节点及 BuildSharePlan 保持一致，避免 Flow="none" 时分享入站与链接错配
				s.Reality.Port,
			))
		}
		if s.Hy2 != nil && p.UseHy2 && s.Hy2.Port > 0 && s.Hy2.Password != "" {
			inbounds = append(inbounds, makeHy2Inbound(
				"vpsladder-share-"+s.ID+"-hy2",
				"share-"+s.ID,
				s.Hy2.Password,
				s.Hy2.Port,
				true, // A4: 分享 HY2 指示客户端改用 BBR，防止 Brutal 挤满 1 vCPU 影响主节点
			))
		}
	}

	cfg := map[string]any{
		"log":      map[string]any{"level": "warn", "timestamp": true},
		"inbounds": inbounds,
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{
			"rules": []any{
				// V9/A2: 先对域名目的地做本地 DNS 解析，再拦截回环、私有网段、链路本地（含云元数据 169.254.169.254）与 CGNAT，
				// 防止分享者通过 IP 字面量或恶意域名（如解析到 127.0.0.1 / 169.254.169.254）穿透隧道做 SSRF。
				map[string]any{"action": "resolve"},
				map[string]any{"ip_is_private": true, "action": "reject"},
				map[string]any{"ip_cidr": []string{"100.64.0.0/10"}, "action": "reject"},
			},
			"final": "direct",
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// DeployWithShares 执行完整部署流程，并在重部署/轮换主凭据时保留已有受控分享入站（B1）。
func DeployWithShares(c *sshx.Client, p model.Plan, hostInfo model.HostInfo, shares []model.ShareRecord, h Hooks) error {
	if h.Line == nil {
		h.Line = func(string) {}
	}

	installed, err := Bootstrap(c, p, h)
	if err != nil {
		return err
	}
	if !installed {
		arch := linuxArch(hostInfo.Arch)
		if arch == "" {
			return fmt.Errorf("远端架构 %q 没有对应的 sing-box 发行包", hostInfo.Arch)
		}
		if err := InstallSingBoxLocally(c, p, arch, h); err != nil {
			return err
		}
	}

	cfg, err := BuildServerConfig(p, shares)
	if err != nil {
		return err
	}
	_, newCfgPath, _ := remotePathsFor(p.EffectiveLayout())
	if h.Line != nil {
		h.Line("上传配置到 " + newCfgPath)
	}
	if err := c.Upload(newCfgPath, cfg, "0600"); err != nil {
		return err
	}

	script := strings.NewReplacer(
		"__PORTS__", strings.Join(p.Ports(), " "),
		"__NAME__", sanitizeName(p.Name),
		"__BBR__", boolWord(p.EnableBBR),
		"__LAYOUT__", p.EffectiveLayout(),
		"__GOMEMLIMIT_LINE__", GoMemLimitLine(hostInfo.MemMB),
	).Replace(applyScript)

	if _, err := c.RunScript(script, 5*time.Minute, h.emit); err != nil {
		return err
	}
	return nil
}

func boolWord(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func sanitizeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" {
		return "node"
	}
	return out
}

func linuxArch(unameM string) string {
	switch strings.TrimSpace(unameM) {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	case "armv7l", "armv7":
		return "armv7"
	case "armv6l", "armv6":
		return "armv6"
	case "i386", "i686":
		return "386"
	case "riscv64":
		return "riscv64"
	}
	return ""
}
