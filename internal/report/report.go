// Package report 生成客户端可导入的产物：URI、Mihomo/Clash 配置、sing-box 客户端配置。
package report

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"vpsladder/internal/model"
)

// URIs 返回可直接导入 Shadowrocket / v2rayNG / NekoBox 的分享链接。
func URIs(p model.Plan) []string {
	host := p.Host
	var out []string
	if p.UseReality {
		fp := p.Reality.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		flow := p.Reality.Flow
		if flow == "" {
			flow = "xtls-rprx-vision"
		}
		q := url.Values{}
		q.Set("encryption", "none")
		q.Set("security", "reality")
		q.Set("sni", p.Reality.SNI)
		q.Set("fp", fp)
		q.Set("pbk", p.Reality.PublicKey)
		q.Set("sid", p.Reality.ShortID)
		q.Set("type", "tcp")
		if flow != "none" {
			q.Set("flow", flow)
		}
		q.Set("headerType", "none")
		u := url.URL{
			Scheme:   "vless",
			User:     url.User(p.Reality.UUID),
			Host:     net.JoinHostPort(host, strconv.Itoa(p.Reality.Port)),
			RawQuery: q.Encode(),
			Fragment: p.Name + "-reality",
		}
		out = append(out, u.String())
	}
	if p.UseHy2 {
		q := url.Values{}
		q.Set("sni", host)
		if p.Hy2.CertSHA256 != "" {
			q.Set("pinSHA256", p.Hy2.CertSHA256)
		} else {
			q.Set("insecure", "1")
		}
		u := url.URL{
			Scheme:   "hysteria2",
			User:     url.User(p.Hy2.Password),
			Host:     net.JoinHostPort(host, strconv.Itoa(p.Hy2.Port)),
			RawQuery: q.Encode(),
			Fragment: p.Name + "-hy2",
		}
		out = append(out, u.String())
	}
	return out
}

// Mihomo 生成 Clash Meta / Mihomo 订阅片段。
func Mihomo(p model.Plan) string {
	var b strings.Builder
	b.WriteString("# 由 vpsladder 生成\n")
	fmt.Fprintf(&b, "# 节点：%s  服务器：%s\n\n", p.Name, p.Host)
	b.WriteString("mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\n\nproxies:\n")
	var names []string

	if p.UseReality {
		fp := p.Reality.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		flow := p.Reality.Flow
		if flow == "" {
			flow = "xtls-rprx-vision"
		}
		n := p.Name + "-reality"
		names = append(names, n)
		fmt.Fprintf(&b, "  - name: %q\n", n)
		b.WriteString("    type: vless\n")
		fmt.Fprintf(&b, "    server: %q\n", p.Host)
		fmt.Fprintf(&b, "    port: %d\n", p.Reality.Port)
		fmt.Fprintf(&b, "    uuid: %q\n", p.Reality.UUID)
		b.WriteString("    network: tcp\n    udp: true\n    tls: true\n")
		if flow != "none" {
			fmt.Fprintf(&b, "    flow: %s\n", yamlScalar(flow))
		}
		fmt.Fprintf(&b, "    servername: %q\n", p.Reality.SNI)
		fmt.Fprintf(&b, "    client-fingerprint: %s\n", yamlScalar(fp))
		b.WriteString("    reality-opts:\n")
		fmt.Fprintf(&b, "      public-key: %q\n", p.Reality.PublicKey)
		fmt.Fprintf(&b, "      short-id: %q\n", p.Reality.ShortID)
	}
	if p.UseHy2 {
		n := p.Name + "-hy2"
		names = append(names, n)
		fmt.Fprintf(&b, "  - name: %q\n", n)
		b.WriteString("    type: hysteria2\n")
		fmt.Fprintf(&b, "    server: %q\n", p.Host)
		fmt.Fprintf(&b, "    port: %d\n", p.Hy2.Port)
		fmt.Fprintf(&b, "    password: %q\n", p.Hy2.Password)
		fmt.Fprintf(&b, "    sni: %q\n", p.Host)
		if p.Hy2.CertSHA256 != "" {
			fmt.Fprintf(&b, "    fingerprint: %q\n", p.Hy2.CertSHA256)
			b.WriteString("    skip-cert-verify: false\n")
		} else {
			b.WriteString("    skip-cert-verify: true\n")
		}
		b.WriteString("    up: \"50 Mbps\"\n    down: \"200 Mbps\"\n")
	}

	b.WriteString("\nproxy-groups:\n")
	b.WriteString("  - name: PROXY\n    type: select\n    proxies:\n")
	for _, n := range names {
		fmt.Fprintf(&b, "      - %q\n", n)
	}
	b.WriteString("      - DIRECT\n\nrules:\n  - MATCH,PROXY\n")
	return b.String()
}

// yamlScalar 对纯字母数字与连字符的值保持裸输出（兼容旧格式），对 YAML 保留字或含其它字符的值自动加双引号转义。
func yamlScalar(s string) string {
	if s == "" {
		return `""`
	}
	switch strings.ToLower(s) {
	case "true", "false", "yes", "no", "on", "off", "y", "n", "null", "~":
		return fmt.Sprintf("%q", s)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return fmt.Sprintf("%q", s)
		}
	}
	return s
}

// SingBoxClient 生成 sing-box 客户端配置（本地 2080 混合端口）。
func SingBoxClient(p model.Plan) ([]byte, error) {
	var outbounds []any
	var tags []string
	if p.UseReality {
		tags = append(tags, "reality")
		fp := p.Reality.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		flow := p.Reality.Flow
		if flow == "" {
			flow = "xtls-rprx-vision"
		}
		ob := map[string]any{
			"type":        "vless",
			"tag":         "reality",
			"server":      p.Host,
			"server_port": p.Reality.Port,
			"uuid":        p.Reality.UUID,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": p.Reality.SNI,
				"utls":        map[string]any{"enabled": true, "fingerprint": fp},
				"reality": map[string]any{
					"enabled":    true,
					"public_key": p.Reality.PublicKey,
					"short_id":   p.Reality.ShortID,
				},
			},
		}
		if flow != "none" {
			ob["flow"] = flow
		}
		outbounds = append(outbounds, ob)
	}
	if p.UseHy2 {
		tags = append(tags, "hy2")
		hy2TLS := map[string]any{
			"enabled":     true,
			"server_name": p.Host,
			"alpn":        []string{"h3"},
		}
		if p.Hy2.CertPinSHA256 != "" {
			hy2TLS["insecure"] = false
			hy2TLS["certificate_public_key_sha256"] = []string{p.Hy2.CertPinSHA256}
		} else {
			hy2TLS["insecure"] = true
		}
		outbounds = append(outbounds, map[string]any{
			"type":        "hysteria2",
			"tag":         "hy2",
			"server":      p.Host,
			"server_port": p.Hy2.Port,
			"password":    p.Hy2.Password,
			"tls":         hy2TLS,
		})
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})
	final := "direct"
	if len(tags) > 0 {
		final = tags[0]
	}
	cfg := map[string]any{
		"log": map[string]any{"level": "info"},
		"inbounds": []any{map[string]any{
			"type":        "mixed",
			"tag":         "mixed-in",
			"listen":      "127.0.0.1",
			"listen_port": 2080,
		}},
		"outbounds": outbounds,
		"route":     map[string]any{"final": final},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// CleanArtifacts 仅清理本工具管理的档案目录中已知的 5 个旧客户端产物，避免协议变更后残留旧凭据文件（R7/H3）。
// 注意：仅应在写入本工具管理的档案目录前显式调用，绝不在用户自定义 -out 导出目录调用。
func CleanArtifacts(dir string) {
	for _, name := range []string{"links.txt", "mihomo.yaml", "sing-box-client.json", "qr-reality.png", "qr-hy2.png"} {
		_ = os.Remove(filepath.Join(dir, name))
	}
}

// Write 把全部产物写入目录，返回文件路径映射（不删除目录中其他既有文件，保护用户自定义 -out 目录）。
func Write(dir string, p model.Plan) (map[string]string, []string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	files := map[string]string{}
	uris := URIs(p)

	if len(uris) > 0 {
		path := filepath.Join(dir, "links.txt")
		if err := os.WriteFile(path, []byte(strings.Join(uris, "\n")+"\n"), 0o600); err != nil {
			return nil, nil, err
		}
		files["links"] = path
	}

	mihomo := filepath.Join(dir, "mihomo.yaml")
	if err := os.WriteFile(mihomo, []byte(Mihomo(p)), 0o600); err != nil {
		return nil, nil, err
	}
	files["mihomo"] = mihomo

	sb, err := SingBoxClient(p)
	if err != nil {
		return nil, nil, err
	}
	sbPath := filepath.Join(dir, "sing-box-client.json")
	if err := os.WriteFile(sbPath, sb, 0o600); err != nil {
		return nil, nil, err
	}
	files["singbox"] = sbPath

	return files, uris, nil
}
