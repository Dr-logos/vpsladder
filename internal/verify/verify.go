// Package verify 做双端验证：远端看服务与监听，本机对 REALITY 做真实 TLS 握手。
package verify

import (
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"vpsladder/internal/model"
	"vpsladder/internal/sshx"
)

// Remote 复查服务状态与端口监听。
func Remote(c *sshx.Client, p model.Plan) (map[string]string, error) {
	res := map[string]string{}
	script := buildRemoteScript(p)
	out, err := c.RunScript(script, 60*time.Second, nil)
	if err != nil {
		return res, err
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		i := strings.Index(line, "=")
		if i <= 0 {
			continue
		}
		res[line[:i]] = line[i+1:]
	}
	if res["ACTIVE"] != "active" {
		return res, fmt.Errorf("sing-box 未处于 active 状态（当前：%s）", orDash(res["ACTIVE"]))
	}
	return res, nil
}

func buildRemoteScript(p model.Plan) string {
	var ports []string
	for _, entry := range p.Ports() {
		ports = append(ports, strings.SplitN(entry, "/", 2)[0])
	}
	var b strings.Builder
	b.WriteString("LC_ALL=C\n")
	switch p.Layout {
	case model.LayoutIsolated:
		b.WriteString("UNIT=vpsladder-sing-box\nCFG=/etc/vpsladder/config.json\nBIN=/usr/local/bin/vpsladder-sing-box\n[ -x \"$BIN\" ] || BIN=\"$(command -v sing-box 2>/dev/null || echo sing-box)\"\n")
	case model.LayoutLegacy:
		b.WriteString("UNIT=sing-box\nCFG=/etc/sing-box/config.json\nBIN=\"$(command -v sing-box 2>/dev/null || echo sing-box)\"\n")
	default:
		// 旧档案未记录 layout 时自动按远端实际非空布局识别
		b.WriteString("if [ -s /etc/systemd/system/vpsladder-sing-box.service ] || [ -s /etc/vpsladder/config.json ]; then\n")
		b.WriteString("  UNIT=vpsladder-sing-box\n  CFG=/etc/vpsladder/config.json\n  BIN=/usr/local/bin/vpsladder-sing-box\n  [ -x \"$BIN\" ] || BIN=\"$(command -v sing-box 2>/dev/null || echo sing-box)\"\n")
		b.WriteString("else\n")
		b.WriteString("  UNIT=sing-box\n  CFG=/etc/sing-box/config.json\n  BIN=\"$(command -v sing-box 2>/dev/null || echo sing-box)\"\n")
		b.WriteString("fi\n")
	}
	b.WriteString("printf 'UNIT=%s\\n' \"$UNIT\"\n")
	b.WriteString("printf 'CONFIG=%s\\n' \"$CFG\"\n")
	b.WriteString("printf 'ACTIVE=%s\\n' \"$(systemctl is-active \"$UNIT\" 2>/dev/null)\"\n")
	b.WriteString("printf 'VERSION=%s\\n' \"$(\"$BIN\" version 2>/dev/null | head -n 1)\"\n")
	b.WriteString("printf 'CHECK=%s\\n' \"$(\"$BIN\" check -c \"$CFG\" >/dev/null 2>&1 && echo ok || echo bad)\"\n")
	for _, port := range ports {
		fmt.Fprintf(&b, "printf 'LISTEN_%s=%%s\\n' \"$(ss -H -lntu 2>/dev/null | awk '{print $1\",\"$5}' | grep -c ':%s$')\"\n", port, port)
	}
	b.WriteString("printf 'STATE=%s\\n' \"$(cat /etc/vpsladder/state.json 2>/dev/null | tr -d '\\n')\"\n")
	return b.String()
}

func orDash(s string) string {
	if s == "" {
		return "未返回"
	}
	return s
}

// Reality 在本机对 REALITY 入站做一次完整 TLS 握手。
// 握手目标被透传后，客户端应看到伪装域名（如 gateway.icloud.com）的真实证书链。
func Reality(host, sni string, port int, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: timeout}

	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName: sni,
		MinVersion: tls.VersionTLS13,
	})
	if err == nil {
		conn.Close()
		return nil
	}

	// 再用跳过校验的方式探一次，用于区分"端口不通"和"证书链不符"
	conn2, err2 := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName:         sni,
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
	})
	if err2 != nil {
		return fmt.Errorf("REALITY 握手失败：%v（端口 %d 可能没放行，或 sing-box 未监听）", err2, port)
	}
	state := conn2.ConnectionState()
	peer := ""
	if len(state.PeerCertificates) > 0 {
		peer = state.PeerCertificates[0].Subject.CommonName
	}
	conn2.Close()
	return fmt.Errorf("能握手但证书链校验未通过：%v（对端证书 CN=%s，期望 SNI=%s）", err, peer, sni)
}
