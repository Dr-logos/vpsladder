// Package probe 在远端执行只读探测脚本，并把 key=value 输出解析成 HostInfo。
package probe

import (
	_ "embed"
	"fmt"
	"strconv"
	"strings"
	"time"

	"vpsladder/internal/model"
	"vpsladder/internal/sshx"
)

//go:embed detect.sh
var detectScript string

// Detect 采集远端环境事实。
func Detect(c *sshx.Client) (model.HostInfo, error) {
	out, err := c.RunScript(detectScript, 90*time.Second, nil)
	if err != nil {
		return model.HostInfo{}, fmt.Errorf("环境探测失败：%w", err)
	}
	info := Parse(out)
	if info.Raw["DONE"] != "yes" {
		return info, fmt.Errorf("探测脚本未正常结束，输出片段：%s", lastLines(out, 6))
	}
	if !info.HasSystemd {
		return info, fmt.Errorf("远端没有 systemd（%s），本工具依赖 systemd 管理 sing-box 服务", info.OSName)
	}
	if !info.IsRoot {
		return info, fmt.Errorf("远端当前用户不是 root，无法写 /etc/vpsladder 与注册 systemd 服务")
	}
	if info.PackageManager == "unknown" {
		return info, fmt.Errorf("无法识别包管理器（%s），请告知系统版本", info.OSName)
	}
	return info, nil
}

// Parse 把 key=value 行转成 HostInfo。
func Parse(text string) model.HostInfo {
	kv := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "__") {
			continue
		}
		i := strings.IndexByte(line, '=')
		if i <= 0 {
			continue
		}
		kv[line[:i]] = strings.TrimSpace(line[i+1:])
	}
	info := model.HostInfo{
		OSID:            kv["OS_ID"],
		OSVersion:       kv["OS_VERSION"],
		OSName:          kv["OS_NAME"],
		Arch:            kv["ARCH"],
		Kernel:          kv["KERNEL"],
		Virt:            kv["VIRT"],
		HasSystemd:      kv["SYSTEMD"] == "yes",
		PackageManager:  strings.ToLower(kv["PM"]),
		IsRoot:          kv["ROOT"] == "yes",
		HasCurl:         kv["HAS_curl"] == "yes",
		HasOpenSSL:      kv["HAS_openssl"] == "yes",
		HasSS:           kv["HAS_ss"] == "yes",
		HasNginx:        kv["HAS_nginx"] == "yes",
		LocalIPv4:       kv["LOCAL_IPV4"],
		PublicIPv4:      kv["PUBLIC_IPV4"],
		PublicIPv6:      kv["PUBLIC_IPV6"],
		IPv6Global:      kv["IPV6_GLOBAL"] == "yes",
		NATLikely:       kv["NAT_LIKELY"] == "yes",
		TCP443Busy:      kv["TCP443_BUSY"] == "yes",
		UDP443Busy:      kv["UDP443_BUSY"] == "yes",
		SingBoxPath:     kv["SINGBOX_PATH"],
		SingBoxVersion:  kv["SINGBOX_VERSION"],
		UFWActive:       kv["UFW_ACTIVE"] == "yes",
		FirewalldActive: kv["FIREWALLD_ACTIVE"] == "yes",
		MemMB:           atoi(kv["MEM_MB"]),
		DiskFreeMB:      atoi(kv["DISK_FREE_MB"]),
		Raw:             kv,
	}
	for k, v := range kv {
		switch {
		case strings.HasPrefix(k, "PROXYBIN_"):
			if info.ProxyBins == nil {
				info.ProxyBins = map[string]string{}
			}
			info.ProxyBins[strings.TrimPrefix(k, "PROXYBIN_")] = v
		case strings.HasPrefix(k, "LISTEN_"):
			if v == "yes" {
				info.ListeningPorts = append(info.ListeningPorts, strings.TrimPrefix(k, "LISTEN_"))
			}
		case strings.HasPrefix(k, "RUNUNIT_"):
			if v == "yes" {
				info.RunningUnits = append(info.RunningUnits, strings.TrimPrefix(k, "RUNUNIT_"))
			}
		}
	}
	sortStrings(info.ListeningPorts)
	sortStrings(info.RunningUnits)
	if sp := strings.TrimSpace(kv["STATEPORTS"]); sp != "" {
		info.StatePorts = strings.Fields(sp)
		sortStrings(info.StatePorts)
	}
	return info
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func atoi(s string) int {
	v, _ := strconv.Atoi(strings.TrimSpace(s))
	return v
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) <= n {
		return strings.Join(lines, " | ")
	}
	return strings.Join(lines[len(lines)-n:], " | ")
}

// Targets 是 REALITY 伪装目标的候选集：必须是境外、支持 TLS1.3、支持 HTTP/2、不属于被封锁域名。
var Targets = []string{
	"gateway.icloud.com",
	"www.apple.com",
	"www.microsoft.com",
	"www.cloudflare.com",
	"www.lovelive-anime.jp",
	"dl.google.com",
}

// VerifyTargets 在 VPS 侧逐一实测候选目标，返回第一个可用者。
// REALITY 的握手目标必须从服务器视角可达且是真实 TLS1.3 站点，否则客户端握手会失败。
func VerifyTargets(c *sshx.Client, candidates []string) (string, string, error) {
	if len(candidates) == 0 {
		candidates = Targets
	}
	script := buildTargetScript(candidates)
	out, err := c.RunScript(script, 120*time.Second, nil)
	if err != nil {
		return "", "", fmt.Errorf("REALITY 目标探测失败：%w", err)
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 4 && fields[0] == "TARGET_OK" {
			return fields[1], fields[2] + "/" + fields[3], nil
		}
	}
	return "", "", fmt.Errorf("候选 REALITY 目标全部不可用，输出：%s", lastLines(out, 8))
}

func buildTargetScript(candidates []string) string {
	var b strings.Builder
	b.WriteString("LC_ALL=C\n")
	b.WriteString("OK=0\n")
	b.WriteString("for h in")
	for _, h := range candidates {
		b.WriteString(" ")
		b.WriteString(shellSafe(h))
	}
	b.WriteString("; do\n")
	b.WriteString(`  if command -v curl >/dev/null 2>&1; then
    r="$(curl -4 -sS -o /dev/null --max-time 8 --connect-timeout 5 --tlsv1.3 -w '%{http_version}:%{time_total}' "https://$h" 2>/dev/null)"
    hv="$(printf '%s' "$r" | cut -d: -f1)"
    tt="$(printf '%s' "$r" | cut -d: -f2)"
    case "$hv" in
      2) printf 'TARGET_OK %s %s %s\n' "$h" "$hv" "$tt"; OK=1; break ;;
    esac
  fi
`)
	b.WriteString("done\n")
	b.WriteString("[ \"$OK\" = \"1\" ] || printf 'TARGET_FAIL\\n'\n")
	return b.String()
}

func shellSafe(s string) string {
	if strings.ContainsAny(s, " \t\n'\"$`;&|") {
		return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
	}
	return s
}
