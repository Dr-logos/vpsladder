package core

import (
	"encoding/json"
	"fmt"
	"net"

	"vpsladder/internal/model"
)

const (
	// RouteModeRule 智能分流：局域网与国内域名/IP 直连，海外走代理。
	RouteModeRule = "rule"
	// RouteModeGlobal 全局代理：除局域网外全部走代理。
	RouteModeGlobal = "global"
)

// Options 是运行期参数。
type Options struct {
	MixedPort   int    // 本地混合代理端口
	APIPort     int    // clash_api 端口
	APISecret   string // clash_api Bearer 鉴权口令（非空时写入 secret）
	Default     string // 默认节点：hy2 / reality
	RouteMode   string // rule（默认智能分流）| global（全局代理）
	GeoSitePath string // 离线 geosite-cn.srs 路径（rule 模式启用国内域名分流）
	GeoIPPath   string // 离线 geoip-cn.srs 路径（rule 模式启用国内 IP 分流）
	EnableTUN   bool   // 是否启用 TUN 虚拟网卡入站（Windows 需管理员权限 + wintun.dll）
}

// NormalizeRouteMode 规范化分流模式，默认智能分流。
func NormalizeRouteMode(mode string) string {
	if mode == RouteModeGlobal {
		return RouteModeGlobal
	}
	return RouteModeRule
}

// BuildConfig 生成客户端运行配置：本地混合入站 + 可选 TUN 入站 + 节点选择器 + clash_api + 分流与 DNS。
func BuildConfig(p model.Plan, opt Options) ([]byte, error) {
	if opt.MixedPort == 0 {
		opt.MixedPort = 2080
	}
	if opt.APIPort == 0 {
		opt.APIPort = 9090
	}
	if opt.Default == "" {
		opt.Default = "hy2"
	}
	routeMode := NormalizeRouteMode(opt.RouteMode)

	var outbounds []any
	var tags []string

	if p.UseHy2 {
		tags = append(tags, "hy2")
		hy2TLS := map[string]any{
			"enabled":     true,
			"server_name": p.Host,
			"alpn":        []string{"h3"},
		}
		if pin := p.Hy2.CertPinSHA256; pin != "" {
			// 已固定服务端证书公钥指纹，关闭 insecure 防主动 MITM（SEC-02）
			hy2TLS["insecure"] = false
			hy2TLS["certificate_public_key_sha256"] = []string{pin}
		} else {
			hy2TLS["insecure"] = true
		}
		outbounds = append(outbounds, map[string]any{
			"type":          "hysteria2",
			"tag":           "hy2",
			"server":        p.Host,
			"server_port":   p.Hy2.Port,
			"password":      p.Hy2.Password,
			"tcp_fast_open": true,
			"tls":           hy2TLS,
		})
	}
	if p.UseReality {
		tags = append(tags, "reality")
		fp := p.Reality.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		ob := map[string]any{
			"type":          "vless",
			"tag":           "reality",
			"server":        p.Host,
			"server_port":   p.Reality.Port,
			"uuid":          p.Reality.UUID,
			"tcp_fast_open": true,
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
		flow := p.Reality.Flow
		if flow == "" {
			flow = "xtls-rprx-vision"
		}
		if flow != "none" {
			ob["flow"] = flow
		}
		outbounds = append(outbounds, ob)
	}
	if len(tags) == 0 {
		return nil, fmt.Errorf("节点没有任何可用协议")
	}

	def := opt.Default
	valid := false
	for _, t := range tags {
		if t == def {
			valid = true
		}
	}
	if !valid {
		def = tags[0]
	}

	// selector 放在具体节点之后，运行时可经 clash_api 热切换
	outbounds = append(outbounds,
		map[string]any{
			"type":      "selector",
			"tag":       "proxy",
			"outbounds": tags,
			"default":   def,
		},
		map[string]any{"type": "direct", "tag": "direct"},
	)

	inbounds := []any{
		map[string]any{
			"type":        "mixed",
			"tag":         "mixed-in",
			"listen":      "127.0.0.1",
			"listen_port": opt.MixedPort,
		},
	}
	if opt.EnableTUN {
		// 排除常见局域网、链路本地与虚拟网卡网段（含 Radmin VPN 26.0.0.0/8），
		// 让本地与 VPN 流量原路走 Windows 内核栈，避免多网卡下 direct 路由冲突。
		exclude := []string{
			"10.0.0.0/8",
			"172.16.0.0/12",
			"192.168.0.0/16",
			"169.254.0.0/16",
			"100.64.0.0/10",
			"26.0.0.0/8",
			"fc00::/7",
			"fe80::/10",
		}
		// 节点自身地址同样排除：本机可能还跑着别的代理客户端（如 hysteria）直连同一个 VPS，
		// 它们的长连接一旦被 TUN 劫持再经代理转发，源端点变化会被服务端当作新连接而断开。
		if ip := net.ParseIP(p.Host); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				exclude = append(exclude, v4.String()+"/32")
			} else {
				exclude = append(exclude, ip.String()+"/128")
			}
		}
		inbounds = append(inbounds, map[string]any{
			"type":                  "tun",
			"tag":                   "tun-in",
			"interface_name":        "vpsladder-tun",
			"address":               []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
			"mtu":                   1360,
			"auto_route":            true,
			"strict_route":          false,
			"stack":                 "mixed",
			"route_exclude_address": exclude,
		})
	}

	clashAPI := map[string]any{
		"external_controller": fmt.Sprintf("127.0.0.1:%d", opt.APIPort),
	}
	if opt.APISecret != "" {
		clashAPI["secret"] = opt.APISecret
	}

	useCNRules := routeMode == RouteModeRule && (opt.GeoSitePath != "" || opt.GeoIPPath != "")
	hasGeoSite := routeMode == RouteModeRule && opt.GeoSitePath != ""
	hasGeoIP := routeMode == RouteModeRule && opt.GeoIPPath != ""

	ipv4Only := opt.EnableTUN && !p.ListenIPv6
	dnsCfg, defaultResolver := buildDNSSection(p.Host, hasGeoSite, ipv4Only)
	routeCfg := buildRouteSection(useCNRules, hasGeoSite, hasGeoIP, opt.GeoSitePath, opt.GeoIPPath, defaultResolver)

	cfg := map[string]any{
		"log": map[string]any{"level": "warn", "timestamp": true},
		"experimental": map[string]any{
			"clash_api": clashAPI,
		},
		"inbounds":  inbounds,
		"dns":       dnsCfg,
		"outbounds": outbounds,
		"route":     routeCfg,
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// buildDNSSection 生成 DNS 分流配置并返回 route.default_domain_resolver 使用的 tag。
//
// 策略：
// - 海外域名统一走 DoH（1.1.1.1 经 proxy），防止本地 DNS 污染与泄漏；
// - 智能分流模式下，命中 geosite-cn 的国内域名走国内 DNS（223.5.5.5）保证国内 CDN 就近解析；
// - 服务器地址本身是域名时，为其单独指定系统解析器 local，避免建立代理连接时形成解析死循环。
func buildDNSSection(host string, hasGeoSite, ipv4Only bool) (map[string]any, string) {
	isIP := net.ParseIP(host) != nil
	servers := []any{
		map[string]any{"type": "https", "tag": "remote", "server": "1.1.1.1", "detour": "proxy"},
	}
	var rules []any

	if !isIP {
		servers = append(servers, map[string]any{"type": "local", "tag": "local"})
		rules = append(rules, map[string]any{
			"domain": []string{host},
			"server": "local",
		})
	}
	if hasGeoSite {
		servers = append(servers, map[string]any{"type": "udp", "tag": "cn", "server": "223.5.5.5"})
		rules = append(rules, map[string]any{
			"rule_set": []string{"geosite-cn"},
			"server":   "cn",
		})
	}

	// 服务器是域名或开启直连分流时，default_domain_resolver 用 local/cn 避免直连出站触发循环
	defaultResolver := "remote"
	if !isIP {
		defaultResolver = "local"
	} else if hasGeoSite {
		defaultResolver = "cn"
	}

	strategy := "prefer_ipv4"
	if ipv4Only {
		strategy = "ipv4_only"
	}
	dns := map[string]any{
		"servers":        servers,
		"final":          "remote",
		"strategy":       strategy,
		"cache_capacity": 1024,
	}
	if len(rules) > 0 {
		dns["rules"] = rules
	}
	return dns, defaultResolver
}

func buildRouteSection(useCNRules, hasGeoSite, hasGeoIP bool, geoSitePath, geoIPPath, defaultResolver string) map[string]any {
	rules := []any{
		map[string]any{"action": "sniff", "timeout": "300ms"},
		map[string]any{"protocol": "dns", "action": "hijack-dns"},
		map[string]any{"ip_is_private": true, "outbound": "direct"},
	}
	var ruleSets []any
	var directTags []string
	if useCNRules {
		if hasGeoSite {
			ruleSets = append(ruleSets, map[string]any{
				"type":   "local",
				"tag":    "geosite-cn",
				"format": "binary",
				"path":   geoSitePath,
			})
			directTags = append(directTags, "geosite-cn")
		}
		if hasGeoIP {
			ruleSets = append(ruleSets, map[string]any{
				"type":   "local",
				"tag":    "geoip-cn",
				"format": "binary",
				"path":   geoIPPath,
			})
			directTags = append(directTags, "geoip-cn")
		}
		if len(directTags) > 0 {
			rules = append(rules, map[string]any{
				"rule_set": directTags,
				"outbound": "direct",
			})
		}
	}

	route := map[string]any{
		"rules":                   rules,
		"final":                   "proxy",
		"auto_detect_interface":   true,
		"default_domain_resolver": defaultResolver,
	}
	if len(ruleSets) > 0 {
		route["rule_set"] = ruleSets
	}
	return route
}
