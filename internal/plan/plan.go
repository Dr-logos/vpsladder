// Package plan 把用户意图 + 远端事实转换成可执行的部署方案。
package plan

import (
	"fmt"
	"strings"

	"vpsladder/internal/creds"
	"vpsladder/internal/model"
)

// Options 是用户在命令行上给出的规划偏好。
type Options struct {
	Protocols   []string // reality / hy2，空表示全开
	RealityPort int
	Hy2Port     int
	SNI         string
	NoBBR       bool
	Layout      string // isolated（默认独立共存）| legacy（兼容旧版）
	// Previous 非空时沿用其凭据与端口：重部署不改变客户端已保存的配置
	Previous *model.Plan
	// RotateMainOnly 为 true 且 Previous 非空时（V12）：仅轮换主 REALITY UUID 与主 Hysteria2 密码，
	// 保留 REALITY X25519 密钥对、ShortID、SNI、端口与证书固定指纹，使已发出的受控分享链接全部继续可用。
	RotateMainOnly bool
}

var (
	tcpFallback = []int{8443, 2053, 2083, 2087, 2096, 9443, 4443}
	udpFallback = []int{8443, 8444, 2096, 4443, 2053}
)

// Normalize 解析协议列表。
func Normalize(protocols []string) (useReality, useHy2 bool, err error) {
	if len(protocols) == 0 {
		return true, true, nil
	}
	seen := map[string]bool{}
	for _, raw := range protocols {
		for _, one := range strings.Split(raw, ",") {
			p := strings.ToLower(strings.TrimSpace(one))
			switch p {
			case "", "all":
				seen["reality"] = true
				seen["hy2"] = true
			case "reality", "vless", "vless-reality":
				seen["reality"] = true
			case "hy2", "hysteria2":
				seen["hy2"] = true
			default:
				return false, false, fmt.Errorf("未知协议 %q，可选值：reality、hy2、all", one)
			}
		}
	}
	return seen["reality"], seen["hy2"], nil
}

// Build 生成部署方案。sshPort 用于避开 SSH 自身端口。
func Build(name, host string, info model.HostInfo, sshPort int, opt Options) (model.Plan, error) {
	useReality, useHy2, err := Normalize(opt.Protocols)
	if err != nil {
		return model.Plan{}, err
	}
	occupied := occupiedSet(info)
	layout := opt.Layout
	if layout != model.LayoutLegacy {
		layout = model.LayoutIsolated
	}
	p := model.Plan{
		Name:       name,
		Host:       host,
		Layout:     layout,
		UseReality: useReality,
		UseHy2:     useHy2,
		EnableBBR:  !opt.NoBBR,
		ListenIPv6: info.IPv6Global,
	}

	if useReality {
		port, err := pickPort("REALITY", "tcp", opt.RealityPort, 443, tcpFallback, sshPort, occupied)
		if err != nil {
			return model.Plan{}, err
		}
		// 重部署时沿用旧凭据与端口；V12 轮换主凭据时保留 REALITY 密钥对/ShortID/SNI 仅更换主 UUID，不使已发出的 REALITY 分享链接失效
		if prev := opt.Previous; prev != nil && prev.UseReality && prev.Reality.UUID != "" && prev.Reality.PrivateKey != "" {
			sni := strings.TrimSpace(opt.SNI)
			if sni == "" {
				sni = prev.Reality.SNI
			}
			if sni == "" {
				sni = "gateway.icloud.com"
			}
			if prevPort := prev.Reality.Port; opt.RealityPort == 0 && prevPort != 0 && !occupied[fmt.Sprintf("%d/tcp", prevPort)] {
				port = prevPort
			}
			uuid := prev.Reality.UUID
			if opt.RotateMainOnly {
				uuid, err = creds.UUID()
				if err != nil {
					return model.Plan{}, err
				}
			}
			pub := prev.Reality.PublicKey
			if pub == "" {
				if derived, derr := creds.RealityPublicKey(prev.Reality.PrivateKey); derr == nil {
					pub = derived
				}
			}
			p.Reality = model.RealityConfig{
				UUID:        uuid,
				PrivateKey:  prev.Reality.PrivateKey,
				PublicKey:   pub,
				ShortID:     prev.Reality.ShortID,
				SNI:         sni,
				Port:        port,
				Flow:        prev.Reality.Flow,
				Fingerprint: prev.Reality.Fingerprint,
			}
		} else {
			uuid, err := creds.UUID()
			if err != nil {
				return model.Plan{}, err
			}
			priv, pub, err := creds.RealityKeypair()
			if err != nil {
				return model.Plan{}, err
			}
			sid, err := creds.ShortID()
			if err != nil {
				return model.Plan{}, err
			}
			sni := strings.TrimSpace(opt.SNI)
			if sni == "" {
				sni = "gateway.icloud.com"
			}
			p.Reality = model.RealityConfig{
				UUID:       uuid,
				PrivateKey: priv,
				PublicKey:  pub,
				ShortID:    sid,
				SNI:        sni,
				Port:       port,
			}
		}
	}

	if useHy2 {
		port, err := pickPort("Hysteria2", "udp", opt.Hy2Port, 443, udpFallback, sshPort, occupied)
		if err != nil {
			return model.Plan{}, err
		}
		if prev := opt.Previous; prev != nil && prev.UseHy2 && prev.Hy2.Password != "" {
			if prevPort := prev.Hy2.Port; opt.Hy2Port == 0 && prevPort != 0 && !occupied[fmt.Sprintf("%d/udp", prevPort)] {
				port = prevPort
			}
			pw := prev.Hy2.Password
			if opt.RotateMainOnly {
				pw, err = creds.Password(24)
				if err != nil {
					return model.Plan{}, err
				}
			}
			p.Hy2 = model.Hy2Config{
				Password:      pw,
				Port:          port,
				CertPinSHA256: prev.Hy2.CertPinSHA256,
				CertSHA256:    prev.Hy2.CertSHA256,
			}
		} else {
			pw, err := creds.Password(24)
			if err != nil {
				return model.Plan{}, err
			}
			p.Hy2 = model.Hy2Config{Password: pw, Port: port}
		}
	}
	return p, nil
}

// occupiedSet 把远端监听快照转成 "端口/协议" 集合。
// 由本工具上次部署占用的端口会从集合里剔除：重跑时应当复用，否则节点会被挪到其他端口。
func occupiedSet(info model.HostInfo) map[string]bool {
	m := map[string]bool{}
	for _, e := range info.ListeningPorts {
		m[strings.TrimSpace(e)] = true
	}
	// 旧版探测脚本只有 443 的布尔值，兜底兼容
	if info.TCP443Busy {
		m["443/tcp"] = true
	}
	if info.UDP443Busy {
		m["443/udp"] = true
	}
	for _, e := range info.StatePorts {
		delete(m, strings.TrimSpace(e))
	}
	return m
}

func pickPort(label, proto string, requested, preferred int, fallback []int, sshPort int, occupied map[string]bool) (int, error) {
	if requested > 0 {
		if err := validPort(requested, sshPort); err != nil {
			return 0, fmt.Errorf("%s 端口 %d 不可用：%w", label, requested, err)
		}
		if occupied[fmt.Sprintf("%d/%s", requested, proto)] {
			return 0, fmt.Errorf("%s 端口 %d/%s 已被占用，换一个或先停掉占用的服务", label, requested, proto)
		}
		return requested, nil
	}
	cands := append([]int{preferred}, fallback...)
	for _, c := range cands {
		if c == sshPort {
			continue
		}
		if occupied[fmt.Sprintf("%d/%s", c, proto)] {
			continue
		}
		return c, nil
	}
	return 0, fmt.Errorf("%s 找不到空闲的 %s 端口", label, proto)
}

func validPort(p, sshPort int) error {
	if p < 1 || p > 65535 {
		return fmt.Errorf("端口必须落在 1-65535")
	}
	if p == sshPort {
		return fmt.Errorf("与 SSH 端口冲突")
	}
	return nil
}
