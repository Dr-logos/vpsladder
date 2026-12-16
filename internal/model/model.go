// Package model 定义贯穿全流程的数据结构：连接参数、主机探测结果、部署计划与本地档案。
package model

import (
	"strconv"
	"time"
)

// AuthKind 标记 SSH 认证方式。
type AuthKind string

const (
	AuthPassword AuthKind = "password"
	AuthKey      AuthKind = "key"
)

// Connection 是用户输入的四个字段加上可选的认证细节。
type Connection struct {
	Name string   `json:"name"`
	Host string   `json:"host"`
	Port int      `json:"ssh_port"`
	User string   `json:"user"`
	Auth AuthKind `json:"auth"`

	Password   string `json:"password,omitempty"`
	KeyPath    string `json:"key_path,omitempty"`
	KeyInline  string `json:"key_inline,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
}

// HostInfo 是远端探测脚本回传的原始事实。
type HostInfo struct {
	OSID           string `json:"os_id"`
	OSVersion      string `json:"os_version"`
	OSName         string `json:"os_name"`
	Arch           string `json:"arch"`
	Kernel         string `json:"kernel"`
	Virt           string `json:"virt"`
	HasSystemd     bool   `json:"has_systemd"`
	PackageManager string `json:"package_manager"`
	HasCurl        bool   `json:"has_curl"`
	HasOpenSSL     bool   `json:"has_openssl"`
	HasSS          bool   `json:"has_ss"`
	HasNginx       bool   `json:"has_nginx"`
	IsRoot         bool   `json:"is_root"`

	MemMB      int `json:"mem_mb"`
	DiskFreeMB int `json:"disk_free_mb"`

	LocalIPv4  string `json:"local_ipv4"`
	PublicIPv4 string `json:"public_ipv4"`
	PublicIPv6 string `json:"public_ipv6"`
	IPv6Global bool   `json:"ipv6_global"`
	NATLikely  bool   `json:"nat_likely"`
	TCP443Busy bool   `json:"tcp443_busy"`
	UDP443Busy bool   `json:"udp443_busy"`

	SingBoxPath    string `json:"singbox_path"`
	SingBoxVersion string `json:"singbox_version"`

	// 机器上已有的其他代理相关事实（只读，用于判断能不能安全部署）
	ProxyBins      map[string]string `json:"proxy_bins,omitempty"`
	ListeningPorts []string          `json:"listening_ports,omitempty"`
	RunningUnits   []string          `json:"running_units,omitempty"`
	StatePorts     []string          `json:"state_ports,omitempty"` // 上次由本工具部署占用的端口

	UFWActive       bool `json:"ufw_active"`
	FirewalldActive bool `json:"firewalld_active"`

	Raw map[string]string `json:"raw,omitempty"`
}

// Source 标记节点来源：空或 "ssh" 表示通过 SSH 自行部署；"link" 表示从分享链接纯本地导入。
const (
	SourceSSH  = "ssh"
	SourceLink = "link"
)

// 远端部署布局：isolated 为独立共存布局（默认），legacy 为兼容 v1.3.x 旧版布局。
const (
	LayoutIsolated = "isolated"
	LayoutLegacy   = "legacy"
)

// RealityConfig 是 VLESS-REALITY 入站的完整参数。
type RealityConfig struct {
	UUID        string `json:"uuid"`
	PrivateKey  string `json:"private_key"`
	PublicKey   string `json:"public_key"`
	ShortID     string `json:"short_id"`
	SNI         string `json:"sni"`
	Port        int    `json:"port"`
	Flow        string `json:"flow,omitempty"`        // 空默认 xtls-rprx-vision；"none" 表示不启用 flow
	Fingerprint string `json:"fingerprint,omitempty"` // 空默认 chrome
}

// Hy2Config 是 Hysteria2 入站的完整参数。
type Hy2Config struct {
	Password      string `json:"password"`
	Port          int    `json:"port"`
	CertPinSHA256 string `json:"cert_pin_sha256,omitempty"` // 服务端证书 SPKI 的 SHA-256（Base64，sing-box 固定用）
	CertSHA256    string `json:"cert_sha256,omitempty"`     // 服务端证书 DER 的 SHA-256（十六进制，URI pinSHA256 / Mihomo fingerprint 用）
}

// Plan 是一次部署的最终方案。
type Plan struct {
	Name       string        `json:"name"`
	Host       string        `json:"host"`
	Layout     string        `json:"layout,omitempty"` // isolated（默认独立共存）| legacy（兼容旧版）
	UseReality bool          `json:"use_reality"`
	UseHy2     bool          `json:"use_hy2"`
	Reality    RealityConfig `json:"reality"`
	Hy2        Hy2Config     `json:"hy2"`
	EnableBBR  bool          `json:"enable_bbr"`
	ListenIPv6 bool          `json:"listen_ipv6"`
}

// EffectiveLayout 返回规范化远端布局；未指定时默认返回 isolated。
func (p Plan) EffectiveLayout() string {
	if p.Layout == LayoutLegacy {
		return LayoutLegacy
	}
	return LayoutIsolated
}

// Ports 返回需要放行的端口表达式，例如 ["443/tcp", "443/udp"]。
func (p Plan) Ports() []string {
	var out []string
	if p.UseReality {
		out = append(out, strconv.Itoa(p.Reality.Port)+"/tcp")
	}
	if p.UseHy2 {
		out = append(out, strconv.Itoa(p.Hy2.Port)+"/udp")
	}
	return out
}

// Profile 是保存在本机的一份部署档案。
type Profile struct {
	Source     string            `json:"source,omitempty"`   // "" / "ssh" = 自己部署或 SSH 挂接；"link" = 分享链接导入
	Attached   bool              `json:"attached,omitempty"` // true = 通过 v1.6.0 挂接（Attach）建档（Source 仍为 "ssh"）
	Connection Connection        `json:"connection"`
	Plan       Plan              `json:"plan"`
	HostInfo   HostInfo          `json:"host_info,omitempty"`
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
	Files      map[string]string `json:"files,omitempty"`
	URIs       []string          `json:"uris,omitempty"`
	Verify     map[string]string `json:"verify,omitempty"`
}

// EffectiveSource 返回规范化的节点来源（空值按 "ssh" 处理，向后兼容旧档案）。
func (p Profile) EffectiveSource() string {
	if p.Source == SourceLink {
		return SourceLink
	}
	return SourceSSH
}

// IsImported 判断节点是否为分享链接导入的纯本地节点（无远端 SSH 管理权限）。
func (p Profile) IsImported() bool {
	return p.Source == SourceLink
}
