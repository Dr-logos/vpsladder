package plan

import (
	"testing"

	"vpsladder/internal/model"
)

func TestNormalize(t *testing.T) {
	cases := []struct {
		in        []string
		wantR, wH bool
		wantErr   bool
	}{
		{nil, true, true, false},
		{[]string{"reality"}, true, false, false},
		{[]string{"hy2"}, false, true, false},
		{[]string{"reality,hy2"}, true, true, false},
		{[]string{"all"}, true, true, false},
		{[]string{"vless"}, true, false, false},
		{[]string{"wireguard"}, false, false, true},
	}
	for _, c := range cases {
		r, h, err := Normalize(c.in)
		if (err != nil) != c.wantErr {
			t.Fatalf("%v: err=%v", c.in, err)
		}
		if err == nil && (r != c.wantR || h != c.wH) {
			t.Fatalf("%v: got reality=%v hy2=%v", c.in, r, h)
		}
	}
}

func TestBuildDefaultUses443(t *testing.T) {
	info := model.HostInfo{}
	p, err := Build("n1", "203.0.113.9", info, 22, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Reality.Port != 443 || p.Hy2.Port != 443 {
		t.Fatalf("默认端口应为 443，实际 TCP=%d UDP=%d", p.Reality.Port, p.Hy2.Port)
	}
	if p.Reality.SNI == "" {
		t.Fatal("SNI 不应为空")
	}
	if p.Reality.UUID == "" || p.Reality.PrivateKey == "" || p.Reality.PublicKey == "" || p.Reality.ShortID == "" {
		t.Fatal("REALITY 凭据不完整")
	}
	if p.Hy2.Password == "" {
		t.Fatal("Hysteria2 口令为空")
	}
	if !p.EnableBBR || p.ListenIPv6 {
		t.Fatalf("默认应开启 BBR、无 IPv6 时不双栈监听: bbr=%v ipv6=%v", p.EnableBBR, p.ListenIPv6)
	}
}

func TestBuildFallsBackWhen443Busy(t *testing.T) {
	info := model.HostInfo{TCP443Busy: true, UDP443Busy: true}
	p, err := Build("n1", "203.0.113.9", info, 22, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Reality.Port == 443 {
		t.Fatal("TCP 443 被占用时不应继续用 443")
	}
	if p.Reality.Port != tcpFallback[0] {
		t.Fatalf("TCP 回退应取 %d，实际 %d", tcpFallback[0], p.Reality.Port)
	}
	if p.Hy2.Port != udpFallback[0] {
		t.Fatalf("UDP 回退应取 %d，实际 %d", udpFallback[0], p.Hy2.Port)
	}
}

func TestBuildAvoidsSSHPort(t *testing.T) {
	info := model.HostInfo{TCP443Busy: true}
	p, err := Build("n1", "203.0.113.9", info, tcpFallback[0], Options{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Reality.Port == tcpFallback[0] {
		t.Fatal("回退端口不应与 SSH 端口相同")
	}
}

func TestBuildRejectsBadCustomPort(t *testing.T) {
	info := model.HostInfo{}
	if _, err := Build("n1", "h", info, 22, Options{RealityPort: 22}); err == nil {
		t.Fatal("自定义端口等于 SSH 端口时应报错")
	}
	if _, err := Build("n1", "h", info, 22, Options{RealityPort: 70000}); err == nil {
		t.Fatal("越界端口应报错")
	}
}

func TestBuildIPv6Listen(t *testing.T) {
	p, err := Build("n1", "h", model.HostInfo{IPv6Global: true}, 22, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !p.ListenIPv6 {
		t.Fatal("有全局 IPv6 时应双栈监听")
	}
}

func TestPorts(t *testing.T) {
	p, err := Build("n1", "h", model.HostInfo{}, 22, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ports := p.Ports()
	if len(ports) != 2 || ports[0] != "443/tcp" || ports[1] != "443/udp" {
		t.Fatalf("端口列表不对: %v", ports)
	}
}

// 真实场景：机器上已有 xray 占 443/tcp、hysteria 占 8443/udp
func TestBuildAvoidsOccupiedPortsFromListenSnapshot(t *testing.T) {
	info := model.HostInfo{
		ListeningPorts: []string{"22/tcp", "443/tcp", "8443/udp"},
		TCP443Busy:     true,
	}
	p, err := Build("n1", "h", info, 22, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Reality.Port == 443 {
		t.Fatal("443/tcp 被占，REALITY 不应继续用 443")
	}
	if p.Reality.Port != 8443 {
		t.Fatalf("REALITY 应回退到 8443/tcp，实际 %d", p.Reality.Port)
	}
	if p.Hy2.Port != 443 {
		t.Fatalf("443/udp 空闲，Hysteria2 应直接用 443，实际 %d", p.Hy2.Port)
	}
}

func TestBuildHy2AvoidsBusyUDP(t *testing.T) {
	info := model.HostInfo{
		ListeningPorts: []string{"22/tcp", "443/tcp", "443/udp", "8443/udp"},
	}
	p, err := Build("n1", "h", info, 22, Options{Protocols: []string{"hy2"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Hy2.Port == 443 || p.Hy2.Port == 8443 {
		t.Fatalf("UDP 443/8443 都被占，应继续回退，实际 %d", p.Hy2.Port)
	}
}

func TestBuildRejectsExplicitOccupiedPort(t *testing.T) {
	info := model.HostInfo{ListeningPorts: []string{"443/tcp"}}
	if _, err := Build("n1", "h", info, 22, Options{RealityPort: 443}); err == nil {
		t.Fatal("显式指定被占用端口时应报错")
	}
}

// 重跑部署：自己上次占的端口不算冲突，必须原样复用
func TestRedeployReusesOwnPorts(t *testing.T) {
	info := model.HostInfo{
		ListeningPorts: []string{"22/tcp", "443/tcp", "443/udp", "8443/tcp", "8443/udp"},
		StatePorts:     []string{"443/udp", "8443/tcp"},
	}
	p, err := Build("n1", "h", info, 22, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Reality.Port != 8443 || p.Hy2.Port != 443 {
		t.Fatalf("重跑应复用 8443/tcp 与 443/udp，实际 reality=%d hy2=%d", p.Reality.Port, p.Hy2.Port)
	}
}

// 别人的端口（xray 443/tcp、旧 hysteria 8443/udp）依然要避开
func TestRedeployStillAvoidsForeignPorts(t *testing.T) {
	info := model.HostInfo{
		ListeningPorts: []string{"443/tcp", "8443/udp"},
		StatePorts:     nil,
	}
	p, err := Build("n1", "h", info, 22, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Reality.Port == 443 {
		t.Fatal("443/tcp 是 xray 的，不能被占")
	}
	if p.Hy2.Port == 8443 {
		t.Fatal("8443/udp 是旧 hysteria 的，不能被占")
	}
}

// V12: RotateMainOnly 仅轮换主 REALITY UUID 与主 Hysteria2 密码，保留 REALITY 密钥对/ShortID/SNI 与端口
func TestBuildRotateMainOnlyPreservesRealityKeypairAndShortID(t *testing.T) {
	info := model.HostInfo{IPv6Global: true}
	orig, err := Build("n1", "203.0.113.9", info, 22, Options{SNI: "gateway.icloud.com"})
	if err != nil {
		t.Fatal(err)
	}
	orig.Hy2.CertPinSHA256 = "PIN-SPKI-B64"
	orig.Hy2.CertSHA256 = "PIN-DER-HEX"

	rot, err := Build("n1", "203.0.113.9", info, 22, Options{
		SNI:            orig.Reality.SNI,
		RealityPort:    orig.Reality.Port,
		Hy2Port:        orig.Hy2.Port,
		Previous:       &orig,
		RotateMainOnly: true,
	})
	if err != nil {
		t.Fatalf("RotateMainOnly Build 失败: %v", err)
	}
	if rot.Reality.UUID == orig.Reality.UUID {
		t.Fatal("V12 轮换后主 REALITY UUID 必须更新")
	}
	if rot.Hy2.Password == orig.Hy2.Password {
		t.Fatal("V12 轮换后主 Hysteria2 密码必须更新")
	}
	if rot.Reality.PrivateKey != orig.Reality.PrivateKey || rot.Reality.PublicKey != orig.Reality.PublicKey {
		t.Fatal("V12 轮换必须保留 REALITY 密钥对，否则已发出的 REALITY 分享链接会全部失效")
	}
	if rot.Reality.ShortID != orig.Reality.ShortID || rot.Reality.SNI != orig.Reality.SNI || rot.Reality.Port != orig.Reality.Port {
		t.Fatalf("V12 轮换必须保留 ShortID/SNI/Port: got=%+v orig=%+v", rot.Reality, orig.Reality)
	}
	if rot.Hy2.Port != orig.Hy2.Port || rot.Hy2.CertPinSHA256 != orig.Hy2.CertPinSHA256 {
		t.Fatalf("V12 轮换必须保留 HY2 端口与证书固定指纹: got=%+v", rot.Hy2)
	}
}
