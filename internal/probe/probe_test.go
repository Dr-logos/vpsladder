package probe

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	raw := `
OS_ID=debian
OS_VERSION=12
OS_NAME="Debian GNU/Linux 12 (bookworm)"
ARCH=x86_64
KERNEL=6.1.0-18-amd64
SYSTEMD=yes
ROOT=yes
PM=apt
HAS_curl=yes
HAS_openssl=yes
HAS_ss=yes
HAS_nginx=no
MEM_MB=1876
DISK_FREE_MB=18234
VIRT=kvm
LOCAL_IPV4=10.0.0.5
PUBLIC_IPV4=203.0.113.9
PUBLIC_IPV6=
IPV6_GLOBAL=no
NAT_LIKELY=yes
TCP443_BUSY=no
UDP443_BUSY=yes
SINGBOX_PATH=
SINGBOX_VERSION=
UFW_ACTIVE=no
FIREWALLD_ACTIVE=no
EXIST_CONFIG=no
EXIST_UNIT=no
DONE=yes
`
	info := Parse(raw)
	if info.OSID != "debian" || info.OSVersion != "12" {
		t.Fatalf("系统信息解析错误: %+v", info)
	}
	if !info.HasSystemd || !info.IsRoot {
		t.Fatal("systemd/root 解析错误")
	}
	if info.PackageManager != "apt" {
		t.Fatalf("包管理器解析错误: %q", info.PackageManager)
	}
	if info.MemMB != 1876 || info.DiskFreeMB != 18234 {
		t.Fatalf("容量解析错误: mem=%d disk=%d", info.MemMB, info.DiskFreeMB)
	}
	if !info.NATLikely {
		t.Fatal("NAT 判断错误")
	}
	if info.TCP443Busy || !info.UDP443Busy {
		t.Fatal("端口占用判断错误")
	}
	if info.HasNginx {
		t.Fatal("nginx 判断错误")
	}
	if info.Raw["DONE"] != "yes" {
		t.Fatal("DONE 未保留在 Raw 里")
	}
}

func TestParseIgnoresNoise(t *testing.T) {
	info := Parse("some banner line\n\nfoo=bar\nBADLINE\nARCH=aarch64\n")
	if info.Arch != "aarch64" {
		t.Fatalf("正常行应被解析: %q", info.Arch)
	}
	if info.Raw["foo"] != "bar" {
		t.Fatal("未知键应保留在 Raw")
	}
}

func TestTargetScriptQuotesCandidates(t *testing.T) {
	s := buildTargetScript([]string{"gateway.icloud.com", "bad host; rm -rf /"})
	if !strings.Contains(s, "for h in gateway.icloud.com 'bad host; rm -rf /'; do") {
		t.Fatalf("候选域名未正确转义:\n%s", s)
	}
}

func TestDetectScriptRejectsEmptyUnitOrConfig(t *testing.T) {
	for _, want := range []string{
		"[ -s /etc/vpsladder/config.json ]",
		"[ -s /etc/systemd/system/vpsladder-sing-box.service ]",
		"grep -q 'managed by vpsladder' /etc/systemd/system/vpsladder-sing-box.service",
		"grep -q '^ExecStart=' /etc/systemd/system/vpsladder-sing-box.service",
		"[ -s /etc/vpsladder/state.json ]",
		`emit VPSLADDER_UNIT_VALID "$VL_UNIT_VALID"`,
	} {
		if !strings.Contains(detectScript, want) {
			t.Fatalf("detect.sh 应校验受管文件非空、含 managed by vpsladder 与 ExecStart= 并输出 VPSLADDER_UNIT_VALID（F1），缺少 %q", want)
		}
	}
}
