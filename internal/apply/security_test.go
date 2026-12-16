package apply

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestParseCertPinsRoundTrip(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "203.0.113.10"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	spki, certHex, err := ParseCertPins(pemBytes)
	if err != nil {
		t.Fatalf("ParseCertPins: %v", err)
	}
	rawSPKI, err := base64.StdEncoding.DecodeString(spki)
	if err != nil || len(rawSPKI) != 32 {
		t.Fatalf("SPKI SHA-256 应为 32 字节 Base64，实际 %q", spki)
	}
	rawCert, err := hex.DecodeString(certHex)
	if err != nil || len(rawCert) != 32 {
		t.Fatalf("Cert SHA-256 应为 64 位十六进制，实际 %q", certHex)
	}
}

func TestCertNamesSanitizesHost(t *testing.T) {
	cn, san := certNames(`$(id);"` + "`whoami`" + `/bad.example.com`)
	for _, bad := range []string{"$", "`", `"`, "'", ";", "/", " "} {
		if strings.Contains(cn, bad) || strings.Contains(san, bad) {
			t.Fatalf("certNames 未过滤非法字符 %q: cn=%q san=%q", bad, cn, san)
		}
	}
}

func TestBootstrapPinsVersionAndUsesMktemp(t *testing.T) {
	if strings.Contains(bootstrapScript, "releases/latest") {
		t.Fatal("bootstrap.sh 不应再动态拉取 releases/latest（SEC-03）")
	}
	if strings.Contains(bootstrapScript, "/tmp/sing-box.tar.gz") {
		t.Fatal("bootstrap.sh 不应使用固定 /tmp/sing-box.tar.gz 路径（SEC-03）")
	}
	if !strings.Contains(bootstrapScript, "mktemp -d") {
		t.Fatal("bootstrap.sh 应使用 mktemp -d 创建临时目录")
	}
	if !strings.Contains(applyScript, "NoNewPrivileges=yes") || !strings.Contains(applyScript, "ProtectSystem=strict") {
		t.Fatal("apply.sh systemd 单元应包含沙箱加固项（SEC-07）")
	}
	if !strings.Contains(applyScript, "User=sing-box") || !strings.Contains(applyScript, "id -gn sing-box") || !strings.Contains(applyScript, "adduser --system --group") || !strings.Contains(applyScript, "chmod 640") {
		t.Fatal("apply.sh systemd 单元应降权至低权 sing-box 用户并动态核实用户组与 640 权限（G2）")
	}
	if !strings.Contains(uninstallScript, "userdel sing-box") {
		t.Fatal("uninstall.sh purge 分支应清理 sing-box 系统账号")
	}
	for _, arch := range []string{"amd64", "arm64", "armv7", "armv6", "386", "riscv64"} {
		h, ok := pinnedSingBoxSHA256[arch]
		if !ok || len(h) != 64 {
			t.Fatalf("缺少架构 %s 的合法 SHA-256 校验和", arch)
		}
	}
}
