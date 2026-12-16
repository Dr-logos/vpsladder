package sshx

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"vpsladder/internal/model"
)

func connWith(inline, keyPath, password string) model.Connection {
	return model.Connection{Name: "t", Host: "h", Port: 22, User: "root", KeyInline: inline, KeyPath: keyPath, Password: password}
}

func newPubKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestKnownHostsTOFU(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_hosts.json")
	kh, err := LoadKnownHosts(path)
	if err != nil {
		t.Fatal(err)
	}
	k1 := newPubKey(t)

	isNew, err := kh.Check("203.0.113.9:22", k1, false)
	if err != nil || !isNew {
		t.Fatalf("首次连接应记录并放行: isNew=%v err=%v", isNew, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("指纹库文件没有落盘")
	}

	reloaded, err := LoadKnownHosts(path)
	if err != nil {
		t.Fatal(err)
	}
	isNew2, err := reloaded.Check("203.0.113.9:22", k1, false)
	if err != nil || isNew2 {
		t.Fatalf("第二次连接应命中已知指纹: isNew=%v err=%v", isNew2, err)
	}

	k2 := newPubKey(t)
	if _, err := reloaded.Check("203.0.113.9:22", k2, false); err == nil {
		t.Fatal("指纹变化时必须报错")
	} else if !strings.Contains(err.Error(), "指纹") {
		t.Fatalf("错误信息应说明指纹问题: %v", err)
	}

	if _, err := reloaded.Check("203.0.113.9:22", k2, true); err != nil {
		t.Fatalf("insecure 模式应放行: %v", err)
	}

	// 不同主机端口独立记录
	if isNew, err := reloaded.Check("203.0.113.9:2222", k2, false); err != nil || !isNew {
		t.Fatalf("不同端口应独立记录: isNew=%v err=%v", isNew, err)
	}
}

func TestParsePrivateKeyEncrypted(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "test", []byte("s3cret"))
	if err != nil {
		t.Skipf("当前 x/crypto 不支持带口令序列化: %v", err)
	}
	body := pem.EncodeToMemory(block)

	if _, err := parsePrivateKey(body, ""); err == nil {
		t.Fatal("加密私钥缺口令时应报错")
	}
	signer, err := parsePrivateKey(body, "s3cret")
	if err != nil {
		t.Fatalf("口令正确时应解析成功: %v", err)
	}
	if signer == nil {
		t.Fatal("解析出的 signer 为空")
	}
}

func TestAuthMethodsAutoDetect(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}
	inline := string(pem.EncodeToMemory(block))

	methods, err := authMethods(connWith(inline, "", ""))
	if err != nil || len(methods) == 0 {
		t.Fatalf("内联私钥应被识别: %v", err)
	}

	methods, err = authMethods(connWith("", "", "hunter2"))
	if err != nil || len(methods) == 0 {
		t.Fatalf("密码应被识别: %v", err)
	}

	if _, err := authMethods(connWith("", "", "")); err == nil {
		t.Fatal("没有任何凭据时应报错")
	}
}
