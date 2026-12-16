package creds

import (
	"crypto/ecdh"
	"encoding/base64"
	"strings"
	"testing"
)

func TestUUIDShape(t *testing.T) {
	a, err := UUID()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := UUID()
	if a == b {
		t.Fatal("两次生成的 UUID 相同")
	}
	if len(a) != 36 {
		t.Fatalf("UUID 长度不对: %s", a)
	}
	if a[14] != '4' {
		t.Fatalf("不是 v4 UUID: %s", a)
	}
	for _, c := range []byte{a[8], a[13], a[18], a[23]} {
		if c != '-' {
			t.Fatalf("分隔符位置不对: %s", a)
		}
	}
}

func TestRealityKeypairDerivesCorrectPublicKey(t *testing.T) {
	priv, pub, err := RealityKeypair()
	if err != nil {
		t.Fatal(err)
	}
	privRaw, err := base64.RawURLEncoding.DecodeString(priv)
	if err != nil {
		t.Fatalf("私钥不是无填充 base64url: %v", err)
	}
	if len(privRaw) != 32 {
		t.Fatalf("X25519 私钥应为 32 字节，实际 %d", len(privRaw))
	}
	key, err := ecdh.X25519().NewPrivateKey(privRaw)
	if err != nil {
		t.Fatal(err)
	}
	want := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	if want != pub {
		t.Fatalf("公钥与私钥不匹配: want %s got %s", want, pub)
	}

	priv2, pub2, _ := RealityKeypair()
	if priv == priv2 || pub == pub2 {
		t.Fatal("两次生成的 REALITY 密钥相同，随机源有问题")
	}

	// v1.6.0: RealityPublicKey 推导必须与 RealityKeypair 输出完全一致
	derived, err := RealityPublicKey(priv)
	if err != nil {
		t.Fatalf("RealityPublicKey 失败: %v", err)
	}
	if derived != pub {
		t.Fatalf("RealityPublicKey 不匹配: want %s got %s", pub, derived)
	}
	if _, err := RealityPublicKey("not-valid-base64!!!"); err == nil {
		t.Fatal("非法 base64 私钥应报错")
	}
	if _, err := RealityPublicKey(base64.RawURLEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("短私钥应报错")
	}
}

func TestShortIDIsHexAndShort(t *testing.T) {
	sid, err := ShortID()
	if err != nil {
		t.Fatal(err)
	}
	if len(sid) == 0 || len(sid) > 16 {
		t.Fatalf("shortId 长度非法: %q", sid)
	}
	for _, c := range sid {
		if !strings.ContainsRune("0123456789abcdef", c) {
			t.Fatalf("shortId 含非 hex 字符: %q", sid)
		}
	}
}

func TestPasswordAvoidsConfusables(t *testing.T) {
	pw, err := Password(32)
	if err != nil {
		t.Fatal(err)
	}
	if len(pw) != 32 {
		t.Fatalf("长度不对: %d", len(pw))
	}
	for _, bad := range []string{"0", "O", "1", "l", "I"} {
		if strings.Contains(pw, bad) {
			t.Fatalf("口令包含易混淆字符 %q: %s", bad, pw)
		}
	}
}
