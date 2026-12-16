// Package creds 用密码学随机数生成节点凭据。绝不从可预测的种子派生。
package creds

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
)

const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// UUID 生成 v4 UUID。
func UUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// RealityKeypair 生成 X25519 密钥对，编码为 Xray/sing-box 通用的无填充 URL-safe base64。
func RealityKeypair() (privateKey, publicKey string, err error) {
	curve := ecdh.X25519()
	key, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	priv := base64.RawURLEncoding.EncodeToString(key.Bytes())
	pub := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	return priv, pub, nil
}

// RealityPublicKey 从无填充 URL-safe base64 编码的 X25519 私钥推导对应的公钥（与 RealityKeypair 编码一致）。
func RealityPublicKey(privateKey string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(privateKey)
	if err != nil {
		return "", fmt.Errorf("解码 REALITY 私钥失败：%w", err)
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("REALITY 私钥长度非法（期望 32 字节，实际 %d 字节）", len(raw))
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", fmt.Errorf("无效的 X25519 私钥：%w", err)
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

// ShortID 生成 8 字节十六进制 shortId（REALITY 要求 1-16 个 hex 字符）。
func ShortID() (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// Password 生成指定长度的无偏随机口令，去掉易混淆字符。
func Password(n int) (string, error) {
	if n <= 0 {
		n = 24
	}
	max := big.NewInt(int64(len(alphabet)))
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = alphabet[v.Int64()]
	}
	return string(out), nil
}
