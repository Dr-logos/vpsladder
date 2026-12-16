//go:build windows

package store

import (
	"encoding/base64"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	secretPrefix            = "dpapi:v1:"
	cryptProtectUIForbidden = 0x1
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

var (
	// SEC-01: 使用 windows.NewLazySystemDLL 强制仅从 System32 加载系统 DLL，防范 CWE-427 DLL 侧加载劫持
	modCrypt32         = windows.NewLazySystemDLL("crypt32.dll")
	modKernel32        = windows.NewLazySystemDLL("kernel32.dll")
	procCryptProtect   = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotect = modCrypt32.NewProc("CryptUnprotectData")
	procLocalFree      = modKernel32.NewProc("LocalFree")
)

func protectSecret(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	raw := []byte(plain)
	in := dataBlob{cbData: uint32(len(raw)), pbData: &raw[0]}
	var out dataBlob
	r1, _, err := procCryptProtect.Call(
		uintptr(unsafe.Pointer(&in)),
		0,
		0,
		0,
		0,
		uintptr(cryptProtectUIForbidden),
		uintptr(unsafe.Pointer(&out)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("DPAPI 加密失败：%w", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	enc := unsafe.Slice(out.pbData, out.cbData)
	cp := make([]byte, len(enc))
	copy(cp, enc)
	return secretPrefix + base64.StdEncoding.EncodeToString(cp), nil
}

func unprotectSecret(stored string) (string, error) {
	if stored == "" || !strings.HasPrefix(stored, secretPrefix) {
		// 兼容旧版明文 profile.json，读取后下次保存自动升级为密文
		return stored, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, secretPrefix))
	if err != nil {
		return "", fmt.Errorf("节点凭据 DPAPI 密文格式损坏（可能被旧版本混用写入，请在当前版本重新部署或刷新挂接）：%w", err)
	}
	if len(raw) == 0 {
		return "", fmt.Errorf("节点凭据仍为空 DPAPI 密文，可能被旧版本混用写入；请在当前版本重新部署或刷新挂接")
	}
	in := dataBlob{cbData: uint32(len(raw)), pbData: &raw[0]}
	var out dataBlob
	r1, _, callErr := procCryptUnprotect.Call(
		uintptr(unsafe.Pointer(&in)),
		0,
		0,
		0,
		0,
		uintptr(cryptProtectUIForbidden),
		uintptr(unsafe.Pointer(&out)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("节点凭据 DPAPI 解密失败（可能来自其他 Windows 账户/机器，或被旧版本混用写入；请在当前版本重新部署或刷新挂接）：%w", callErr)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	dec := unsafe.Slice(out.pbData, out.cbData)
	cp := make([]byte, len(dec))
	copy(cp, dec)
	return string(cp), nil
}
