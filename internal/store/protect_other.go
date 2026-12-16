//go:build !windows

package store

import "fmt"

const secretPrefix = "dpapi:v1:"

// 非 Windows 平台依靠目录 0700 / 文件 0600 权限保护本地档案；
// O2: 仅当载荷符合完整 Windows DPAPI 块头（16 字节版本+Provider GUID）时才按跨平台密文拒绝，
// 避免误伤非 Windows 下恰好以 "dpapi:v1:" 开头的真实明文口令。
func protectSecret(plain string) (string, error) { return plain, nil }

func unprotectSecret(stored string) (string, error) {
	if looksLikeResidualDPAPICiphertext(stored) {
		return "", fmt.Errorf("节点凭据仍为 Windows DPAPI 密文（当前平台无法解密，或被旧版本混用写入）；请在当前版本重新部署或刷新挂接")
	}
	return stored, nil
}
