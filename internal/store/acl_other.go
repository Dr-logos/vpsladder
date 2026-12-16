//go:build !windows

package store

// RestrictDirToOwner 在非 Windows 平台由 0700 目录权限保证单用户访问。
func RestrictDirToOwner(_ string) error { return nil }
