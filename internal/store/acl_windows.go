//go:build windows

package store

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// RestrictDirToOwner 将数据目录的 NTFS DACL 收紧为仅当前用户、SYSTEM 与 Administrators 可访问（SEC-05）。
// 使用 PROTECTED_DACL_SECURITY_INFORMATION 禁用不安全的父目录权限继承，同时以 OICI 向下继承至子目录与文件。
func RestrictDirToOwner(dir string) error {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sddl := fmt.Sprintf("D:P(A;OICI;FA;;;%s)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", tu.User.Sid.String())
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}
