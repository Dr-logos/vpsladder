//go:build windows

package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// daclAllowsSID 遍历安全描述符 DACL 中的实际允许 ACE，使用二进制 SID 精确比对，
// 避免 SDDL 字符串别名（如内置管理员 -500 被规范化为 LA）导致字符串匹配误报。
func daclAllowsSID(t *testing.T, sd *windows.SECURITY_DESCRIPTOR, want *windows.SID) bool {
	t.Helper()
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("sd.DACL: %v", err)
	}
	if dacl == nil {
		t.Fatal("DACL 为 nil（完全放开）")
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatalf("GetAce(%d): %v", i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if windows.EqualSid(aceSID, want) {
			return true
		}
	}
	return false
}

// TestNewRestrictsDataDirACLOnWindows 验证首次创建默认/自定义数据目录时自动收紧 Windows NTFS DACL。
func TestNewRestrictsDataDirACLOnWindows(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "custom-home")
	st, err := New(dir)
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	if st.Root != dir {
		t.Fatalf("Root = %q, want %q", st.Root, dir)
	}

	sd, err := windows.GetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo: %v", err)
	}
	sddl := sd.String()
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	if !strings.Contains(sddl, "D:P") {
		t.Fatalf("DACL 应受保护以禁用不安全父继承（含 D:P），实际 %q", sddl)
	}
	if !daclAllowsSID(t, sd, tu.User.Sid) {
		t.Fatalf("DACL 应允许当前用户 SID %s，实际 SDDL %q", tu.User.Sid.String(), sddl)
	}
	for _, wk := range []struct {
		name  string
		kind  windows.WELL_KNOWN_SID_TYPE
		allow bool
	}{
		{"SYSTEM", windows.WinLocalSystemSid, true},
		{"Administrators", windows.WinBuiltinAdministratorsSid, true},
		{"Everyone", windows.WinWorldSid, false},
		{"Users", windows.WinBuiltinUsersSid, false},
	} {
		sid, err := windows.CreateWellKnownSid(wk.kind)
		if err != nil {
			t.Fatalf("CreateWellKnownSid(%s): %v", wk.name, err)
		}
		if got := daclAllowsSID(t, sd, sid); got != wk.allow {
			t.Fatalf("DACL 对 %s 的允许状态 = %v，期望 %v（SDDL=%q）", wk.name, got, wk.allow, sddl)
		}
	}
	for _, bad := range []string{";;;WD)", ";;;BU)"} {
		if strings.Contains(sddl, bad) {
			t.Fatalf("收紧后的 DACL 不应包含宽泛授权 %s，实际 %q", bad, sddl)
		}
	}

	// 回归验证：当进程以内置 Administrator（RID -500，SDDL 规范化为 LA）运行时，
	// daclAllowsSID 仍能经由二进制 SID 比对准确识别授权，不会因 SDDL 别名误报。
	t.Run("BuiltInAdminLAAlias", func(t *testing.T) {
		laSD, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;LA)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
		if err != nil {
			t.Fatalf("SecurityDescriptorFromString(LA): %v", err)
		}
		dacl, _, err := laSD.DACL()
		if err != nil || dacl == nil || dacl.AceCount == 0 {
			t.Fatalf("解析 LA SDDL 的 DACL 失败: err=%v dacl=%v", err, dacl)
		}
		var firstAce *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, 0, &firstAce); err != nil {
			t.Fatalf("GetAce(0): %v", err)
		}
		adminSID := (*windows.SID)(unsafe.Pointer(&firstAce.SidStart))
		if !strings.HasSuffix(adminSID.String(), "-500") {
			t.Fatalf("LA 别名应解析为内置管理员 SID (-500)，实际 %q", adminSID.String())
		}
		if !daclAllowsSID(t, laSD, adminSID) {
			t.Fatalf("daclAllowsSID 应匹配内置管理员 SID %s（SDDL=%q）", adminSID.String(), laSD.String())
		}
	})

	// 确认当前用户仍可正常读写
	p := filepath.Join(dir, "profiles", "acl-ok.txt")
	if err := os.WriteFile(p, []byte("ok"), 0o600); err != nil {
		t.Fatalf("收紧 ACL 后应可写入: %v", err)
	}
}
