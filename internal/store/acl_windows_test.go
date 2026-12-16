//go:build windows

package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// TestNewRestrictsDataDirACLOnWindows 验证首次创建默认/自定义数据目录时自动收紧 Windows NTFS DACL（SEC-05）。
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
	wantSID := tu.User.Sid.String()
	if !strings.Contains(sddl, "D:P") {
		t.Fatalf("DACL 应受保护以禁用不安全父继承（含 D:P），实际 %q", sddl)
	}
	if !strings.Contains(sddl, wantSID) {
		t.Fatalf("DACL 应允许当前用户 SID %s，实际 %q", wantSID, sddl)
	}
	for _, bad := range []string{";;;WD)", ";;;BU)"} {
		if strings.Contains(sddl, bad) {
			t.Fatalf("收紧后的 DACL 不应包含宽泛授权 %s，实际 %q", bad, sddl)
		}
	}

	// 确认当前用户仍可正常读写
	p := filepath.Join(dir, "profiles", "acl-ok.txt")
	if err := os.WriteFile(p, []byte("ok"), 0o600); err != nil {
		t.Fatalf("收紧 ACL 后应可写入: %v", err)
	}
}
