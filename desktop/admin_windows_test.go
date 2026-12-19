//go:build windows

package main

import (
	"strings"
	"testing"
)

// TestComposeElevatedArgsEscapesWindowsArgs 验证 UAC 提权重启参数按 Windows 标准规则转义空格、引号与反斜杠。
func TestComposeElevatedArgsEscapesWindowsArgs(t *testing.T) {
	simple := composeElevatedArgs(filterRelaunchArgs([]string{"--minimized", "--evil", "--native-tray-menu"}, true))
	if simple != "--minimized --native-tray-menu --handoff" {
		t.Fatalf("白名单静态参数拼接不符: got=%q", simple)
	}

	tricky := composeElevatedArgs([]string{
		"--flag",
		`C:\Program Files\My App\`,
		`arg with "quotes"`,
		"",
	})
	// 带空格与尾随反斜杠的参数必须用双引号包裹并双写尾反斜杠；内嵌引号必须反斜杠转义；空参数必须输出 ""
	for _, want := range []string{
		`--flag`,
		`"C:\Program Files\My App\\"`,
		`"arg with \"quotes\""`,
		`""`,
	} {
		if !strings.Contains(tricky, want) {
			t.Fatalf("composeElevatedArgs 缺少预期转义片段 %q，实际=%q", want, tricky)
		}
	}
}
