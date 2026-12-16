package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLooksLikeOurProxy(t *testing.T) {
	cases := []struct {
		name     string
		enable   int
		server   string
		override string
		want     bool
	}{
		{"默认端口匹配", 1, "127.0.0.1:2080", systemProxyOverride, true},
		{"顺延端口匹配", 1, "127.0.0.1:2085", systemProxyOverride, true},
		{"未开启不匹配", 0, "127.0.0.1:2080", systemProxyOverride, false},
		{"其他代理 override 不同", 1, "127.0.0.1:7890", "localhost;127.*;<local>", false},
		{"非回环地址", 1, "192.168.1.2:2080", systemProxyOverride, false},
		{"非法端口 0", 1, "127.0.0.1:0", systemProxyOverride, false},
		{"非法端口超范围", 1, "127.0.0.1:70000", systemProxyOverride, false},
		{"非法端口非数字", 1, "127.0.0.1:abc", systemProxyOverride, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := looksLikeOurProxy(tc.enable, tc.server, tc.override); got != tc.want {
				t.Fatalf("looksLikeOurProxy(%d, %q, %q) = %v, want %v", tc.enable, tc.server, tc.override, got, tc.want)
			}
		})
	}
}

func TestStaleProxyActionMatrix(t *testing.T) {
	if got := staleProxyAction(true, 1, "127.0.0.1:2080", systemProxyOverride); got != "restore" {
		t.Fatalf("有备份且特征匹配应 restore，实际 %q", got)
	}
	if got := staleProxyAction(false, 1, "127.0.0.1:2081", systemProxyOverride); got != "disable" {
		t.Fatalf("无备份但特征匹配应 disable，实际 %q", got)
	}
	if got := staleProxyAction(true, 1, "127.0.0.1:7890", "localhost;<local>"); got != "clear_backup" {
		t.Fatalf("有备份但已换其他代理应仅 clear_backup，实际 %q", got)
	}
	if got := staleProxyAction(false, 0, "", ""); got != "noop" {
		t.Fatalf("无备份且未匹配应 noop，实际 %q", got)
	}
}

func TestTrayCooldownAllow(t *testing.T) {
	base := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	if !trayCooldownAllow(time.Time{}, base, 1500*time.Millisecond) {
		t.Fatal("首次点击应放行")
	}
	if trayCooldownAllow(base, base.Add(800*time.Millisecond), 1500*time.Millisecond) {
		t.Fatal("冷却期内连点应被拦截")
	}
	if !trayCooldownAllow(base, base.Add(1500*time.Millisecond), 1500*time.Millisecond) {
		t.Fatal("冷却期满后应放行")
	}
}

func TestFrontendV1310GuardsAndHints(t *testing.T) {
	idx, err := os.ReadFile(filepath.Join("frontend", "dist", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(idx), `id="resultHint"`) {
		t.Fatal("index.html 缺少 #resultHint 提示占位")
	}

	appJS, err := os.ReadFile(filepath.Join("frontend", "dist", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	appStr := string(appJS)
	for _, needle := range []string{"resetDrawerForm()", "本地已有同名节点", "els.resultHint", "if (!a || guardBusy()) return;"} {
		if !strings.Contains(appStr, needle) {
			t.Fatalf("app.js 缺少期望改动标记：%s", needle)
		}
	}

	proxyJS, err := os.ReadFile(filepath.Join("frontend", "dist", "proxy.js"))
	if err != nil {
		t.Fatal(err)
	}
	proxyStr := string(proxyJS)
	for _, needle := range []string{"st.tunPending", "if (!a || !running || busy) return;"} {
		if !strings.Contains(proxyStr, needle) {
			t.Fatalf("proxy.js 缺少期望改动标记：%s", needle)
		}
	}
}
