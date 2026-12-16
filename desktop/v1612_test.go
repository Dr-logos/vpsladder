package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vpsladder/internal/clash"
	"vpsladder/internal/model"
)

// TestSelfCheckMultiNodeBaselineAndClassification 覆盖 UX-01 / UX-02 / UX-03：
// 多节点运行第 2 个节点时的基准选择、域名解析与 NAT/IPv6 出口判定、以及 Google 204 不再误报红字。
func TestSelfCheckMultiNodeBaselineAndClassification(t *testing.T) {
	profs := []model.Profile{
		{
			Connection: model.Connection{Name: "node-a", Host: "198.51.100.10"},
			Plan:       model.Plan{Name: "node-a", Host: "198.51.100.10"},
		},
		{
			Connection: model.Connection{Name: "node-b", Host: "203.0.113.20"},
			Plan:       model.Plan{Name: "node-b", Host: "203.0.113.20"},
		},
		{
			Connection: model.Connection{Name: "node-domain", Host: "vpn.example.com"},
			Plan:       model.Plan{Name: "node-domain", Host: "vpn.example.com"},
			HostInfo:   model.HostInfo{PublicIPv6: "2001:db8::9"},
		},
	}
	fakeResolver := func(host string) []net.IP {
		if host == "vpn.example.com" {
			return []net.IP{net.ParseIP("203.0.113.55")}
		}
		return nil
	}

	// 场景 1：运行第 2 个节点 node-b，基准必须是 node-b 而非 profs[0] (node-a)
	expProf, expHost, expIPs, others := selectSelfCheckBaseline(profs, "node-b", "node-a", fakeResolver)
	if expProf != "node-b" || expHost != "203.0.113.20" {
		t.Fatalf("UX-01 基准选择错误: prof=%q host=%q", expProf, expHost)
	}
	p2080 := classifyPortCheck(PortCheck{Port: 2080, Listening: true, IP: "203.0.113.20", Google: "204"}, 2080, expProf, expIPs, others)
	if !p2080.OK || p2080.Verdict != "走的是本节点" || p2080.MatchedProfile != "node-b" {
		t.Fatalf("UX-01 2080 判定错误: %+v", p2080)
	}
	p10811 := classifyPortCheck(PortCheck{Port: 10811, Listening: true, IP: "198.51.100.10", Google: "204"}, 2080, expProf, expIPs, others)
	if p10811.OK || p10811.Verdict != "已保存节点" || p10811.MatchedProfile != "node-a" {
		t.Fatalf("其它已保存节点识别错误: %+v", p10811)
	}
	sum, lvl := summarizeSelfCheck([]PortCheck{p10811, p2080}, true, expProf)
	if lvl != "ok" || !strings.Contains(sum, "node-b") || !strings.Contains(sum, "2080") {
		t.Fatalf("UX-01 汇总错误: level=%q summary=%q", lvl, sum)
	}

	// 场景 2：未启动本程序端口，但其它端口（如 10811）拿到 Google 204，汇总必须是 warn 而非红字 bad“没有一条能正常出网”
	sumWarn, lvlWarn := summarizeSelfCheck([]PortCheck{p10811}, true, expProf)
	if lvlWarn != "warn" || strings.Contains(sumWarn, "没有一条能正常出网") {
		t.Fatalf("UX-02 非基准端口 Google 204 通时不应误报红字: level=%q summary=%q", lvlWarn, sumWarn)
	}

	// 场景 3：域名节点与 IPv6/NAT 出口（UX-03）
	expDom, _, expDomIPs, othersDom := selectSelfCheckBaseline(profs, "node-domain", "", fakeResolver)
	pDom := classifyPortCheck(PortCheck{Port: 2080, Listening: true, IP: "203.0.113.55", Google: "204"}, 2080, expDom, expDomIPs, othersDom)
	if !pDom.OK || pDom.Verdict != "走的是本节点" {
		t.Fatalf("UX-03 域名解析出口应匹配本节点: %+v", pDom)
	}
	pV6 := classifyPortCheck(PortCheck{Port: 2080, Listening: true, IP: "2001:db8:0:0::9", Google: "204"}, 2080, expDom, expDomIPs, othersDom)
	if !pV6.OK || pV6.Verdict != "走的是本节点" {
		t.Fatalf("UX-03 IPv6 规范化比对失败: %+v", pV6)
	}
	pNAT := classifyPortCheck(PortCheck{Port: 2080, Listening: true, IP: "198.51.100.99", Google: "204"}, 2080, expDom, expDomIPs, othersDom)
	if !pNAT.OK || pNAT.Verdict != "本机代理可出网" {
		t.Fatalf("UX-03 NAT 出口但本机混合端口 204 通应判定可出网: %+v", pNAT)
	}
	sumNAT, lvlNAT := summarizeSelfCheck([]PortCheck{pNAT}, true, expDom)
	if lvlNAT != "ok" || !strings.Contains(sumNAT, "可正常出网") {
		t.Fatalf("UX-03 NAT 出口汇总错误: level=%q summary=%q", lvlNAT, sumNAT)
	}

	// 场景 4：端口在监听但 Google 全部不通 → 必须是 bad 红字
	pFail := classifyPortCheck(PortCheck{Port: 2080, Listening: true, IP: "198.51.100.99", Google: "失败"}, 2080, expDom, expDomIPs, othersDom)
	sumBad, lvlBad := summarizeSelfCheck([]PortCheck{pFail}, true, expDom)
	if lvlBad != "bad" || !strings.Contains(sumBad, "没有一条能正常出网") {
		t.Fatalf("Google 全不通时应返回 bad: level=%q summary=%q", lvlBad, sumBad)
	}
}

// TestPreferredProfileSelectionAndLastProfilePersistence 覆盖 UX-07 / UX-08：
// 默认节点选择遵循「当前运行 → 上次使用 → 列表首个」，并正确持久化到 settings.json。
func TestPreferredProfileSelectionAndLastProfilePersistence(t *testing.T) {
	profs := []model.Profile{
		{Connection: model.Connection{Name: "alpha"}},
		{Connection: model.Connection{Name: "beta"}},
	}
	if got := preferredProfileName(profs, "beta", "alpha"); got != "beta" {
		t.Fatalf("运行中优先应选 beta，实际 %q", got)
	}
	if got := preferredProfileName(profs, "", "beta"); got != "beta" {
		t.Fatalf("未运行时应优先恢复 lastProfile=beta，实际 %q", got)
	}
	if got := preferredProfileName(profs, "", "deleted-node"); got != "alpha" {
		t.Fatalf("lastProfile 已删除时应回退首个节点 alpha，实际 %q", got)
	}

	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()
	app.saveLastProfile("beta")
	if got := app.LastProfile(); got != "beta" {
		t.Fatalf("LastProfile 持久化读取 = %q，期望 beta", got)
	}
}

// TestStopProxyClearsRuntimeStateAndRejectsProbeDelay 覆盖 UX-11：
// StopProxy 必须彻底清空 apiCli/connList/downSamples/proxyProfile，并使后续 ProbeDelay 报“代理未启动”。
func TestStopProxyClearsRuntimeStateAndRejectsProbeDelay(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VPSLADDER_HOME", home)
	app := NewApp()

	proxyMu.Lock()
	apiCli = clash.NewWithSecret(19090, "dummy-secret")
	proxyProfile = "beta"
	currentNode = "hy2"
	activeNodes = []string{"hy2", "reality"}
	connList = []ConnItem{{Host: "example.com", Up: 10, Down: 20}}
	downSamples = []int64{100, 200}
	proxyMu.Unlock()

	st, err := app.StopProxy()
	if err != nil {
		t.Fatalf("StopProxy: %v", err)
	}
	if st.Running || st.Profile != "" || st.Node != "" || len(st.Nodes) != 0 || len(st.ConnList) != 0 || len(st.Samples) != 0 {
		t.Fatalf("UX-11 StopProxy 后仍有残留运行状态: %+v", st)
	}
	proxyMu.Lock()
	cliAfter := apiCli
	proxyMu.Unlock()
	if cliAfter != nil {
		t.Fatal("UX-11 StopProxy 必须置空 apiCli")
	}
	if _, err := app.ProbeDelay("hy2"); err == nil || !strings.Contains(err.Error(), "未启动") {
		t.Fatalf("UX-11 停止后 ProbeDelay 应报代理未启动，实际 err=%v", err)
	}
	if _, err := app.ProbeAllDelays(); err == nil || !strings.Contains(err.Error(), "未启动") {
		t.Fatalf("UX-11 停止后 ProbeAllDelays 应报代理未启动，实际 err=%v", err)
	}
}

// TestAllocateProxyPortsAlwaysResetsToDefaults 覆盖 UX-12：
// 端口冲突顺延到 2081 后，一旦 2080 释放下次启动必须自动回归 2080，不永久漂移。
func TestAllocateProxyPortsAlwaysResetsToDefaults(t *testing.T) {
	busy2080 := true
	alloc := func(want int) int {
		if want == defaultMixedPort && busy2080 {
			return defaultMixedPort + 1
		}
		return want
	}
	mp1, ap1 := allocateProxyPorts(alloc)
	if mp1 != 2081 || ap1 != 9090 {
		t.Fatalf("首次冲突顺延期望 (2081,9090)，实际 (%d,%d)", mp1, ap1)
	}
	busy2080 = false
	mp2, ap2 := allocateProxyPorts(alloc)
	if mp2 != 2080 || ap2 != 9090 {
		t.Fatalf("UX-12 端口释放后应自动回到默认 (2080,9090)，实际 (%d,%d)", mp2, ap2)
	}
}

// TestV1612AntiRegressionGuards 验证 UX-04/05/06/07/09/13/14 关键结构防回归守卫。
func TestV1612AntiRegressionGuards(t *testing.T) {
	read := func(rel string) string {
		b, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("读取 %s 失败: %v", rel, err)
		}
		return string(b)
	}

	proxySrc := read("proxy.go")
	for _, dead := range []string{"runExitLoop", "detectExit", "ExitIP", "ExitLoc", "ExitIsNode"} {
		if strings.Contains(proxySrc, dead) {
			t.Errorf("UX-04 proxy.go 不应残留无效后台轮询符号 %q", dead)
		}
	}
	if !strings.Contains(proxySrc, "func (a *App) SwitchProxyProfile(") {
		t.Error("UX-09 proxy.go 缺少平滑切换节点方法 SwitchProxyProfile")
	}

	appSrc := read("app.go")
	if strings.Contains(appSrc, "profs[0].Connection.Host") {
		t.Error("UX-01 app.go SelfCheck 不应写死 profs[0].Connection.Host")
	}
	if !strings.Contains(appSrc, "a.restartActiveProfileAfterMutation(") {
		t.Error("UX-13/UX-14 app.go 覆盖部署或轮换凭据缺少自动平滑重启当前代理")
	}
	uninstallIdx := strings.Index(appSrc, "func (a *App) uninstallNode(")
	if uninstallIdx < 0 || !strings.Contains(appSrc[uninstallIdx:uninstallIdx+400], "a.Disconnect()") {
		t.Error("UX-05 uninstallNode 卸载当前运行节点前应调用 a.Disconnect()")
	}

	bundleSrc := read("bundle.go")
	if !strings.Contains(bundleSrc, "a.Disconnect()") {
		t.Error("UX-05 MigrateDataDir 迁移前应调用 a.Disconnect() 释放系统代理")
	}

	traySrc := read("tray.go")
	if strings.Contains(traySrc, "profs[0]") {
		t.Error("UX-07 tray.go 不应写死 profs[0]")
	}

	appJS := read(filepath.Join("frontend", "dist", "app.js"))
	for _, want := range []string{"summaryLevel", "vpsladderSyncNodeState", "vpsladderDelayMap", "resolvePreferredProfile"} {
		if !strings.Contains(appJS, want) {
			t.Errorf("app.js 缺少多节点修复关键逻辑 %q", want)
		}
	}

	proxyJS := read(filepath.Join("frontend", "dist", "proxy.js"))
	for _, want := range []string{"SwitchProxyProfile", "vpsladderSyncNodeState", "showStickyMsg"} {
		if !strings.Contains(proxyJS, want) {
			t.Errorf("proxy.js 缺少多节点修复关键逻辑 %q", want)
		}
	}
}
