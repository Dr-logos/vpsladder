package apply

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"vpsladder/internal/model"
)

func TestV150LightweightServerConfigAndUnifiedSharesRender(t *testing.T) {
	p := mkPlan(t, false)
	shares := []model.ShareRecord{
		{
			ID:      "s-a1b2c3",
			Label:   "xiaoming",
			Enabled: true,
			Port:    20000,
			Reality: &model.ShareReality{Port: 20000, UUID: "11111111-1111-1111-1111-111111111111"},
			Hy2:     &model.ShareHy2{Port: 20000, Password: "share-hy2-password"},
		},
		{
			ID:      "s-dead00",
			Label:   "paused-user",
			Enabled: false,
			Port:    20001,
			Reality: &model.ShareReality{Port: 20001, UUID: "22222222-2222-2222-2222-222222222222"},
		},
	}

	raw, err := BuildServerConfig(p, shares)
	if err != nil {
		t.Fatalf("BuildServerConfig 失败: %v", err)
	}
	var cfg struct {
		Inbounds []map[string]any `json:"inbounds"`
		Route    struct {
			Rules []map[string]any `json:"rules"`
			Final string           `json:"final"`
		} `json:"route"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("生成配置不是合法 JSON: %v", err)
	}
	// 主节点 2 个 + 已启用分享 2 个（已暂停的 s-dead00 不应进入 config）
	if len(cfg.Inbounds) != 4 {
		t.Fatalf("应包含 4 个入站，实际 %d", len(cfg.Inbounds))
	}

	// A1: 所有 HY2 入站使用本地静态 404 masquerade，不再反代 bing.com
	// A4: 仅分享 HY2 启用 ignore_client_bandwidth: true，主节点不开启
	var mainHy2OK, shareHy2OK, shareRealityOK bool
	for _, ib := range cfg.Inbounds {
		tag, _ := ib["tag"].(string)
		switch tag {
		case "hysteria2":
			masq, ok := ib["masquerade"].(map[string]any)
			if !ok || masq["type"] != "string" || masq["status_code"].(float64) != 404 {
				t.Fatalf("A1 主节点 HY2 应使用静态 404 masquerade 对象，实际 %#v", ib["masquerade"])
			}
			if _, has := ib["ignore_client_bandwidth"]; has {
				t.Fatal("A4 主节点 HY2 不应开启 ignore_client_bandwidth")
			}
			mainHy2OK = true
		case "vpsladder-share-s-a1b2c3-hy2":
			masq, ok := ib["masquerade"].(map[string]any)
			if !ok || masq["type"] != "string" {
				t.Fatalf("A1 分享 HY2 应使用静态 masquerade: %#v", ib["masquerade"])
			}
			if ib["ignore_client_bandwidth"] != true {
				t.Fatal("A4 分享 HY2 应启用 ignore_client_bandwidth: true")
			}
			if ib["listen_port"].(float64) != 20000 {
				t.Fatalf("分享 HY2 端口不对: %v", ib["listen_port"])
			}
			shareHy2OK = true
		case "vpsladder-share-s-a1b2c3-reality":
			if ib["listen_port"].(float64) != 20000 {
				t.Fatalf("分享 REALITY 端口不对: %v", ib["listen_port"])
			}
			shareRealityOK = true
		}
	}
	if !mainHy2OK || !shareHy2OK || !shareRealityOK {
		t.Fatalf("入站核对缺失: mainHy2=%v shareHy2=%v shareReality=%v", mainHy2OK, shareHy2OK, shareRealityOK)
	}
	if strings.Contains(string(raw), "bing.com") {
		t.Fatal("A1 配置中不应再出现外部反代 bing.com")
	}

	// A2/V9: 服务端 route.rules 必须先 resolve 域名，再阻断 ip_is_private 与 CGNAT 100.64.0.0/10
	if cfg.Route.Final != "direct" || len(cfg.Route.Rules) < 3 {
		t.Fatalf("A2/V9 服务端路由规则不完整: %+v", cfg.Route)
	}
	if cfg.Route.Rules[0]["action"] != "resolve" {
		t.Fatalf("V9 首条规则应为 action=resolve 以拦截域名指向私网/元数据 SSRF，实际 %+v", cfg.Route.Rules[0])
	}
	if cfg.Route.Rules[1]["ip_is_private"] != true || cfg.Route.Rules[1]["action"] != "reject" {
		t.Fatalf("A2 第二条规则应为 ip_is_private reject，实际 %+v", cfg.Route.Rules[1])
	}
	if cfg.Route.Rules[2]["action"] != "reject" {
		t.Fatalf("A2 第三条规则应阻断 CGNAT，实际 %+v", cfg.Route.Rules[2])
	}
}

func TestV150GoMemLimitAndSystemdAndUninstallHardening(t *testing.T) {
	// A3: GoMemLimitLine 分档计算
	if got := GoMemLimitLine(0); got != "" {
		t.Fatalf("未知内存不应写 GOMEMLIMIT: %q", got)
	}
	if got := GoMemLimitLine(512); got != "Environment=GOMEMLIMIT=256MiB\n" {
		t.Fatalf("512MB 机应为 256MiB，实际 %q", got)
	}
	if got := GoMemLimitLine(1024); got != "Environment=GOMEMLIMIT=512MiB\n" {
		t.Fatalf("1024MB 机应为 512MiB，实际 %q", got)
	}
	if got := GoMemLimitLine(2048); got != "Environment=GOMEMLIMIT=1331MiB\n" {
		t.Fatalf("2048MB 机应按 65%% 计算，实际 %q", got)
	}

	// A3 + B2(reload): apply.sh 包含 LimitNOFILE=65535 与 ExecReload
	if !strings.Contains(applyScript, "LimitNOFILE=65535") || strings.Contains(applyScript, "LimitNOFILE=infinity") {
		t.Fatal("A3 apply.sh 应使用 LimitNOFILE=65535 而非 infinity")
	}
	if !strings.Contains(applyScript, `ExecReload=/bin/kill -HUP \$MAINPID`) {
		t.Fatal(`apply.sh 位于非引号 heredoc + set -u 中，ExecReload 必须转义为 \$MAINPID，否则生成 0 字节空 unit 导致部署失败`)
	}
	if !strings.Contains(applyScript, `grep -q '^ExecStart=' "${UNIT_FILE}.new"`) {
		t.Fatal("apply.sh 应在落地前校验生成的 systemd 单元非空且包含 ExecStart")
	}

	// B2(v1.4.2) + V1/V11: uninstall.sh 清理分享守护（含开机服务）与精确协议端口
	for _, want := range []string{
		"cleanup_share_guard",
		"vpsladder-share-guard.timer vpsladder-share-guard.service",
		"nft delete table inet vpsladder",
		"MAIN_PORTS",
		"htcp hudp",
		"已保守保留 /etc/vpsladder/backup、/etc/sing-box 与 sing-box 系统账号",
	} {
		if !strings.Contains(uninstallScript, want) {
			t.Fatalf("uninstall.sh 缺少 v1.5.2/B2 清理与保守逻辑 %q", want)
		}
	}

	// V1: apply.sh 的 unit 声明 After=vpsladder-share-guard.service，保证开机后先恢复 drop 规则再起 sing-box
	if !strings.Contains(applyScript, "vpsladder-share-guard.service") {
		t.Fatal("V1 apply.sh unit 应声明 After=vpsladder-share-guard.service")
	}

	// V2 + V8: share_guard.sh 用 --line-numbers 按行号逆序删规则（无引号展开 bug），且 nft 阻断态不计费
	if !strings.Contains(shareGuardScript, "--line-numbers") || strings.Contains(shareGuardScript, `"$ipt" $del`) {
		t.Fatal("V2 share_guard.sh 应改用 --line-numbers 删除规则，不能展开未加引号的 iptables -S 输出")
	}
	if !strings.Contains(shareGuardScript, `add rule inet vpsladder input tcp dport %s drop`) {
		t.Fatal("V8 share_guard.sh nft 阻断态应仅 drop 不挂 counter")
	}
	// Debian/Ubuntu 默认 mawk 将 exp 视为内置函数保留字，绝不能用作 awk 变量名
	if strings.Contains(shareGuardScript, "exp = $7") || !strings.Contains(shareGuardScript, "expires_at = $7 + 0") {
		t.Fatal("share_guard.sh 不能在 awk 中使用保留函数名 exp，应使用 expires_at 以兼容 Debian/Ubuntu mawk")
	}
	if !strings.Contains(shareGuardScript, "if ! awk ") {
		t.Fatal("share_guard.sh 应在 awk 执行失败时立即中止，避免清空累计用量与封禁规则")
	}
}

func TestV150ShareLimitsAndUsageTSVRoundTrip(t *testing.T) {
	tsv := FormatShareLimitsTSV([]model.ShareRecord{
		{
			ID:         "s-112233",
			Port:       20000,
			Enabled:    true,
			QuotaBytes: 1073741824,
			ExpiresAt:  1800000000,
			Reality:    &model.ShareReality{Port: 20000, UUID: "u"},
			Hy2:        &model.ShareHy2{Port: 20000, Password: "p"},
		},
	})
	want := "s-112233\t20000\t1\t1\t1\t1073741824\t1800000000\n"
	if tsv != want {
		t.Fatalf("FormatShareLimitsTSV 不匹配:\ngot =%q\nwant=%q", tsv, want)
	}

	usage := ParseShareUsageTSV("s-112233\t12345\t67890\t1000\t2000\t1\tover_quota\n")
	u, ok := usage["s-112233"]
	if !ok || u.AccUp != 12345 || u.AccDown != 67890 || !u.Blocked || u.Reason != "over_quota" {
		t.Fatalf("ParseShareUsageTSV 解析不对: %+v", u)
	}
}

func TestV166ShareGuardAwkExecution(t *testing.T) {
	awkPath, err := exec.LookPath("awk")
	if err != nil {
		for _, cand := range []string{`C:\Program Files\Git\usr\bin\awk.exe`, "/usr/bin/awk", "/bin/awk"} {
			if _, stErr := os.Stat(cand); stErr == nil {
				awkPath = cand
				err = nil
				break
			}
		}
	}
	if err != nil {
		t.Skip("本机未找到 awk，跳过真实 awk 执行验证")
	}

	// 直接从生产脚本 share_guard.sh 提取核心统计/配额判定 awk 程序体，确保测试与远端脚本完全同步
	startMarker := "if ! awk -F '\\t' -v OFS='\\t' -v now=\"$NOW\" -v backend=\"$BACKEND\" -v plan_out=\"$PLAN_FILE\" '\n"
	endMarker := "\n' \"$USAGE\" \"$CUR_FILE\" \"$LIMITS\" >\"$NEW_USAGE\"; then"
	si := strings.Index(shareGuardScript, startMarker)
	if si < 0 {
		t.Fatal("未在 share_guard.sh 中找到核心 awk 起始标记")
	}
	rest := shareGuardScript[si+len(startMarker):]
	ei := strings.Index(rest, endMarker)
	if ei < 0 {
		t.Fatal("未在 share_guard.sh 中找到核心 awk 结束标记")
	}
	awkProg := rest[:ei]

	dir := t.TempDir()
	usageFile := filepath.Join(dir, "usage.tsv")
	curFile := filepath.Join(dir, "cur.tsv")
	limitsFile := filepath.Join(dir, "limits.tsv")
	planFile := filepath.Join(dir, "plan.tsv")

	oldUsage := strings.Join([]string{
		"s-111111\t1000\t2000\t1000\t2000\t0\t",
		"s-222222\t5000\t6000\t5000\t6000\t0\t",
		"s-555555\t4000\t5000\t4000\t5000\t0\t",
	}, "\n") + "\n"
	curSnap := strings.Join([]string{
		"s-111111\t1500\t2800", // 正常增长: +500 / +800
		"s-222222\t300\t400",   // 模拟重启计数器归零重算: +300 / +400
		"s-555555\t5000\t6000", // 增长 +1000/+1000 -> total=11000 >= quota 10000
	}, "\n") + "\n"
	limits := strings.Join([]string{
		"s-111111\t20000\t1\t1\t1\t100000\t2000000000", // active
		"s-222222\t20001\t1\t0\t1\t100000\t0",          // active after reboot
		"s-333333\t20002\t0\t1\t0\t0\t0",               // manual pause
		"s-444444\t20003\t1\t1\t1\t0\t1700000000",      // expired (now=1800000000)
		"s-555555\t20004\t1\t1\t1\t10000\t0",           // over_quota
	}, "\n") + "\n"

	for path, content := range map[string]string{
		usageFile:  oldUsage,
		curFile:    curSnap,
		limitsFile: limits,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	runAwk := func(backend string) (map[string]model.ShareUsage, string) {
		t.Helper()
		_ = os.Remove(planFile)
		cmd := exec.Command(awkPath,
			"-F", "\t",
			"-v", "OFS=\t",
			"-v", "now=1800000000",
			"-v", "backend="+backend,
			"-v", "plan_out=plan.tsv",
			awkProg,
			"usage.tsv", "cur.tsv", "limits.tsv",
		)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("awk 执行失败 (backend=%s): %v\noutput=%s", backend, err, string(out))
		}
		planBytes, err := os.ReadFile(planFile)
		if err != nil {
			t.Fatalf("未生成 plan.tsv: %v", err)
		}
		return ParseShareUsageTSV(string(out)), string(planBytes)
	}

	gotNFT, planNFT := runAwk("nft")
	if u := gotNFT["s-111111"]; u.AccUp != 1500 || u.AccDown != 2800 || u.Blocked || u.Reason != "" {
		t.Fatalf("s-111111 正常 Delta 累加不对: %+v", u)
	}
	if u := gotNFT["s-222222"]; u.AccUp != 5300 || u.AccDown != 6400 || u.Blocked || u.Reason != "" {
		t.Fatalf("s-222222 重启后 Delta 持久化不对: %+v", u)
	}
	if u := gotNFT["s-333333"]; !u.Blocked || u.Reason != "manual" {
		t.Fatalf("s-333333 应判定为 manual: %+v", u)
	}
	if u := gotNFT["s-444444"]; !u.Blocked || u.Reason != "expired" {
		t.Fatalf("s-444444 应判定为 expired: %+v", u)
	}
	if u := gotNFT["s-555555"]; u.AccUp != 5000 || u.AccDown != 6000 || !u.Blocked || u.Reason != "over_quota" {
		t.Fatalf("s-555555 应判定为 over_quota: %+v", u)
	}
	for _, wantLine := range []string{
		"s-111111\t20000\t1\t1\t0",
		"s-222222\t20001\t1\t0\t0",
		"s-333333\t20002\t0\t1\t1",
		"s-444444\t20003\t1\t1\t1",
		"s-555555\t20004\t1\t1\t1",
	} {
		if !strings.Contains(planNFT, wantLine) {
			t.Fatalf("plan.tsv 缺少预期行 %q:\n%s", wantLine, planNFT)
		}
	}

	// backend=none 时不误判 over_quota，但 manual 与 expired 仍照常生效
	gotNone, _ := runAwk("none")
	if gotNone["s-555555"].Blocked {
		t.Fatalf("backend=none 时不应触发 over_quota: %+v", gotNone["s-555555"])
	}
	if !gotNone["s-333333"].Blocked || gotNone["s-333333"].Reason != "manual" ||
		!gotNone["s-444444"].Blocked || gotNone["s-444444"].Reason != "expired" {
		t.Fatalf("backend=none 时 manual/expired 应继续生效: manual=%+v expired=%+v", gotNone["s-333333"], gotNone["s-444444"])
	}
}

func TestV167ApplyScriptUnitHeredocUnderSetU(t *testing.T) {
	shPath, err := exec.LookPath("sh")
	if err != nil {
		for _, cand := range []string{`C:\Program Files\Git\bin\sh.exe`, "/bin/sh"} {
			if _, stErr := os.Stat(cand); stErr == nil {
				shPath = cand
				err = nil
				break
			}
		}
	}
	if err != nil {
		t.Skip("本机未找到 sh，跳过 set -u unit heredoc 执行验证")
	}

	// 直接提取 apply.sh 中真实的 <<UNIT heredoc 与非空/ExecStart 校验，在 sh -u 下真实运行，防 v1.6.4 $MAINPID 回归
	startMarker := "cat >\"${UNIT_FILE}.new\" <<UNIT\n"
	endMarker := "\nUNIT\n"
	si := strings.Index(applyScript, startMarker)
	if si < 0 {
		t.Fatal("未在 apply.sh 中找到 <<UNIT heredoc 起始标记")
	}
	rest := applyScript[si:]
	ei := strings.Index(rest, endMarker)
	if ei < 0 {
		t.Fatal("未在 apply.sh 中找到 <<UNIT heredoc 结束标记")
	}
	heredocBlock := rest[:ei+len(endMarker)]
	heredocBlock = strings.ReplaceAll(heredocBlock, "__GOMEMLIMIT_LINE__", "Environment=GOMEMLIMIT=512MiB\n")

	dir := t.TempDir()
	harness := strings.Join([]string{
		"set -u",
		`LAYOUT="isolated"`,
		`SVC_USER_LINES="User=sing-box`,
		`Group=sing-box"`,
		`BIN="/usr/local/bin/vpsladder-sing-box"`,
		`CFG_PATH="/etc/vpsladder/config.json"`,
		`UNIT_FILE="vpsladder-sing-box.service"`,
		heredocBlock,
		`if [ ! -s "${UNIT_FILE}.new" ] || ! grep -q '^ExecStart=' "${UNIT_FILE}.new"; then exit 52; fi`,
	}, "\n")

	cmd := exec.Command(shPath, "-c", harness)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("F4 sh -u 执行 apply.sh <<UNIT heredoc 失败: %v\noutput=%s", err, string(out))
	}
	unitBytes, err := os.ReadFile(filepath.Join(dir, "vpsladder-sing-box.service.new"))
	if err != nil {
		t.Fatalf("未生成 unit 文件: %v", err)
	}
	unitText := string(unitBytes)
	for _, want := range []string{
		"Description=sing-box (managed by vpsladder, layout=isolated)",
		"Environment=GOMEMLIMIT=512MiB",
		"ExecStart=/usr/local/bin/vpsladder-sing-box run -c /etc/vpsladder/config.json",
		"ExecReload=/bin/kill -HUP $MAINPID",
		"LimitNOFILE=65535",
	} {
		if !strings.Contains(unitText, want) {
			t.Fatalf("生成的 unit 缺少预期内容 %q:\n%s", want, unitText)
		}
	}
}

func TestV169RemoteScriptsSecurityAndBackupPruning(t *testing.T) {
	// SEC-02: 远端脚本不得再使用固定 /tmp/vpsladder-*.log 路径，统一走 0700 mktemp -d + trap 清理
	sharesSrc, err := os.ReadFile("shares.go")
	if err != nil {
		t.Fatalf("读取 shares.go 失败: %v", err)
	}
	for name, src := range map[string]string{
		"apply.sh":     applyScript,
		"bootstrap.sh": bootstrapScript,
		"shares.go":    string(sharesSrc),
	} {
		for _, bad := range []string{
			"/tmp/vpsladder-check.log",
			"/tmp/vpsladder-service.log",
			"/tmp/vpsladder-apt.log",
			"/tmp/vpsladder-dep.log",
			"/tmp/vpsladder-share-check.log",
			"/tmp/vpsladder-share-svc.log",
		} {
			if strings.Contains(src, bad) {
				t.Fatalf("SEC-02 %s 不应包含固定 /tmp 日志路径 %q", name, bad)
			}
		}
		if !strings.Contains(src, "mktemp -d") || !strings.Contains(src, "trap 'rm -rf") {
			t.Fatalf("SEC-02 %s 应使用 mktemp -d + trap EXIT 清理临时日志目录", name)
		}
	}

	// SEC-07: 在真实 sh 下执行 apply.sh 的 prune_backups，验证仅保留最新 5 份且绝不删除 original.*
	shPath, err := exec.LookPath("sh")
	if err != nil {
		for _, cand := range []string{`C:\Program Files\Git\bin\sh.exe`, "/bin/sh"} {
			if _, stErr := os.Stat(cand); stErr == nil {
				shPath = cand
				err = nil
				break
			}
		}
	}
	if err != nil {
		t.Skip("本机未找到 sh，跳过 prune_backups 执行验证")
	}
	si := strings.Index(applyScript, "prune_backups() {")
	if si < 0 {
		t.Fatal("apply.sh 缺少 prune_backups 函数")
	}
	endFn := strings.Index(applyScript[si:], "\n}\n")
	if endFn < 0 {
		t.Fatal("apply.sh prune_backups 函数结构异常")
	}
	fnBody := applyScript[si : si+endFn+3]

	dir := t.TempDir()
	harness := strings.Join([]string{
		"set -u",
		fnBody,
		"touch original.config.json",
		"for i in 1 2 3 4 5 6 7 8; do",
		"  touch -t 20261216010$i vpsladder-config.json.$i",
		"done",
		`prune_backups "./vpsladder-config.json" 5`,
	}, "\n")
	cmd := exec.Command(shPath, "-c", harness)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("SEC-07 prune_backups 执行失败: %v\noutput=%s", err, string(out))
	}
	if _, err := os.Stat(filepath.Join(dir, "original.config.json")); err != nil {
		t.Fatal("SEC-07 prune_backups 绝不能删除 original.config.json")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	tsCount := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "vpsladder-config.json.") {
			tsCount++
		}
	}
	if tsCount != 5 {
		t.Fatalf("SEC-07 8 份时间戳备份裁剪后应仅剩 5 份，实际 %d 份", tsCount)
	}
}

func findTestShell(t *testing.T) string {
	t.Helper()
	if shPath, err := exec.LookPath("sh"); err == nil {
		return shPath
	}
	for _, cand := range []string{`C:\Program Files\Git\bin\sh.exe`, "/bin/sh"} {
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	t.Skip("本机未找到 sh，跳过真实脚本行为验证")
	return ""
}

func TestReviewItem1ShareGuardNftPriorityAndStrictErrors(t *testing.T) {
	if strings.Contains(shareGuardScript, "priority filter - 5") {
		t.Fatal("share_guard.sh 不应使用旧版 nft 不兼容的 priority filter - 5")
	}
	if !strings.Contains(shareGuardScript, "priority -5;") {
		t.Fatal("share_guard.sh 应使用纯数字 priority -5 以兼容旧版 nftables")
	}
	for _, bad := range []string{
		"nft add table inet vpsladder 2>/dev/null || true",
		"nft add chain inet vpsladder input",
		`nft -f "$NFT_BATCH" 2>/dev/null || true`,
	} {
		if strings.Contains(shareGuardScript, bad) && strings.Contains(bad, "|| true") {
			t.Fatalf("share_guard.sh 不应静默吞错: %s", bad)
		}
	}
	for _, line := range strings.Split(shareGuardScript, "\n") {
		if (strings.Contains(line, "nft add chain") || strings.Contains(line, `nft -f "$NFT_BATCH"`)) && strings.Contains(line, "|| true") {
			t.Fatalf("share_guard.sh 规则下发行不应含 || true: %s", strings.TrimSpace(line))
		}
	}
	nftIdx := strings.Index(shareGuardScript, `if ! nft -f "$NFT_BATCH"; then`)
	mvIdx := strings.Index(shareGuardScript, `mv -f "$NEW_USAGE" "$USAGE"`)
	if nftIdx < 0 || mvIdx < 0 || nftIdx >= mvIdx {
		t.Fatalf("share_guard.sh 必须在覆盖 share-usage.tsv 前校验 nft -f 退出码 (nftIdx=%d mvIdx=%d)", nftIdx, mvIdx)
	}

	sharesSrc, err := os.ReadFile("shares.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sharesSrc), "/usr/local/libexec/vpsladder/share-guard.sh || exit $?") {
		t.Fatal("EnsureAndRunShareGuard 必须透传 share-guard.sh 非零退出码")
	}
}

func TestReviewItem2WriteRemoteSharesCASAndRandomTmp(t *testing.T) {
	s1, err := randomTmpSuffix()
	if err != nil || len(s1) != 16 {
		t.Fatalf("randomTmpSuffix 异常: %q err=%v", s1, err)
	}
	s2, err := randomTmpSuffix()
	if err != nil || s2 == s1 {
		t.Fatalf("randomTmpSuffix 应产生不同随机后缀: s1=%q s2=%q err=%v", s1, s2, err)
	}

	// 验证冲突错误归类
	cerr := classifyShareWriteError("__SHARE_CONFLICT__:5:3\n", os.ErrInvalid, 3)
	sc, ok := cerr.(*ShareConflictError)
	if !ok || sc.RemoteRevision != 5 || sc.ExpectedRevision != 3 {
		t.Fatalf("应解析为 ShareConflictError(5,3)，实际 %T %v", cerr, cerr)
	}

	shPath := findTestShell(t)
	dir := t.TempDir()
	toShellPath := func(p string) string {
		return filepath.ToSlash(p)
	}
	sharesDst := filepath.Join(dir, "shares.json")
	limitsDst := filepath.Join(dir, "share-limits.tsv")
	lockPath := filepath.Join(dir, "guard.lock")

	runCommit := func(body, limits string, expectedRev int64) (string, error, string, string) {
		suf, _ := randomTmpSuffix()
		sTmp := filepath.Join(dir, "shares.json.tmp."+suf)
		lTmp := filepath.Join(dir, "share-limits.tsv.tmp."+suf)
		if err := os.WriteFile(sTmp, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(lTmp, []byte(limits), 0o600); err != nil {
			t.Fatal(err)
		}
		script := buildWriteRemoteSharesScript(toShellPath(sharesDst), toShellPath(limitsDst), toShellPath(lockPath), toShellPath(sTmp), toShellPath(lTmp), expectedRev)
		cmd := exec.Command(shPath, "-s")
		cmd.Stdin = strings.NewReader(script)
		out, err := cmd.CombinedOutput()
		return string(out), err, sTmp, lTmp
	}

	// 1) 首次写入：文件不存在时 expectedRev=0 成功落盘 revision=1
	if out, err, _, _ := runCommit("{\n  \"v\": 1,\n  \"revision\": 1,\n  \"shares\": []\n}\n", "lim1\n", 0); err != nil {
		t.Fatalf("首次写入(rev 0->1) 应成功: %v\n%s", err, out)
	}
	// 2) 正常更新：expectedRev=1 成功落盘 revision=2
	if out, err, _, _ := runCommit("{\n  \"v\": 1,\n  \"revision\": 2,\n  \"shares\": []\n}\n", "lim2\n", 1); err != nil {
		t.Fatalf("正常更新(rev 1->2) 应成功: %v\n%s", err, out)
	}
	// 3) 过期并发写入：expectedRev=1 遇到远端 rev=2 必须报冲突、保留原文件、且清理随机临时文件
	out, err, staleSTmp, staleLTmp := runCommit("{\n  \"v\": 1,\n  \"revision\": 2,\n  \"shares\": [{\"id\":\"stale\"}]\n}\n", "stale\n", 1)
	if err == nil {
		t.Fatalf("过期并发写入必须失败，实际成功: %s", out)
	}
	classified := classifyShareWriteError(out, err, 1)
	sc2, ok := classified.(*ShareConflictError)
	if !ok || sc2.RemoteRevision != 2 || sc2.ExpectedRevision != 1 {
		t.Fatalf("冲突错误解析不匹配: got=%T (%v) out=%q", classified, classified, out)
	}
	if _, statErr := os.Stat(staleSTmp); !os.IsNotExist(statErr) {
		t.Fatal("冲突中止后应自动删除随机 shares 临时文件")
	}
	if _, statErr := os.Stat(staleLTmp); !os.IsNotExist(statErr) {
		t.Fatal("冲突中止后应自动删除随机 limits 临时文件")
	}
	gotLim, _ := os.ReadFile(limitsDst)
	if string(gotLim) != "lim2\n" {
		t.Fatalf("冲突中止后原 share-limits.tsv 不应被覆盖，实际 %q", string(gotLim))
	}

	// 4) 兼容旧版无 revision 字段的 shares.json（且 shares 内含误导文本不应干扰版本号提取）
	legacyJSON := "{\n  \"v\": 1,\n  \"node\": \"demo\",\n  \"shares\": [{\"note\": \"\\\"revision\\\": 99\"}]\n}\n"
	if err := os.WriteFile(sharesDst, []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err, _, _ := runCommit("{\n  \"v\": 1,\n  \"revision\": 1,\n  \"shares\": []\n}\n", "lim3\n", 0); err != nil {
		t.Fatalf("旧版无 revision 文件以 expectedRev=0 升级写入应成功: %v\n%s", err, out)
	}
}

func TestReviewItem5BootstrapCertValidation(t *testing.T) {
	if !strings.Contains(bootstrapScript, `[ ! -s "$CERT" ] || [ ! -s "$KEY" ]`) {
		t.Fatal("bootstrap.sh 缺少自签证书非空校验")
	}
	if !strings.Contains(bootstrapScript, "exit 12") {
		t.Fatal("bootstrap.sh 证书生成失败应以非零退出码 12 中止")
	}

	shPath := findTestShell(t)
	dir := t.TempDir()
	fakeBin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(fakeBin, 0o700); err != nil {
		t.Fatal(err)
	}
	// 伪造一个总是失败的 openssl，验证 bootstrap 证书段绝不静默继续
	fakeOpenSSL := filepath.Join(fakeBin, "openssl")
	if err := os.WriteFile(fakeOpenSSL, []byte("#!/bin/sh\necho 'simulated openssl error' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	startMarker := `if [ ! -s "$CERT" ] || [ ! -s "$KEY" ]; then`
	si := strings.Index(bootstrapScript, startMarker)
	endMarker := "  emit log 28 \"复用已有自签证书\"\nfi"
	ei := strings.Index(bootstrapScript, endMarker)
	if si < 0 || ei < 0 || ei <= si {
		t.Fatal("未找到 bootstrap.sh 证书生成代码块")
	}
	certBlock := bootstrapScript[si : ei+len(endMarker)]
	certBlock = strings.ReplaceAll(certBlock, "__CN__", "203.0.113.10")
	certBlock = strings.ReplaceAll(certBlock, "__SAN__", "IP:203.0.113.10")

	harness := strings.Join([]string{
		"set -u",
		`emit() { printf '__LADDER__|%s|%s|%s\n' "$1" "$2" "$3"; }`,
		`PATH="` + filepath.ToSlash(fakeBin) + `:$PATH"`,
		`TMP_BOOT_DIR="` + filepath.ToSlash(dir) + `"`,
		`CERT="` + filepath.ToSlash(filepath.Join(dir, "server.crt")) + `"`,
		`KEY="` + filepath.ToSlash(filepath.Join(dir, "server.key")) + `"`,
		certBlock,
	}, "\n")
	cmd := exec.Command(shPath, "-s")
	cmd.Stdin = strings.NewReader(harness)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("openssl 失败时 bootstrap 证书块不应返回成功，输出:\n%s", string(out))
	}
	if !strings.Contains(string(out), "__LADDER__|error|28|") {
		t.Fatalf("openssl 失败时应 emit error 28，实际输出:\n%s", string(out))
	}
}

func TestP1ShareGuardIptablesStrictErrorsAndIPv4OnlyCompat(t *testing.T) {
	// 静态守卫：iptables 建链/挂接/添加计数与 DROP 规则处禁止静默 || true，且按 ip6tables -L -n 门控纯 IPv4 宿主机
	if !strings.Contains(shareGuardScript, "ip6tables -L -n >/dev/null 2>&1") {
		t.Fatal("share_guard.sh 必须以 ip6tables -L -n >/dev/null 2>&1 判断是否纳入 ip6tables 严格校验")
	}
	iptIdx := strings.Index(shareGuardScript, `elif [ "$BACKEND" = "iptables" ]; then`)
	mvIdx := strings.Index(shareGuardScript, `mv -f "$NEW_USAGE" "$USAGE"`)
	if iptIdx < 0 || mvIdx < 0 || iptIdx >= mvIdx {
		t.Fatalf("share_guard.sh iptables 分支位置异常 (iptIdx=%d mvIdx=%d)", iptIdx, mvIdx)
	}
	iptBlock := shareGuardScript[iptIdx:mvIdx]
	for _, line := range strings.Split(iptBlock, "\n") {
		if strings.Contains(line, "|| true") {
			if strings.Contains(line, "-N VPSLADDER_") ||
				strings.Contains(line, "-I INPUT") ||
				strings.Contains(line, "-I OUTPUT") ||
				strings.Contains(line, "-A VPSLADDER_") ||
				strings.Contains(line, "-I VPSLADDER_") ||
				strings.Contains(line, "-j DROP") {
				t.Fatalf("share_guard.sh iptables 分支不应静默吞错: %s", strings.TrimSpace(line))
			}
		}
	}

	shPath := findTestShell(t)
	runGuard := func(t *testing.T, fakeIPT, fakeIP6T, limitsBody, initUsage string) (string, error, string) {
		t.Helper()
		dir := t.TempDir()
		etcDir := filepath.Join(dir, "etc")
		runDir := filepath.Join(dir, "run")
		binDir := filepath.Join(dir, "bin")
		for _, p := range []string{etcDir, runDir, binDir} {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		limitsPath := filepath.Join(etcDir, "share-limits.tsv")
		usagePath := filepath.Join(etcDir, "share-usage.tsv")
		if err := os.WriteFile(limitsPath, []byte(limitsBody), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(usagePath, []byte(initUsage), 0o600); err != nil {
			t.Fatal(err)
		}
		// 强制屏蔽宿主机 nft，确保进入 BACKEND=iptables 分支
		if err := os.WriteFile(filepath.Join(binDir, "nft"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "iptables"), []byte(fakeIPT), 0o700); err != nil {
			t.Fatal(err)
		}
		if fakeIP6T != "" {
			if err := os.WriteFile(filepath.Join(binDir, "ip6tables"), []byte(fakeIP6T), 0o700); err != nil {
				t.Fatal(err)
			}
		}

		// 将脚本中的 /etc/vpsladder 与 /run 路径重定向到临时目录
		script := shareGuardScript
		script = strings.ReplaceAll(script, "/etc/vpsladder", filepath.ToSlash(etcDir))
		script = strings.ReplaceAll(script, "/run/vpsladder-share-guard.lock", filepath.ToSlash(filepath.Join(runDir, "guard.lock")))
		script = strings.ReplaceAll(script, "/run/vpsladder", filepath.ToSlash(runDir))
		scriptPath := filepath.Join(dir, "share_guard.sh")
		if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command(shPath, filepath.ToSlash(scriptPath))
		var env []string
		origPath := ""
		for _, kv := range os.Environ() {
			if len(kv) >= 5 && strings.EqualFold(kv[:5], "PATH=") {
				origPath = kv[5:]
				continue
			}
			env = append(env, kv)
		}
		env = append(env,
			"VPSLADDER_GUARD_LOCKED=1",
			"PATH="+binDir+string(os.PathListSeparator)+origPath,
		)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		gotUsage, readErr := os.ReadFile(usagePath)
		if readErr != nil {
			t.Fatalf("读取 share-usage.tsv 失败: %v", readErr)
		}
		return string(out), err, string(gotUsage)
	}

	origUsage := "s-a1b2c3\t1024\t2048\t100\t200\t0\t\n"
	activeLimits := "s-a1b2c3\t20001\t1\t1\t1\t0\t0\n"
	blockedLimits := "s-a1b2c3\t20001\t1\t1\t0\t0\t0\n"

	// 1) 模拟 iptables 建链失败：必须非零退出且保留原 share-usage.tsv
	t.Run("iptables_chain_create_fail_preserves_usage", func(t *testing.T) {
		failIPT := "#!/bin/sh\nif [ \"$1\" = \"-N\" ]; then echo 'iptables: Permission denied' >&2; exit 1; fi\nexit 1\n"
		out, err, gotUsage := runGuard(t, failIPT, "", activeLimits, origUsage)
		if err == nil {
			t.Fatalf("iptables 建链失败时应返回非零退出码，实际成功:\n%s", out)
		}
		if !strings.Contains(out, "share-guard: iptables 创建 VPSLADDER_IN 链失败") {
			t.Fatalf("iptables 建链失败应输出明确错误，实际输出:\n%s", out)
		}
		if gotUsage != origUsage {
			t.Fatalf("iptables 失败后 share-usage.tsv 不应被覆盖:\nwant=%q\ngot =%q", origUsage, gotUsage)
		}
	})

	// 2) 模拟 iptables 添加 DROP 规则失败：必须非零退出且保留原 share-usage.tsv
	t.Run("iptables_drop_rule_fail_preserves_usage", func(t *testing.T) {
		failDropIPT := `#!/bin/sh
case "$*" in
  *"-L VPSLADDER_"*"-n") exit 0 ;;
  *"-C INPUT -j VPSLADDER_IN"*) exit 0 ;;
  *"-C OUTPUT -j VPSLADDER_OUT"*) exit 0 ;;
  *"-C VPSLADDER_"*"-j RETURN"*) exit 0 ;;
  *"-C VPSLADDER_"*"-j DROP"*) exit 1 ;;
  *"-I VPSLADDER_"*"-j DROP"*) echo 'iptables: No chain/target/match by that name.' >&2; exit 1 ;;
  *) exit 0 ;;
esac
`
		out, err, gotUsage := runGuard(t, failDropIPT, "", blockedLimits, origUsage)
		if err == nil {
			t.Fatalf("iptables 添加 DROP 规则失败时应返回非零退出码，实际成功:\n%s", out)
		}
		if !strings.Contains(out, "share-guard: iptables 添加入站阻断规则失败") {
			t.Fatalf("iptables 添加 DROP 失败应输出明确错误，实际输出:\n%s", out)
		}
		if gotUsage != origUsage {
			t.Fatalf("iptables 添加 DROP 失败后 share-usage.tsv 不应被覆盖:\nwant=%q\ngot =%q", origUsage, gotUsage)
		}
	})

	// 3) 纯 IPv4 宿主机（ip6tables -L -n 失败）且 iptables 正常时应成功并更新 usage
	t.Run("ipv4_only_host_skips_unavailable_ip6tables", func(t *testing.T) {
		okIPT := `#!/bin/sh
case "$*" in
  *"-C "*) exit 1 ;;
  *) exit 0 ;;
esac
`
		unavailableIP6T := "#!/bin/sh\necho 'ip6tables: IPv6 disabled' >&2\nexit 1\n"
		out, err, gotUsage := runGuard(t, okIPT, unavailableIP6T, blockedLimits, origUsage)
		if err != nil {
			t.Fatalf("纯 IPv4 宿主机（ip6tables 不可用）下应正常通过，实际失败: %v\n%s", err, out)
		}
		if !strings.Contains(out, "BACKEND=iptables") {
			t.Fatalf("输出应包含 BACKEND=iptables，实际:\n%s", out)
		}
		if !strings.Contains(gotUsage, "\t1\tmanual\n") {
			t.Fatalf("成功执行后 share-usage.tsv 应更新为 manual 封禁状态，实际 %q", gotUsage)
		}
	})

	// 4) 双栈宿主机（ip6tables -L -n 成功）若 ip6tables 下发规则失败，也必须非零退出且不覆盖 share-usage.tsv
	t.Run("dual_stack_ip6tables_rule_fail_preserves_usage", func(t *testing.T) {
		okIPT := `#!/bin/sh
case "$*" in
  *"-C "*) exit 1 ;;
  *) exit 0 ;;
esac
`
		failRuleIP6T := `#!/bin/sh
case "$*" in
  "-L -n") exit 0 ;;
  "-L VPSLADDER_"*"-n") exit 0 ;;
  "-C INPUT -j VPSLADDER_IN"|"-C OUTPUT -j VPSLADDER_OUT") exit 0 ;;
  "-C VPSLADDER_"*) exit 1 ;;
  "-A VPSLADDER_"*) echo 'ip6tables: failed to append rule' >&2; exit 1 ;;
  *) exit 0 ;;
esac
`
		out, err, gotUsage := runGuard(t, okIPT, failRuleIP6T, activeLimits, origUsage)
		if err == nil {
			t.Fatalf("双栈宿主机 ip6tables 下发规则失败时应返回非零退出码，实际成功:\n%s", out)
		}
		if !strings.Contains(out, "share-guard: ip6tables 添加入站计数规则失败") {
			t.Fatalf("ip6tables 下发规则失败应输出明确错误，实际输出:\n%s", out)
		}
		if gotUsage != origUsage {
			t.Fatalf("ip6tables 规则下发失败后 share-usage.tsv 不应被覆盖:\nwant=%q\ngot =%q", origUsage, gotUsage)
		}
	})
}
