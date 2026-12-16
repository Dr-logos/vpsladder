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
