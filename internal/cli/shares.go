package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"

	"vpsladder/internal/service"
)

func sharesUsage() {
	fmt.Print(`vpsladder shares - 受控分享管理（每条独立凭据、端口、配额与有效期）

用法:
  vpsladder shares <节点> list [-json]
  vpsladder shares <节点> new [-label 备注] [-proto all|reality|hy2] [-quota 10G] [-days 30] [-note 说明] [-json]
  vpsladder shares <节点> pause <分享ID>
  vpsladder shares <节点> resume <分享ID>
  vpsladder shares <节点> update <分享ID> [-label 备注] [-quota 10G] [-days 30] [-note 说明]
  vpsladder shares <节点> rm <分享ID>
  vpsladder shares <节点> usage [-json]
`)
}

func cmdShares(args []string) int {
	if len(args) < 2 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		sharesUsage()
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
			return 0
		}
		return 2
	}
	node := args[0]
	action := strings.ToLower(strings.TrimSpace(args[1]))
	rest := args[2:]

	switch action {
	case "list", "ls":
		return cmdSharesList(node, rest, false)
	case "usage":
		return cmdSharesList(node, rest, true)
	case "new", "add", "create":
		return cmdSharesNew(node, rest)
	case "pause", "disable", "ban":
		return cmdSharesToggle(node, rest, false)
	case "resume", "enable", "unban":
		return cmdSharesToggle(node, rest, true)
	case "update", "edit":
		return cmdSharesUpdate(node, rest)
	case "rm", "del", "delete", "revoke":
		return cmdSharesDelete(node, rest)
	default:
		errf(fmt.Sprintf("未知 shares 操作 %q", action))
		sharesUsage()
		return 2
	}
}

func cmdSharesList(node string, args []string, usageOnly bool) int {
	fs := flag.NewFlagSet("shares list", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "以 JSON 格式输出")
	homeIn := fs.String("home", "", "档案目录")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"home": true})); err != nil {
		return 2
	}
	svc, err := service.New(*homeIn)
	if err != nil {
		errf(err.Error())
		return 1
	}
	snap, err := svc.ListShares(context.Background(), node)
	if err != nil {
		errf(err.Error())
		return 1
	}
	if *asJSON {
		b, _ := json.MarshalIndent(snap, "", "  ")
		fmt.Println(string(b))
		return 0
	}
	say("节点 %s（%s） | 计数后端=%s | 自动守护timer=%v | 端口池=%s | %d/%d",
		snap.Node, snap.Host, snap.CounterBackend, snap.GuardTimerActive, snap.PortPool, len(snap.Shares), snap.MaxShares)
	if len(snap.Shares) == 0 {
		say("  暂无受控分享。运行 `vpsladder shares %s new -label 朋友名` 创建。", node)
		return 0
	}
	say("%-10s %-14s %-10s %-6s %-22s %s", "ID", "备注", "状态", "端口", "用量 / 配额", "有效期")
	for _, s := range snap.Shares {
		qText := "不限"
		if s.QuotaBytes > 0 {
			qText = fmtBytesCLI(s.QuotaBytes)
		}
		expText := "永久"
		if s.ExpiresAt > 0 {
			expText = time.Unix(s.ExpiresAt, 0).Format("2006-01-02 15:04")
		}
		usageCol := fmt.Sprintf("%s / %s", fmtBytesCLI(s.UsedTotal), qText)
		if usageOnly {
			usageCol = fmt.Sprintf("↑%s ↓%s / %s", fmtBytesCLI(s.UsedUp), fmtBytesCLI(s.UsedDown), qText)
		}
		say("%-10s %-14s %-10s %-6d %-22s %s", s.ID, s.Label, s.Status, s.Port, usageCol, expText)
	}
	return 0
}

func cmdSharesNew(node string, args []string) int {
	fs := flag.NewFlagSet("shares new", flag.ContinueOnError)
	label := fs.String("label", "", "分享备注")
	proto := fs.String("proto", "", "协议：all / reality / hy2")
	quotaStr := fs.String("quota", "0", "流量配额，例如 10G / 500M / 0（不限）")
	days := fs.Int("days", 0, "有效天数（0=永久）")
	note := fs.String("note", "", "补充说明")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出")
	homeIn := fs.String("home", "", "档案目录")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"label": true, "proto": true, "quota": true, "days": true, "note": true, "home": true})); err != nil {
		return 2
	}
	quotaBytes, err := ParseQuotaString(*quotaStr)
	if err != nil {
		errf(err.Error())
		return 2
	}
	var protos []string
	if strings.TrimSpace(*proto) != "" {
		protos = []string{*proto}
	}
	svc, err := service.New(*homeIn)
	if err != nil {
		errf(err.Error())
		return 1
	}
	res, err := svc.CreateShare(context.Background(), node, service.CreateShareRequest{
		Label:      *label,
		Protocols:  protos,
		QuotaBytes: quotaBytes,
		ExpireDays: *days,
		Note:       *note,
	})
	if err != nil {
		errf(err.Error())
		return 1
	}
	if *asJSON {
		b, _ := json.MarshalIndent(res.Share, "", "  ")
		fmt.Println(string(b))
		return 0
	}
	s := res.Share
	ok(fmt.Sprintf("已创建受控分享 %s（%s，端口 %d）", s.ID, s.Label, s.Port))
	say("")
	say("【本软件专用链接】")
	say("%s", s.AppLink)
	say("")
	say("【通用链接】")
	for _, u := range s.GeneralLinks {
		say("%s", u)
	}
	say("")
	warn(fmt.Sprintf("若使用云厂商安全组，请放行端口 %d（或一次性放行 %s TCP+UDP）。主节点凭据未被分享。", s.Port, res.Snapshot.PortPool))
	return 0
}

func cmdSharesToggle(node string, args []string, enable bool) int {
	fs := flag.NewFlagSet("shares toggle", flag.ContinueOnError)
	homeIn := fs.String("home", "", "档案目录")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"home": true})); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		errf("缺少分享 ID")
		return 2
	}
	svc, err := service.New(*homeIn)
	if err != nil {
		errf(err.Error())
		return 1
	}
	if _, err := svc.SetShareEnabled(context.Background(), node, fs.Arg(0), enable); err != nil {
		errf(err.Error())
		return 1
	}
	if enable {
		ok("已恢复分享：" + fs.Arg(0))
	} else {
		ok("已暂停分享（防火墙已即时阻断，不影响主节点）：" + fs.Arg(0))
	}
	return 0
}

func parseShareUpdateArgs(args []string, now int64) (service.UpdateShareRequest, string, error) {
	fs := flag.NewFlagSet("shares update", flag.ContinueOnError)
	label := fs.String("label", "", "新备注（不传则不修改）")
	quotaStr := fs.String("quota", "", "新流量配额，如 10G、500M，0=不限（不传则不修改）")
	days := fs.Int("days", -1, "从现在起延长/设定有效天数，0=永久（不传则不修改）")
	note := fs.String("note", "", "新补充说明（不传则不修改）")
	homeIn := fs.String("home", "", "档案目录")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"label": true, "quota": true, "days": true, "note": true, "home": true})); err != nil {
		return service.UpdateShareRequest{}, "", err
	}
	if fs.NArg() < 1 {
		return service.UpdateShareRequest{}, "", fmt.Errorf("用法：vpsladder shares <节点> update <分享ID> [-label ...] [-quota 10G] [-days 30] [-note ...]")
	}
	seen := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { seen[f.Name] = true })

	req := service.UpdateShareRequest{
		ID:        fs.Arg(0),
		Label:     *label,
		SetLabel:  seen["label"],
		Note:      *note,
		SetNote:   seen["note"],
		ExpiresAt: -1,
	}
	if seen["quota"] {
		q, err := ParseQuotaString(*quotaStr)
		if err != nil {
			return service.UpdateShareRequest{}, "", err
		}
		req.QuotaBytes = q
		req.SetQuota = true
	}
	if seen["days"] {
		if *days < 0 {
			return service.UpdateShareRequest{}, "", fmt.Errorf("有效天数不能为负数：%d", *days)
		}
		if *days == 0 {
			req.ExpiresAt = 0
		} else {
			req.ExpiresAt = now + int64(*days)*86400
		}
		req.SetExpiry = true
	}
	return req, *homeIn, nil
}

func cmdSharesUpdate(node string, args []string) int {
	req, homeIn, err := parseShareUpdateArgs(args, time.Now().Unix())
	if err != nil {
		errf(err.Error())
		return 2
	}
	svc, err := service.New(homeIn)
	if err != nil {
		errf(err.Error())
		return 1
	}
	if _, err := svc.UpdateShare(context.Background(), node, req); err != nil {
		errf(err.Error())
		return 1
	}
	ok("已更新分享配置（未重启 sing-box）：" + req.ID)
	return 0
}

func cmdSharesDelete(node string, args []string) int {
	fs := flag.NewFlagSet("shares rm", flag.ContinueOnError)
	homeIn := fs.String("home", "", "档案目录")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"home": true})); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		errf("缺少分享 ID")
		return 2
	}
	svc, err := service.New(*homeIn)
	if err != nil {
		errf(err.Error())
		return 1
	}
	if _, err := svc.DeleteShare(context.Background(), node, fs.Arg(0)); err != nil {
		errf(err.Error())
		return 1
	}
	ok("已吊销并删除分享：" + fs.Arg(0))
	return 0
}

func cmdRotate(args []string) int {
	fs := flag.NewFlagSet("rotate", flag.ContinueOnError)
	homeIn := fs.String("home", "", "档案目录")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"home": true})); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		errf("用法：vpsladder rotate <名称>")
		return 2
	}
	svc, err := service.New(*homeIn)
	if err != nil {
		errf(err.Error())
		return 1
	}
	res, err := svc.RotateCredentials(context.Background(), fs.Arg(0), service.Hooks{Event: printEvent})
	if err != nil {
		errf(err.Error())
		return 1
	}
	ok("已轮换主节点凭据（旧版主凭据分享已失效，v1.5 受控分享已保留）")
	printSummary(res.Profile)
	return 0
}

// ParseQuotaString 解析形如 "10G"、"500MB"、"1.5T"、"0" 的流量配额字符串。
func ParseQuotaString(raw string) (int64, error) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "" || s == "0" {
		return 0, nil
	}
	mult := float64(1)
	switch {
	case strings.HasSuffix(s, "TB"):
		mult = 1024 * 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "TB")
	case strings.HasSuffix(s, "T"):
		mult = 1024 * 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "T")
	case strings.HasSuffix(s, "GB"):
		mult = 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "GB")
	case strings.HasSuffix(s, "G"):
		mult = 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "G")
	case strings.HasSuffix(s, "MB"):
		mult = 1024 * 1024
		s = strings.TrimSuffix(s, "MB")
	case strings.HasSuffix(s, "M"):
		mult = 1024 * 1024
		s = strings.TrimSuffix(s, "M")
	case strings.HasSuffix(s, "KB"):
		mult = 1024
		s = strings.TrimSuffix(s, "KB")
	case strings.HasSuffix(s, "K"):
		mult = 1024
		s = strings.TrimSuffix(s, "K")
	case strings.HasSuffix(s, "B"):
		s = strings.TrimSuffix(s, "B")
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("无法解析流量配额 %q（示例：10G、500M、0）", raw)
	}
	return int64(v * mult), nil
}

func fmtBytesCLI(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	case n < 1024*1024*1024:
		return fmt.Sprintf("%.1f MB", float64(n)/(1024*1024))
	default:
		return fmt.Sprintf("%.2f GB", float64(n)/(1024*1024*1024))
	}
}
