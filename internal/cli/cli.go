// Package cli 实现命令行入口与交互式向导。
package cli

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"vpsladder/internal/ai"
	"vpsladder/internal/model"
	"vpsladder/internal/plan"
	"vpsladder/internal/qr"
	"vpsladder/internal/service"
	"vpsladder/internal/version"
)

// Run 是命令行主入口，返回进程退出码；同时记录一条命令级事件供 AI 读取。
func Run(argv []string) int {
	start := time.Now()
	code := run(argv)
	cmd := ""
	if len(argv) > 0 {
		cmd = argv[0]
	}
	ai.LogEvent("info", "cli", "command", map[string]any{
		"command":    cmd,
		"exitCode":   code,
		"durationMs": time.Since(start).Milliseconds(),
		"version":    version.Version,
	})
	return code
}

func run(argv []string) int {
	if len(argv) == 0 {
		if term.IsTerminal(int(os.Stdin.Fd())) {
			return cmdSetup(nil)
		}
		usage()
		return 1
	}
	switch argv[0] {
	case "setup", "install", "deploy":
		return cmdSetup(argv[1:])
	case "attach":
		return cmdAttach(argv[1:])
	case "detach":
		return cmdDetach(argv[1:])
	case "list", "ls":
		return cmdList()
	case "show", "info":
		return cmdShow(argv[1:])
	case "verify", "check":
		return cmdVerify(argv[1:])
	case "inspect", "probe":
		return cmdInspect(argv[1:])
	case "qr":
		return cmdQR(argv[1:])
	case "export":
		return cmdExport(argv[1:])
	case "share":
		return cmdShare(argv[1:])
	case "shares":
		return cmdShares(argv[1:])
	case "rotate":
		return cmdRotate(argv[1:])
	case "import":
		return cmdImport(argv[1:])
	case "uninstall", "remove":
		return cmdUninstall(argv[1:])
	case "ai":
		return cmdAI(argv[1:])
	case "version", "-v", "--version":
		fmt.Printf("vpsladder %s\n", version.Version)
		return 0
	case "help", "-h", "--help":
		usage()
		return 0
	default:
		errf(fmt.Sprintf("未知子命令 %q", argv[0]))
		usage()
		return 2
	}
}

func usage() {
	fmt.Print(`vpsladder - 输入地址、名称、密钥、端口，一条龙搭好 VPS 梯子

用法:
  vpsladder setup [参数]        部署新节点（不带参数会进入四步向导）
  vpsladder attach [参数]       只读挂接已有受管 VPS（多设备统一管理，不修改远端）
  vpsladder detach <名称>       断开挂接（仅删除本机档案，不影响远端）
  vpsladder inspect -host <IP>  只读体检：系统、已装代理、监听端口、会用到哪些端口
  vpsladder list                列出本地已保存的节点
  vpsladder show <名称>         查看节点详情与分享链接
  vpsladder qr <名称>           终端打印二维码，并写出 qr-*.png
  vpsladder verify <名称>       复查远端服务并对 REALITY 做真实 TLS 握手
  vpsladder export <名称>       重新导出客户端配置（mihomo / sing-box / 链接）
  vpsladder share <名称>        生成通用链接与本软件专用分享链接（-only app|general / -json）
  vpsladder shares <节点> ...   受控分享管理（list / new / pause / resume / update / rm / usage）
  vpsladder rotate <名称>       轮换主节点凭据（作废旧主凭据链接，保留受控分享）
  vpsladder import <链接|文件|-> 从分享链接导入本地节点（不连接远端 VPS）
  vpsladder uninstall <名称>    卸载远端服务（--purge 连二进制一起删）
  vpsladder ai status|check|logs   AI 用机器可读状态 / 健康检查 / 日志（JSON）

setup 参数:
  -host      VPS 地址（IP 或域名）
  -name      节点名称
  -secret    root 密码 / 私钥文件路径 / 私钥内容（自动识别）
  -port      SSH 端口（默认 22）
  -user      SSH 用户（仅支持 root，uid=0）
  -key-file  显式指定私钥文件
  -passphrase 私钥口令
  -proto     协议，reality / hy2 / all（默认 reality,hy2）
  -sni       REALITY 伪装域名（默认在 VPS 上实测挑选）
  -reality-port / -hy2-port  自定义端口（默认 443）
  -no-bbr    不开启 BBR
  -dry-run   只生成配置和脚本，不连服务器
  -insecure-hostkey  跳过主机指纹校验
  -home      本地档案目录
  -timeout   SSH 超时（默认 20s）
  -yes       跳过本地同名节点与远端配置覆盖确认

示例:
  vpsladder setup -host 203.0.113.10 -name rn-1                              # 交互输入密码（不回显、不进命令历史）
  vpsladder setup -host 203.0.113.10 -name rn-1 -secret ~/.ssh/id_ed25519 -port 22
  vpsladder setup -host 203.0.113.10 -name rn-1 -secret ~/.ssh/id_ed25519 -dry-run
`)
}

// ---------------- setup ----------------

func cmdSetup(args []string) int {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		nameIn     = fs.String("name", "", "节点名称")
		hostIn     = fs.String("host", "", "VPS 地址")
		sshPort    = fs.Int("port", 22, "SSH 端口")
		userIn     = fs.String("user", "root", "SSH 用户名（仅支持 root）")
		secretIn   = fs.String("secret", "", "root 密码或私钥")
		keyFile    = fs.String("key-file", "", "私钥文件")
		passphrase = fs.String("passphrase", "", "私钥口令")
		protoIn    = fs.String("proto", "", "协议列表")
		sniIn      = fs.String("sni", "", "REALITY 目标域名")
		rPort      = fs.Int("reality-port", 0, "REALITY 端口")
		hPort      = fs.Int("hy2-port", 0, "Hysteria2 端口")
		noBBR      = fs.Bool("no-bbr", false, "禁用 BBR")
		dryRun     = fs.Bool("dry-run", false, "只渲染")
		insecure   = fs.Bool("insecure-hostkey", false, "跳过指纹校验")
		homeIn     = fs.String("home", "", "档案目录")
		timeout    = fs.Duration("timeout", 0, "SSH 超时")
		yes        = fs.Bool("yes", false, "跳过本地同名节点与远端配置覆盖确认")
		force      = fs.Bool("force", false, "强制覆盖已漂移的远端配置（跳过多设备一致性保护）")
	)
	fs.Usage = usage
	if err := fs.Parse(args); err != nil {
		return 2
	}

	interactive := term.IsTerminal(int(os.Stdin.Fd()))

	// 四步向导：地址 → 名称 → 密钥 → 端口
	if *hostIn == "" {
		if !interactive {
			errf("缺少 -host")
			return 2
		}
		*hostIn = ask("VPS 地址（IP 或域名）: ")
	}
	*hostIn = strings.TrimSpace(*hostIn)
	if *hostIn == "" {
		errf("地址不能为空")
		return 2
	}
	if *nameIn == "" && interactive {
		*nameIn = ask(fmt.Sprintf("节点名称 [%s]: ", *hostIn))
	}
	*nameIn = strings.TrimSpace(*nameIn)
	if *nameIn == "" {
		*nameIn = *hostIn
	}
	if *secretIn == "" && *keyFile == "" && os.Getenv("VPSLADDER_SECRET") == "" {
		if !interactive {
			errf("缺少 -secret（root 密码或私钥路径）")
			return 2
		}
		*secretIn = askSecret("root 密码 / 私钥路径（输入不回显）: ")
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if interactive && !given["port"] {
		if v := ask("SSH 端口 [22]: "); v != "" {
			n, err := parsePort(v)
			if err != nil {
				errf(fmt.Sprintf("端口不合法：%s", v))
				return 2
			}
			*sshPort = n
		}
	}

	req := service.Request{
		Host:            *hostIn,
		Name:            *nameIn,
		Port:            *sshPort,
		User:            *userIn,
		Secret:          *secretIn,
		KeyFile:         *keyFile,
		Passphrase:      *passphrase,
		Protocols:       []string{*protoIn},
		RealityPort:     *rPort,
		Hy2Port:         *hPort,
		SNI:             *sniIn,
		NoBBR:           *noBBR,
		InsecureHostKey: *insecure,
		Overwrite:       *yes,
		Force:           *force,
		TimeoutSeconds:  int((*timeout).Seconds()),
	}

	svc, err := service.New(*homeIn)
	if err != nil {
		errf(fmt.Sprintf("初始化档案目录失败：%v", err))
		return 1
	}
	conn, err := req.Connection()
	if err != nil {
		errf(err.Error())
		return 2
	}

	say("")
	say("vpsladder %s  节点=%s  服务器=%s:%d  认证=%s", version.Version, conn.Name, conn.Host, conn.Port, conn.Auth)

	if *dryRun {
		return runDryRun(svc, req, conn)
	}

	// 本地已有同名节点时先确认，防止误把另一台 VPS 覆盖到已有节点档案
	if old, err := svc.Get(conn.Name); err == nil && !*yes {
		if !interactive {
			errf(fmt.Sprintf("本地已存在同名节点 %q（原地址 %s），请使用 -name 改名或显式加 -yes 确认覆盖", conn.Name, old.Connection.Host))
			return 1
		}
		prompt := fmt.Sprintf("本地已有同名节点 %q（原地址 %s），继续会覆盖本地档案。继续？[y/N] ", conn.Name, old.Connection.Host)
		if !confirm(prompt) {
			warn("已取消，请使用 -name 指定新名称")
			return 1
		}
	}

	ctx := context.Background()
	hooks := service.Hooks{
		Event: printEvent,
		HostKey: func(host, fp string, isNew bool) {
			if isNew {
				warn(fmt.Sprintf("首次连接 %s，已记录主机指纹 %s", host, fp))
			}
		},
	}

	result, err := svc.Deploy(ctx, req, hooks)
	if err != nil {
		if service.IsNeedConfirm(err) {
			if interactive && !*yes {
				say("")
				warn(err.Error())
				if !confirm("确认按以上方案继续部署？[y/N] ") {
					warn("已取消，远端未作任何修改")
					return 1
				}
				req.Overwrite = true
				result, err = svc.Deploy(ctx, req, hooks)
			}
		}
		if err != nil {
			errf(err.Error())
			return 1
		}
	}

	for _, w := range result.Warnings {
		warn(w)
	}
	ok("部署完成")
	printSummary(result.Profile)
	say("")
	say("导入方式：Clash/Mihomo 用 mihomo.yaml，sing-box 客户端用 sing-box-client.json，手机可直接粘贴上面的链接。")
	return 0
}

func runDryRun(svc *service.Service, req service.Request, conn model.Connection) int {
	preview, err := svc.Preview(req)
	if err != nil {
		errf(err.Error())
		return 2
	}
	dir := filepath.Join("dryrun-"+safeFileName(conn.Name), "")
	_ = os.MkdirAll(dir, 0o700)
	_ = os.WriteFile(filepath.Join(dir, "sing-box-server.json"), []byte(preview.ServerConfig), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "bootstrap.sh"), []byte(preview.Bootstrap), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "apply.sh"), []byte(preview.Apply), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "mihomo.yaml"), []byte(preview.Mihomo), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "sing-box-client.json"), []byte(preview.SingBoxClient), 0o600)

	say("")
	say("=== sing-box 服务端配置 ===")
	say("%s", preview.ServerConfig)
	say("")
	for _, u := range preview.URIs {
		say("%s", u)
	}
	say("")
	info(fmt.Sprintf("已写入干跑文件：%s（sing-box-server.json / mihomo.yaml / sing-box-client.json / bootstrap.sh / apply.sh）", dir))
	return 0
}

// ---------------- list / show ----------------

func cmdList() int {
	svc, err := service.New("")
	if err != nil {
		errf(err.Error())
		return 1
	}
	profs, err := svc.List()
	if err != nil {
		errf(err.Error())
		return 1
	}
	if len(profs) == 0 {
		say("还没有任何节点。运行 vpsladder setup 开始。")
		return 0
	}
	say("%-18s %-22s %-10s %-28s %s", "名称", "服务器", "SSH", "协议", "更新时间")
	for _, p := range profs {
		var protos []string
		if p.Plan.UseReality {
			protos = append(protos, fmt.Sprintf("reality:%d", p.Plan.Reality.Port))
		}
		if p.Plan.UseHy2 {
			protos = append(protos, fmt.Sprintf("hy2:%d", p.Plan.Hy2.Port))
		}
		sshCol := fmt.Sprintf("%d", p.Connection.Port)
		if p.IsImported() {
			sshCol = "导入"
		}
		say("%-18s %-22s %-10s %-28s %s",
			p.Connection.Name,
			p.Connection.Host,
			sshCol,
			strings.Join(protos, ","),
			p.UpdatedAt.Format("2006-01-02 15:04"))
	}
	return 0
}

func cmdShow(args []string) int {
	if len(args) < 1 {
		errf("用法：vpsladder show <名称>")
		return 2
	}
	svc, err := service.New("")
	if err != nil {
		errf(err.Error())
		return 1
	}
	p, err := svc.Get(args[0])
	if err != nil {
		errf(err.Error())
		return 1
	}
	printSummary(p)
	if len(p.Verify) > 0 {
		say("")
		say("上次远端复查：")
		for k, v := range p.Verify {
			say("  %-14s %s", k, v)
		}
	}
	return 0
}

// ---------------- verify ----------------

func cmdVerify(args []string) int {
	if len(args) < 1 {
		errf("用法：vpsladder verify <名称>")
		return 2
	}
	svc, err := service.New("")
	if err != nil {
		errf(err.Error())
		return 1
	}
	res, err := svc.Verify(context.Background(), args[0], service.Hooks{Event: printEvent})
	for k, v := range res {
		say("  %-14s %s", k, v)
	}
	if err != nil {
		errf(err.Error())
		return 1
	}
	ok("远端服务正常")
	return 0
}

// ---------------- inspect ----------------

func cmdInspect(args []string) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	hostIn := fs.String("host", "", "VPS 地址")
	sshPort := fs.Int("port", 22, "SSH 端口")
	userIn := fs.String("user", "root", "SSH 用户名（仅支持 root）")
	secretIn := fs.String("secret", "", "root 密码或私钥（缺省读 VPSLADDER_SECRET）")
	keyFile := fs.String("key-file", "", "私钥文件")
	passphrase := fs.String("passphrase", "", "私钥口令")
	homeIn := fs.String("home", "", "档案目录")
	timeout := fs.Duration("timeout", 20*time.Second, "SSH 超时")
	fs.Usage = usage
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *hostIn == "" {
		errf("用法：vpsladder inspect -host <IP> [-port 22] [-secret ~/.ssh/id_ed25519]（或经 VPSLADDER_SECRET 传入密码）")
		return 2
	}
	svc, err := service.New(*homeIn)
	if err != nil {
		errf(err.Error())
		return 1
	}
	req := service.Request{
		Host:           *hostIn,
		Name:           "inspect",
		Port:           *sshPort,
		User:           *userIn,
		Secret:         *secretIn,
		KeyFile:        *keyFile,
		Passphrase:     *passphrase,
		TimeoutSeconds: int((*timeout).Seconds()),
	}
	hooks := service.Hooks{
		Event: func(e service.Event) {},
		HostKey: func(host, fp string, isNew bool) {
			if isNew {
				warn(fmt.Sprintf("首次连接 %s，已记录指纹 %s", host, fp))
			}
		},
	}
	hi, err := svc.Inspect(context.Background(), req, hooks)
	if err != nil {
		errf(err.Error())
		return 1
	}

	say("")
	say("── 远端现状（只读，未做任何修改）────────────────────")
	say("系统        %s", hi.OSName)
	say("内核/架构   %s  %s  %s", hi.Kernel, hi.Arch, hi.Virt)
	say("资源        内存 %dMB  磁盘剩余 %dMB", hi.MemMB, hi.DiskFreeMB)
	say("权限        root=%v  systemd=%v  包管理器=%s", hi.IsRoot, hi.HasSystemd, hi.PackageManager)
	say("公网        IPv4=%s  IPv6=%s  NAT=%v", orNone(hi.PublicIPv4), orNone(hi.PublicIPv6), hi.NATLikely)
	say("防火墙      ufw=%v  firewalld=%v", hi.UFWActive, hi.FirewalldActive)
	say("")
	say("已装代理二进制：")
	if len(hi.ProxyBins) == 0 {
		say("  （无）")
	}
	for k, v := range hi.ProxyBins {
		say("  %-12s %s", k, v)
	}
	say("")
	say("运行中的相关服务：")
	if len(hi.RunningUnits) == 0 {
		say("  （无）")
	}
	for _, u := range hi.RunningUnits {
		say("  %s", u)
	}
	say("")
	say("监听端口：")
	if len(hi.ListeningPorts) == 0 {
		say("  （无）")
	}
	for _, p := range hi.ListeningPorts {
		say("  %s", p)
	}
	say("")
	say("443 占用      TCP=%v  UDP=%v", hi.TCP443Busy, hi.UDP443Busy)
	say("已有 sing-box 配置=%s  unit=%s（%s）", orNone(hi.Raw["EXIST_CONFIG"]), orNone(hi.Raw["EXIST_UNIT"]), orNone(hi.Raw["EXIST_UNIT_PATH"]))
	say("vpsladder 布局 %s  历史备份=%s", orNone(hi.Raw["VPSLADDER_LAYOUT"]), orNone(hi.Raw["EXIST_BACKUP"]))

	layout := service.ChooseRemoteLayout(hi)
	planned, planErr := plan.Build("inspect", hi.PublicIPv4, hi, *sshPort, plan.Options{Layout: layout})
	tcpPort, udpPort := 443, 443
	if planErr == nil {
		tcpPort, udpPort = planned.Reality.Port, planned.Hy2.Port
	}
	say("")
	say("如果现在部署（布局=%s）：REALITY 会绑 %d/tcp，Hysteria2 会绑 %d/udp", layout, tcpPort, udpPort)
	if risk, need := service.AnalyzeRemoteRisk(hi, planned); need {
		warn(risk.FormatSummary())
	}
	return 0
}

func orNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "无"
	}
	return s
}

// ---------------- qr ----------------

func cmdQR(args []string) int {
	if len(args) < 1 {
		errf("用法：vpsladder qr <名称>")
		return 2
	}
	svc, err := service.New("")
	if err != nil {
		errf(err.Error())
		return 1
	}
	p, err := svc.Get(args[0])
	if err != nil {
		errf(err.Error())
		return 1
	}
	links := qr.Split(p.URIs)
	if len(links) == 0 {
		errf("这个节点没有可用的分享链接，先跑一次 setup")
		return 1
	}
	dir := svc.ProfileDir(p.Connection.Name)
	files, err := qr.WriteFiles(dir, links)
	if err != nil {
		errf(err.Error())
		return 1
	}
	for _, label := range []string{"reality", "hy2"} {
		link, ok := links[label]
		if !ok {
			continue
		}
		art, err := qr.ASCII(link)
		if err != nil {
			errf(err.Error())
			return 1
		}
		say("")
		say("%s  %s", strings.ToUpper(label), link)
		say("%s", art)
	}
	say("")
	for label, path := range files {
		say("  %-8s %s", label, path)
	}
	say("")
	say("手机扫上面的码，或用客户端导入同目录的 mihomo.yaml。")
	return 0
}

// ---------------- export ----------------

func cmdExport(args []string) int {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	out := fs.String("out", "", "输出目录")
	print := fs.Bool("print", false, "同时在终端打印链接")
	fs.Usage = usage
	if err := fs.Parse(reorderFlags(args, map[string]bool{"out": true})); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		errf("用法：vpsladder export <名称> [-out 目录] [-print]")
		return 2
	}
	svc, err := service.New("")
	if err != nil {
		errf(err.Error())
		return 1
	}
	files, uris, err := svc.Export(fs.Arg(0), *out)
	if err != nil {
		errf(err.Error())
		return 1
	}
	for label, path := range files {
		say("  %-10s %s", label, path)
	}
	if *print {
		for _, u := range uris {
			say("%s", u)
		}
	}
	return 0
}

// ---------------- uninstall ----------------

func cmdUninstall(args []string) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	purge := fs.Bool("purge", false, "连 sing-box 二进制、证书、状态一起删除")
	local := fs.Bool("local", false, "只删本地档案，不连服务器")
	fs.Usage = usage
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		errf("用法：vpsladder uninstall <名称> [-purge] [-local]")
		return 2
	}
	name := fs.Arg(0)
	svc, err := service.New("")
	if err != nil {
		errf(err.Error())
		return 1
	}
	if *local {
		if err := svc.RemoveLocal(name); err != nil {
			errf(err.Error())
			return 1
		}
		ok("本地档案已删除：" + name)
		return 0
	}
	if err := svc.Uninstall(context.Background(), name, *purge, service.Hooks{Event: printEvent}); err != nil {
		errf(err.Error())
		return 1
	}
	ok("远端已卸载，本地档案已删除")
	return 0
}

// ---------------- 共享辅助 ----------------

func printEvent(e service.Event) {
	switch e.Kind {
	case "log":
		fmt.Printf("        %s\n", e.Message)
	case "info":
		if e.Percent > 0 {
			fmt.Printf("[%3d%%] %s\n", e.Percent, e.Message)
			return
		}
		fmt.Printf("[*] %s\n", e.Message)
	case "error":
		fmt.Printf("[%3d%%] [x] %s\n", e.Percent, e.Message)
	default:
		if e.Percent >= 0 {
			fmt.Printf("[%3d%%] %s\n", e.Percent, e.Message)
		} else {
			fmt.Printf("[*] %s\n", e.Message)
		}
	}
}

func printSummary(p model.Profile) {
	say("")
	say("────────────────────────────────────────────")
	say("节点      %s", p.Connection.Name)
	if p.IsImported() {
		say("服务器    %s  （分享链接导入 · 仅本地）", p.Connection.Host)
	} else {
		say("服务器    %s  SSH %d", p.Connection.Host, p.Connection.Port)
	}
	if p.Plan.UseReality {
		say("REALITY   TCP/%d  伪装=%s", p.Plan.Reality.Port, p.Plan.Reality.SNI)
	}
	if p.Plan.UseHy2 {
		say("Hysteria2 UDP/%d", p.Plan.Hy2.Port)
	}
	say("────────────────────────────────────────────")
	for _, u := range p.URIs {
		say("%s", u)
	}
	if len(p.Files) > 0 {
		say("")
		for label, path := range p.Files {
			say("  %-8s %s", label, path)
		}
	}
}

func ask(label string) string {
	fmt.Print(label)
	r := bufio.NewReader(os.Stdin)
	line, err := r.ReadString('\n')
	if err != nil && line == "" {
		return ""
	}
	return strings.TrimSpace(line)
}

func askSecret(label string) string {
	fmt.Print(label)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		fmt.Println()
		if err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	return ask("")
}

func confirm(label string) bool {
	ans := strings.ToLower(ask(label))
	return ans == "y" || ans == "yes"
}

func parsePort(s string) (int, error) {
	var n int
	_, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &n)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("端口不合法")
	}
	return n, nil
}

func safeFileName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "node"
	}
	r := strings.NewReplacer(":", "_", "/", "_", "\\", "_", "*", "_", "?", "_", "\"", "_", "<", "_", ">", "_", "|", "_")
	return r.Replace(s)
}

// reorderFlags 把写在位置参数后面的选项移到前面，使 `export <名称> -out <目录>` 与 `export -out <目录> <名称>` 都能正常解析。
func reorderFlags(args []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

func say(format string, a ...any) {
	fmt.Printf(format+"\n", a...)
}

func ok(msg string)   { fmt.Printf("[ok] %s\n", msg) }
func info(msg string) { fmt.Printf("[*] %s\n", msg) }
func warn(msg string) { fmt.Printf("[!] %s\n", msg) }
func errf(msg string) { fmt.Fprintf(os.Stderr, "[x] %s\n", msg) }
