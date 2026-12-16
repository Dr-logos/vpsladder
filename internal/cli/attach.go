package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"strings"

	"vpsladder/internal/service"
)

func cmdAttach(args []string) int {
	fs := flag.NewFlagSet("attach", flag.ContinueOnError)
	host := fs.String("host", "", "VPS 地址（IP 或域名）")
	name := fs.String("name", "", "保存到本地的节点名称（留空默认用远端名）")
	port := fs.Int("port", 22, "SSH 端口")
	user := fs.String("user", "root", "SSH 用户（仅支持 root）")
	secret := fs.String("secret", "", "root 密码 / 私钥路径 / 私钥内容（也可通过 VPSLADDER_SECRET 传入）")
	keyFile := fs.String("key-file", "", "显式指定私钥文件")
	passphrase := fs.String("passphrase", "", "私钥口令")
	insecure := fs.Bool("insecure-hostkey", false, "跳过主机指纹校验")
	refreshName := fs.String("refresh", "", "刷新已有 SSH 节点的远端主配置（只读远端）")
	yes := fs.Bool("yes", false, "跳过本地同名覆盖确认")
	asJSON := fs.Bool("json", false, "输出 JSON（不含任何私钥、密码或分享链接）")
	homeIn := fs.String("home", "", "本地档案目录")
	timeout := fs.Int("timeout", 20, "SSH 超时秒数")

	valFlags := map[string]bool{
		"host": true, "name": true, "port": true, "user": true,
		"secret": true, "key-file": true, "passphrase": true,
		"refresh": true, "home": true, "timeout": true,
	}
	if err := fs.Parse(reorderFlags(args, valFlags)); err != nil {
		return 2
	}

	svc, err := service.New(*homeIn)
	if err != nil {
		errf(err.Error())
		return 1
	}
	hooks := service.Hooks{
		HostKey: func(h, fp string, isNew bool) {
			if *asJSON {
				return
			}
			if isNew {
				say("首次连接 %s，已记录指纹 %s", h, fp)
			} else {
				say("已校验主机指纹 %s", fp)
			}
		},
	}

	// 模式 1：刷新已有挂接 / SSH 节点
	if target := strings.TrimSpace(*refreshName); target != "" {
		res, err := svc.RefreshAttach(context.Background(), target, hooks)
		if err != nil {
			errf(err.Error())
			return 1
		}
		if *asJSON {
			return printAttachResultJSON("refreshed", res)
		}
		ok(fmt.Sprintf("已刷新本地档案「%s」（只读远端，未修改服务器配置）", res.Profile.Connection.Name))
		say("  远端布局：%s  |  REALITY=%v  |  HY2=%v", res.Profile.Plan.EffectiveLayout(), res.Profile.Plan.UseReality, res.Profile.Plan.UseHy2)
		say("  本地产物：%s", res.Dir)
		return 0
	}

	// 模式 2：新挂接已有节点
	req := service.AttachRequest{
		Host:            strings.TrimSpace(*host),
		Name:            strings.TrimSpace(*name),
		Port:            *port,
		User:            strings.TrimSpace(*user),
		Secret:          *secret,
		KeyFile:         strings.TrimSpace(*keyFile),
		Passphrase:      *passphrase,
		InsecureHostKey: *insecure,
		Overwrite:       *yes,
		TimeoutSeconds:  *timeout,
	}
	if req.Host == "" {
		errf("用法：vpsladder attach -host <IP> [-name 名称] [-port 22] [-secret 密码或私钥] [-yes] [-json]\n      vpsladder attach -refresh <节点名称>")
		return 2
	}

	pv, err := svc.AttachPreview(context.Background(), req, hooks)
	if err != nil {
		errf(err.Error())
		return 1
	}
	if !*asJSON {
		say("远端只读预览：")
		say("  远端名称：%s  （本地名称：%s）", pv.RemoteName, pv.LocalName)
		say("  布局：%s  |  配置：%s", pv.Layout, pv.ConfigPath)
		if pv.ShareReadError != "" {
			say("  协议：REALITY=%v(%d)  HY2=%v(%d)", pv.UseReality, pv.RealityPort, pv.UseHy2, pv.Hy2Port)
			warn("读取远端受控分享列表失败（不影响挂接主节点，请稍后核对 /etc/vpsladder/shares.json）：" + pv.ShareReadError)
		} else {
			say("  协议：REALITY=%v(%d)  HY2=%v(%d)  受控分享：%d 条", pv.UseReality, pv.RealityPort, pv.UseHy2, pv.Hy2Port, pv.ShareCount)
		}
	}

	if pv.NameExists && !req.Overwrite {
		if *asJSON {
			errf(fmt.Sprintf("本地已存在同名节点 %q（冲突类型：%s），请传 -yes 确认覆盖或用 -name 指定新名称", pv.LocalName, pv.ConflictKind))
			return 1
		}
		switch pv.ConflictKind {
		case "import_upgrade":
			warn(fmt.Sprintf("本地已存在同名导入节点 %q，继续将升级为 SSH 挂接档案（获得管理权限，远端不受影响）。", pv.LocalName))
		case "same_host_refresh":
			say("本地已存在同主机的 SSH 节点 %q，继续将只读刷新本地配置与产物。", pv.LocalName)
		default:
			warn(fmt.Sprintf("本地已存在不同主机（%s）的同名 SSH 节点 %q，覆盖会丢失旧档案的 SSH 凭据！", pv.ExistingHost, pv.LocalName))
		}
		if !confirm("确认继续并保存本地档案？[y/N] ") {
			say("已取消。")
			return 0
		}
		req.Overwrite = true
	}

	res, err := svc.Attach(context.Background(), req, hooks)
	if err != nil {
		errf(err.Error())
		return 1
	}
	if *asJSON {
		return printAttachResultJSON("attached", res)
	}
	ok(fmt.Sprintf("已挂接节点「%s」（全程只读远端，未修改配置或重启服务）", res.Profile.Connection.Name))
	say("  本地产物：%s", res.Dir)
	return 0
}

func cmdDetach(args []string) int {
	fs := flag.NewFlagSet("detach", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "跳过确认")
	homeIn := fs.String("home", "", "本地档案目录")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"home": true})); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		errf("用法：vpsladder detach <挂接节点名称> [-yes]")
		return 2
	}
	name := fs.Arg(0)
	if !*yes && !confirm(fmt.Sprintf("仅删除本机挂接档案 %q（不会连接或影响远端服务器），确认？[y/N] ", name)) {
		say("已取消。")
		return 0
	}
	svc, err := service.New(*homeIn)
	if err != nil {
		errf(err.Error())
		return 1
	}
	if err := svc.Detach(name); err != nil {
		errf(err.Error())
		return 1
	}
	ok("已断开挂接并删除本地档案（远端服务器未受任何影响）：" + name)
	return 0
}

// printAttachResultJSON 仅输出脱敏后的节点摘要（绝不包含 SSH 凭据、REALITY 私钥、HY2 密码或分享链接）。
func printAttachResultJSON(action string, res *service.Result) int {
	p := res.Profile
	out := map[string]any{
		"action":      action,
		"localName":   p.Connection.Name,
		"remoteName":  p.Plan.Name,
		"host":        p.Connection.Host,
		"sshPort":     p.Connection.Port,
		"source":      p.EffectiveSource(),
		"attached":    p.Attached,
		"layout":      p.Plan.EffectiveLayout(),
		"useReality":  p.Plan.UseReality,
		"realityPort": p.Plan.Reality.Port,
		"realitySNI":  p.Plan.Reality.SNI,
		"useHy2":      p.Plan.UseHy2,
		"hy2Port":     p.Plan.Hy2.Port,
		"hy2Pinned":   p.Plan.Hy2.CertPinSHA256 != "",
		"enableBBR":   p.Plan.EnableBBR,
		"dir":         res.Dir,
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
	return 0
}
