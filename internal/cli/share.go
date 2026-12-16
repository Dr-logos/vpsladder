package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"vpsladder/internal/service"
	"vpsladder/internal/share"
)

// ---------------- share ----------------

func cmdShare(args []string) int {
	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	only := fs.String("only", "all", "输出范围：all / app / general")
	proto := fs.String("proto", "", "筛选协议：reality / hy2 / all")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出")
	homeIn := fs.String("home", "", "档案目录")
	fs.Usage = usage
	if err := fs.Parse(reorderFlags(args, map[string]bool{"only": true, "proto": true, "home": true})); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		errf("用法：vpsladder share <名称> [-only all|app|general] [-proto reality|hy2|all] [-json]")
		return 2
	}
	mode := strings.ToLower(strings.TrimSpace(*only))
	if mode != "all" && mode != "app" && mode != "general" {
		errf(fmt.Sprintf("未知 -only 值 %q，可选：all / app / general", *only))
		return 2
	}

	svc, err := service.New(*homeIn)
	if err != nil {
		errf(err.Error())
		return 1
	}
	var protos []string
	if strings.TrimSpace(*proto) != "" {
		protos = []string{*proto}
	}
	bundle, err := svc.ShareLinks(fs.Arg(0), protos)
	if err != nil {
		errf(err.Error())
		return 1
	}

	if *asJSON {
		out := map[string]any{
			"name":       bundle.Name,
			"source":     bundle.Source,
			"hasReality": bundle.HasReality,
			"hasHy2":     bundle.HasHy2,
			"hy2Pinned":  bundle.Hy2Pinned,
		}
		if mode == "all" || mode == "general" {
			out["general"] = bundle.General
		}
		if mode == "all" || mode == "app" {
			out["appLink"] = bundle.AppLink
		}
		b, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			errf(err.Error())
			return 1
		}
		fmt.Println(string(b))
		return 0
	}

	if mode == "app" {
		fmt.Println(bundle.AppLink)
		return 0
	}
	if mode == "general" {
		for _, u := range bundle.General {
			fmt.Println(u)
		}
		return 0
	}

	say("")
	say("── 节点分享 · %s ─────────────────────────────", bundle.Name)
	say("")
	say("【本软件专用链接】（推荐：包含全部已选协议及 HY2 证书固定）")
	say("%s", bundle.AppLink)
	say("")
	say("【通用链接】（可导入 Shadowrocket / v2rayNG / NekoBox 等客户端）")
	for _, u := range bundle.General {
		say("%s", u)
	}
	say("")
	warn("链接等同于节点凭据，拿到的人都能使用你的节点；不要发到公开群。")
	return 0
}

// ---------------- import ----------------

func cmdImport(args []string) int {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	nameIn := fs.String("name", "", "自定义节点名称（留空则使用链接里的名称）")
	yes := fs.Bool("yes", false, "同名时直接覆盖，不询问")
	homeIn := fs.String("home", "", "档案目录")
	fs.Usage = usage
	if err := fs.Parse(reorderFlags(args, map[string]bool{"name": true, "home": true})); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		errf("用法：vpsladder import [-name 名称] [-yes] <链接|文件路径|->")
		return 2
	}

	raw, err := readImportInput(fs.Arg(0))
	if err != nil {
		errf(err.Error())
		return 1
	}

	svc, err := service.New(*homeIn)
	if err != nil {
		errf(err.Error())
		return 1
	}

	req := service.ImportRequest{
		Link:      raw,
		Name:      strings.TrimSpace(*nameIn),
		Overwrite: *yes,
	}
	res, err := svc.ImportShareLink(req)
	if err != nil {
		var dup *service.DuplicateNameError
		if errors.As(err, &dup) && !*yes {
			interactive := term.IsTerminal(int(os.Stdin.Fd()))
			if !interactive {
				errf(dup.Error())
				return 1
			}
			warn(fmt.Sprintf("本地已有同名节点 %q（原地址 %s）。", dup.Name, dup.ExistingHost))
			newName := ask(fmt.Sprintf("输入新名称（直接回车改名为 %s，输入 overwrite 覆盖原节点，Ctrl+C 取消）: ", dup.SuggestedName))
			switch strings.ToLower(strings.TrimSpace(newName)) {
			case "":
				req.Name = dup.SuggestedName
			case "overwrite":
				req.Overwrite = true
			default:
				req.Name = strings.TrimSpace(newName)
			}
			res, err = svc.ImportShareLink(req)
		}
		if err != nil {
			errf(err.Error())
			return 1
		}
	}

	ok("已导入本地节点：" + res.Profile.Connection.Name)
	printSummary(res.Profile)
	return 0
}

func readImportInput(arg string) (string, error) {
	if arg == "-" {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, share.MaxLinkBytes+1))
		if err != nil {
			return "", fmt.Errorf("读取标准输入失败：%w", err)
		}
		if len(b) > share.MaxLinkBytes {
			return "", fmt.Errorf("输入内容超过 %d 字节上限", share.MaxLinkBytes)
		}
		return string(b), nil
	}
	lower := strings.ToLower(strings.TrimSpace(arg))
	if strings.HasPrefix(lower, "vpsladder://") ||
		strings.HasPrefix(lower, "vless://") ||
		strings.HasPrefix(lower, "hysteria2://") ||
		strings.HasPrefix(lower, "hy2://") {
		return arg, nil
	}
	if fi, err := os.Stat(arg); err == nil && !fi.IsDir() {
		if fi.Size() > share.MaxLinkBytes {
			return "", fmt.Errorf("文件过大（超过 %d 字节上限）", share.MaxLinkBytes)
		}
		b, err := os.ReadFile(arg)
		if err != nil {
			return "", fmt.Errorf("读取链接文件失败：%w", err)
		}
		return string(b), nil
	}
	return arg, nil
}
