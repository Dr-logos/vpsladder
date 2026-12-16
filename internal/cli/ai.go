package cli

import (
	"encoding/json"
	"flag"
	"fmt"

	"vpsladder/internal/ai"
)

// cmdAI 是给 AI / 自动化用的机器可读接口。
func cmdAI(args []string) int {
	if len(args) == 0 {
		return cmdAIStatus(nil)
	}
	switch args[0] {
	case "status":
		return cmdAIStatus(args[1:])
	case "check":
		return cmdAICheck(args[1:])
	case "logs":
		return cmdAILogs(args[1:])
	case "help", "-h", "--help":
		printAIUsage()
		return 0
	default:
		errf(fmt.Sprintf("未知 ai 子命令 %q", args[0]))
		printAIUsage()
		return 2
	}
}

func printAIUsage() {
	fmt.Print(`vpsladder ai - 给 AI / 自动化用的机器可读接口

用法:
  vpsladder ai status [-home DIR]        输出当前状态 JSON
  vpsladder ai check  [-home DIR]        健康检查 JSON；退出码 0=通过 1=有警告 2=有失败
  vpsladder ai logs [-n 50] [-home DIR]  输出内核日志与事件日志最后 N 条（JSON）

输出不含任何密码/密钥；事件日志位于 <数据目录>/logs/events.jsonl。
详见 docs/AI.md。
`)
}

func printAIJSON(v any) int {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		errf(err.Error())
		return 1
	}
	fmt.Println(string(b))
	return 0
}

func cmdAIStatus(args []string) int {
	fs := flag.NewFlagSet("ai status", flag.ContinueOnError)
	home := fs.String("home", "", "数据目录（默认使用共享数据目录）")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	st, err := ai.BuildStatus(*home)
	if err != nil {
		errf(err.Error())
		return 1
	}
	return printAIJSON(st)
}

func cmdAICheck(args []string) int {
	fs := flag.NewFlagSet("ai check", flag.ContinueOnError)
	home := fs.String("home", "", "数据目录")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rep := ai.RunChecks(*home)
	if code := printAIJSON(rep); code != 0 {
		return code
	}
	if !rep.OK {
		return 2
	}
	for _, c := range rep.Checks {
		if c.Status == "warn" {
			return 1
		}
	}
	return 0
}

func cmdAILogs(args []string) int {
	fs := flag.NewFlagSet("ai logs", flag.ContinueOnError)
	n := fs.Int("n", 50, "每类日志返回的行数")
	home := fs.String("home", "", "数据目录")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *n < 0 {
		*n = 0
	}
	if *n > 2000 {
		*n = 2000
	}
	d, err := ai.DumpLogs(*home, *n)
	if err != nil {
		errf(err.Error())
		return 1
	}
	return printAIJSON(d)
}
