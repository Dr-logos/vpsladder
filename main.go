// vpsladder：输入地址、名称、密钥、端口，一条龙搭好 VPS 梯子（sing-box 内核）。
package main

import (
	"os"

	"vpsladder/internal/cli"
	"vpsladder/internal/console"
)

func main() {
	console.Init()
	os.Exit(cli.Run(os.Args[1:]))
}
