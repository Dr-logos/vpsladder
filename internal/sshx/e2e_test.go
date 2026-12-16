package sshx

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"vpsladder/internal/model"
)

// TestTransportE2E 对着一个真实的 sshd 跑通认证、脚本流、标记协议和文件上传。
// 需要 VPSLADDER_E2E_HOST / _PORT / _USER / _KEY 四个环境变量，缺省跳过。
func TestTransportE2E(t *testing.T) {
	host := os.Getenv("VPSLADDER_E2E_HOST")
	if host == "" {
		t.Skip("未配置 VPSLADDER_E2E_HOST，跳过真实 SSH 联调")
	}
	port, _ := strconv.Atoi(os.Getenv("VPSLADDER_E2E_PORT"))
	c := model.Connection{
		Name:    "e2e",
		Host:    host,
		Port:    port,
		User:    os.Getenv("VPSLADDER_E2E_USER"),
		KeyPath: os.Getenv("VPSLADDER_E2E_KEY"),
	}

	khPath := filepath.Join(t.TempDir(), "known_hosts.json")
	var sawNew bool
	cli, err := Dial(c, Options{
		Timeout:        10 * time.Second,
		KnownHostsPath: khPath,
		OnHostKey: func(_, _ string, isNew bool) {
			sawNew = isNew
		},
	})
	if err != nil {
		t.Fatalf("连接失败：%v", err)
	}
	defer cli.Close()
	if !sawNew {
		t.Fatal("首次连接应记录指纹")
	}

	out, err := cli.RunScript("printf '__LADDER__|progress|7|hi\\n'; uname -m\n", 20*time.Second, nil)
	if err != nil {
		t.Fatalf("执行脚本失败：%v", err)
	}
	if !strings.Contains(out, "__LADDER__|progress|7|hi") {
		t.Fatalf("标记行没有回传：%q", out)
	}

	payload := []byte("vpsladder-upload-test\n")
	remote := "/tmp/vpsladder-e2e-upload.txt"
	if err := cli.Upload(remote, payload, "0644"); err != nil {
		t.Fatalf("上传失败：%v", err)
	}
	cat, err := cli.Run("cat "+remote+" ; rm -f "+remote, 15*time.Second, nil)
	if err != nil {
		t.Fatalf("读回上传内容失败：%v", err)
	}
	if strings.TrimSpace(cat) != strings.TrimSpace(string(payload)) {
		t.Fatalf("上传内容不一致：%q", cat)
	}

	// 第二次连接应命中已知指纹
	cli2, err := Dial(c, Options{Timeout: 10 * time.Second, KnownHostsPath: khPath})
	if err != nil {
		t.Fatalf("第二次连接失败：%v", err)
	}
	cli2.Close()

	// 非零退出码必须变成明确错误
	if _, err := cli.Run("exit 3", 10*time.Second, nil); err == nil {
		t.Fatal("非零退出码应报错")
	}
}
