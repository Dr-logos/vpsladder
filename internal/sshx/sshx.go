// Package sshx 封装 SSH 连接：认证自动识别、主机指纹首次信任、命令流式执行。
package sshx

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"vpsladder/internal/model"
)

// Options 控制连接行为。
type Options struct {
	Timeout         time.Duration
	InsecureHostKey bool
	KnownHostsPath  string
	OnHostKey       func(host, fingerprint string, isNew bool)
}

// Client 是一个已建立的 SSH 连接。
type Client struct {
	conn *ssh.Client
	Host string
	Port int
}

// Dial 建立连接。认证方式按 私钥内容 > 私钥文件 > 密码 的顺序自动尝试。
func Dial(c model.Connection, opt Options) (*Client, error) {
	host := strings.TrimSpace(c.Host)
	if host == "" {
		return nil, fmt.Errorf("地址为空：需要 VPS 的 IP 或域名")
	}
	if c.Port == 0 {
		c.Port = 22
	}
	user := strings.TrimSpace(c.User)
	if user == "" {
		user = "root"
	}
	methods, err := authMethods(c)
	if err != nil {
		return nil, err
	}

	kh, err := LoadKnownHosts(opt.KnownHostsPath)
	if err != nil {
		return nil, err
	}

	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}

	cfg := &ssh.ClientConfig{
		User: user,
		Auth: methods,
		HostKeyCallback: func(h string, remote net.Addr, key ssh.PublicKey) error {
			isNew, err := kh.Check(h, key, opt.InsecureHostKey)
			if opt.OnHostKey != nil {
				opt.OnHostKey(h, ssh.FingerprintSHA256(key), isNew)
			}
			return err
		},
		Timeout: timeout,
	}

	addr := net.JoinHostPort(host, strconv.Itoa(c.Port))
	raw, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return nil, classifyDialError(err, c)
	}
	return &Client{conn: raw, Host: host, Port: c.Port}, nil
}

func classifyDialError(err error, c model.Connection) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "unable to authenticate"), strings.Contains(msg, "no supported methods remain"):
		return fmt.Errorf("认证失败：%s@%s:%d 拒绝了当前密码/私钥（确认是 root 密码，或私钥已加入 authorized_keys）", c.User, c.Host, c.Port)
	case strings.Contains(msg, "connection refused"):
		return fmt.Errorf("连接被拒绝：%s:%d 没有 SSH 服务在监听（确认端口，RackNerd 默认 22 有时被改）", c.Host, c.Port)
	case strings.Contains(msg, "i/o timeout"), strings.Contains(msg, "connection timed out"):
		return fmt.Errorf("连接超时：%s:%d 不可达（IP 是否已开机、本机网络是否被限制出站 22 端口）", c.Host, c.Port)
	case strings.Contains(msg, "host key"):
		return err
	}
	return fmt.Errorf("SSH 连接失败：%w", err)
}

// Close 关闭连接。
func (c *Client) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// Run 执行一条命令并流式回传输出。
func (c *Client) Run(cmd string, timeout time.Duration, onLine func(string)) (string, error) {
	return c.exec(cmd, nil, timeout, onLine)
}

// RunScript 把脚本内容通过 stdin 交给远端 sh 执行，避免引号转义问题。
func (c *Client) RunScript(script string, timeout time.Duration, onLine func(string)) (string, error) {
	return c.exec("sh -s", strings.NewReader(script), timeout, onLine)
}

func (c *Client) exec(cmd string, stdin io.Reader, timeout time.Duration, onLine func(string)) (string, error) {
	session, err := c.conn.NewSession()
	if err != nil {
		return "", fmt.Errorf("创建 SSH 会话失败：%w", err)
	}
	defer session.Close()
	if stdin != nil {
		session.Stdin = stdin
	}

	stdout, err := session.StdoutPipe()
	if err != nil {
		return "", err
	}
	stderr, err := session.StderrPipe()
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	var mu sync.Mutex
	var wg sync.WaitGroup
	drain := func(r io.Reader) {
		defer wg.Done()
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := sc.Text()
			mu.Lock()
			buf.WriteString(line)
			buf.WriteByte('\n')
			mu.Unlock()
			if onLine != nil {
				onLine(line)
			}
		}
	}
	wg.Add(2)
	go drain(stdout)
	go drain(stderr)

	var timer *time.Timer
	if timeout > 0 {
		timer = time.AfterFunc(timeout, func() {
			_ = session.Close()
		})
	}

	// 必须先 Start 再 Wait；出错时也要先 Close 让管道读到 EOF，否则 drain goroutine 会永久阻塞。
	var waitErr error
	if startErr := session.Start(cmd); startErr != nil {
		waitErr = startErr
	} else {
		waitErr = session.Wait()
	}
	if timer != nil {
		timer.Stop()
	}
	_ = session.Close()
	wg.Wait()

	mu.Lock()
	out := buf.String()
	mu.Unlock()

	if waitErr != nil {
		var exitErr *ssh.ExitError
		if errors.As(waitErr, &exitErr) {
			return out, fmt.Errorf("远端命令退出码 %d：%s", exitErr.ExitStatus(), tail(out, 400))
		}
		return out, waitErr
	}
	return out, nil
}

// Upload 通过 stdin 把字节写入远端文件（二进制安全，umask 077 消除权限窗口，不经 shell 解释）。
func (c *Client) Upload(path string, data []byte, mode string) error {
	if mode == "" {
		mode = "0644"
	}
	if !isOctalMode(mode) {
		return fmt.Errorf("非法文件权限模式：%q", mode)
	}
	dir := dirOf(path)
	cmd := fmt.Sprintf("umask 077 && mkdir -p %s && cat > %s && chmod %s %s", shellQuote(dir), shellQuote(path), mode, shellQuote(path))
	session, err := c.conn.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	session.Stdin = bytes.NewReader(data)
	var stderr bytes.Buffer
	session.Stderr = &stderr
	if err := session.Run(cmd); err != nil {
		return fmt.Errorf("上传 %s 失败：%v %s", path, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func isOctalMode(mode string) bool {
	if len(mode) < 3 || len(mode) > 4 {
		return false
	}
	for i := 0; i < len(mode); i++ {
		if mode[i] < '0' || mode[i] > '7' {
			return false
		}
	}
	return true
}

func dirOf(p string) string {
	i := strings.LastIndex(p, "/")
	if i <= 0 {
		return "/"
	}
	return p[:i]
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	start := len(s) - n
	// 跳过 UTF-8 续字节，避免把中文字符从中间截断成乱码
	for start < len(s) && (s[start]&0xC0) == 0x80 {
		start++
	}
	return s[start:]
}

// authMethods 依据 Connection 里实际提供的凭据组装认证方法。
func authMethods(c model.Connection) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	var firstErr error

	tryKey := func(body []byte, source string) {
		signer, err := parsePrivateKey(body, c.Passphrase)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s 解析失败：%w", source, err)
			}
			return
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}

	if strings.Contains(c.KeyInline, "PRIVATE KEY") {
		tryKey([]byte(c.KeyInline), "内联私钥")
	}
	if c.KeyPath != "" {
		body, err := os.ReadFile(c.KeyPath)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("读取私钥 %s 失败：%w", c.KeyPath, err)
			}
		} else {
			tryKey(body, "私钥文件 "+c.KeyPath)
		}
	}
	if c.Password != "" {
		pw := c.Password
		methods = append(methods,
			ssh.Password(pw),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				ans := make([]string, len(questions))
				for i := range ans {
					ans[i] = pw
				}
				return ans, nil
			}),
		)
	}

	if len(methods) == 0 {
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, fmt.Errorf("没有可用凭据：请提供 root 密码或 SSH 私钥")
	}
	return methods, nil
}

func parsePrivateKey(body []byte, passphrase string) (ssh.Signer, error) {
	signer, err := ssh.ParsePrivateKey(body)
	if err == nil {
		return signer, nil
	}
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) || strings.Contains(strings.ToLower(err.Error()), "encrypted") {
		if passphrase == "" {
			return nil, fmt.Errorf("私钥已加密，需要用 --passphrase 提供口令")
		}
		return ssh.ParsePrivateKeyWithPassphrase(body, []byte(passphrase))
	}
	return nil, err
}
