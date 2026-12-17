package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"vpsladder/internal/clash"
	"vpsladder/internal/creds"
	"vpsladder/internal/model"
)

var (
	activeProbeMu  sync.Mutex
	activeProbeCmd *exec.Cmd

	// ProbeWarningHook 可选脱敏告警回调（例如 Windows Job Object 分配失败时记录事件日志，不含凭据，R2）。
	ProbeWarningHook func(kind string, err error)
)

// StopActiveProbe 在应用退出时立即终止正在运行中的临时测速内核进程（R2）。
func StopActiveProbe() {
	activeProbeMu.Lock()
	cmd := activeProbeCmd
	activeProbeMu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

// CleanupStaleProbeDirs 清理上次异常退出/强杀遗留在受保护数据目录下的 probe-* 临时目录（R2），
// 防止包含节点凭据的 probe.json 长期滞留磁盘；返回成功清理的目录数与遇到的首个错误。
func CleanupStaleProbeDirs(workRoot string) (int, error) {
	entries, err := os.ReadDir(workRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	cleaned := 0
	var firstErr error
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "probe-") {
			continue
		}
		full := filepath.Join(workRoot, e.Name())
		if err := removeTempDirWithRetry(full); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		} else {
			cleaned++
		}
	}
	return cleaned, firstErr
}

// ProbeTarget 是临时测速内核中的一个待测出站协议。
type ProbeTarget struct {
	Tag      string
	Profile  string
	Protocol string // "hy2" | "reality"
}

// ProbeSkipped 记录因缺少协议或关键字段而跳过测速的条目。
type ProbeSkipped struct {
	Profile  string
	Protocol string // "" 表示该节点无可用协议，否则为 "hy2" | "reality"
	Reason   string
}

// ProbePlan 是临时测速内核的配置与映射表。
type ProbePlan struct {
	Config  []byte
	Targets []ProbeTarget
	Skipped []ProbeSkipped
}

// ProbeResult 是单个节点单个协议的延迟测量结果。
type ProbeResult struct {
	Profile  string
	Protocol string // "hy2" | "reality" | ""
	DelayMS  int    // -1 表示超时、失败或无可用协议
	OK       bool
	Error    string
}

// BuildProbeConfig 生成仅供延迟测量的最小 sing-box 配置：
// - 绝不包含任何 inbounds（无 mixed、无 TUN、无 wintun）；
// - 绝不包含 geosite/geoip 分流规则；
// - 仅包含全部有效节点出站、最小本地 DNS（支持域名地址）与仅监听 127.0.0.1 的临时鉴权 clash_api；
// - 出站 tag 使用纯 ASCII 序号（m0-hy2 / m0-reality），避免中文/空格/斜杠在 clash_api URL 中转义歧义。
func BuildProbeConfig(profs []model.Profile, apiPort int, apiSecret string) (ProbePlan, error) {
	if apiPort <= 0 || apiPort > 65535 {
		return ProbePlan{}, fmt.Errorf("无效的临时 API 端口：%d", apiPort)
	}
	if strings.TrimSpace(apiSecret) == "" {
		return ProbePlan{}, fmt.Errorf("临时测速 API 缺少鉴权 secret")
	}

	var (
		outbounds []any
		targets   []ProbeTarget
		skipped   []ProbeSkipped
		hasDomain bool
	)

	for i, prof := range profs {
		name := prof.Connection.Name
		if name == "" {
			name = prof.Plan.Name
		}
		if name == "" {
			name = prof.Plan.Host
		}
		p := prof.Plan
		if p.Host == "" {
			p.Host = prof.Connection.Host
		}
		host := strings.TrimSpace(p.Host)
		p.Host = host

		if host == "" {
			skipped = append(skipped, ProbeSkipped{
				Profile: name,
				Reason:  "节点缺少服务器地址",
			})
			continue
		}
		if net.ParseIP(host) == nil {
			hasDomain = true
		}

		added := 0
		if p.UseHy2 {
			if p.Hy2.Port > 0 && p.Hy2.Port <= 65535 && strings.TrimSpace(p.Hy2.Password) != "" {
				tag := fmt.Sprintf("m%d-hy2", i)
				outbounds = append(outbounds, buildHy2Outbound(p, tag))
				targets = append(targets, ProbeTarget{Tag: tag, Profile: name, Protocol: "hy2"})
				added++
			} else {
				skipped = append(skipped, ProbeSkipped{
					Profile:  name,
					Protocol: "hy2",
					Reason:   "Hysteria2 配置不完整",
				})
			}
		}
		if p.UseReality {
			if p.Reality.Port > 0 && p.Reality.Port <= 65535 &&
				strings.TrimSpace(p.Reality.UUID) != "" &&
				strings.TrimSpace(p.Reality.PublicKey) != "" {
				tag := fmt.Sprintf("m%d-reality", i)
				outbounds = append(outbounds, buildRealityOutbound(p, tag))
				targets = append(targets, ProbeTarget{Tag: tag, Profile: name, Protocol: "reality"})
				added++
			} else {
				skipped = append(skipped, ProbeSkipped{
					Profile:  name,
					Protocol: "reality",
					Reason:   "REALITY 配置不完整",
				})
			}
		}
		if added == 0 && !p.UseHy2 && !p.UseReality {
			skipped = append(skipped, ProbeSkipped{
				Profile: name,
				Reason:  "节点未启用任何协议",
			})
		}
	}

	if len(targets) == 0 {
		return ProbePlan{Skipped: skipped}, nil
	}

	cfg := map[string]any{
		"log": map[string]any{"level": "error"},
		"experimental": map[string]any{
			"clash_api": map[string]any{
				"external_controller": fmt.Sprintf("127.0.0.1:%d", apiPort),
				"secret":              apiSecret,
			},
		},
		"outbounds": outbounds,
	}
	if hasDomain {
		// 仅当存在域名节点时才补充最小系统 DNS 解析器，不引入代理分流与规则集
		cfg["dns"] = map[string]any{
			"servers": []any{
				map[string]any{"type": "local", "tag": "local"},
			},
			"final": "local",
		}
		cfg["route"] = map[string]any{
			"default_domain_resolver": "local",
		}
	}

	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return ProbePlan{}, err
	}
	return ProbePlan{
		Config:  raw,
		Targets: targets,
		Skipped: skipped,
	}, nil
}

// RunEphemeralProbe 启动一次性临时 sing-box 测速进程（无本地入站、无系统改动），并发测完后强制清理退出。
// workRoot 必须位于受 ACL 保护的数据目录内（切勿使用公共 %TEMP%）。
func RunEphemeralProbe(ctx context.Context, exe, workRoot string, profs []model.Profile, concurrency int) ([]ProbeResult, error) {
	if len(profs) == 0 {
		return nil, nil
	}
	if concurrency <= 0 {
		concurrency = 6
	}
	if concurrency > 8 {
		concurrency = 8
	}

	// 由系统分配 127.0.0.1 临时空闲端口，不触碰 2080 / 9090 等正式端口
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("分配临时测速端口失败：%w", err)
	}
	apiPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	apiSecret, err := creds.Password(24)
	if err != nil {
		return nil, fmt.Errorf("生成临时测速鉴权令牌失败：%w", err)
	}

	plan, err := BuildProbeConfig(profs, apiPort, apiSecret)
	if err != nil {
		return nil, err
	}

	results := make([]ProbeResult, 0, len(plan.Targets)+len(plan.Skipped))
	for _, sk := range plan.Skipped {
		results = append(results, ProbeResult{
			Profile:  sk.Profile,
			Protocol: sk.Protocol,
			DelayMS:  -1,
			OK:       false,
			Error:    sk.Reason,
		})
	}
	if len(plan.Targets) == 0 {
		return results, nil
	}

	if err := os.MkdirAll(workRoot, 0o700); err != nil {
		return nil, fmt.Errorf("准备测速工作目录失败：%w", err)
	}
	tmpDir, err := os.MkdirTemp(workRoot, "probe-*")
	if err != nil {
		return nil, fmt.Errorf("创建临时测速目录失败：%w", err)
	}
	defer func() {
		_ = removeTempDirWithRetry(tmpDir)
	}()

	cfgPath := filepath.Join(tmpDir, "probe.json")
	if err := os.WriteFile(cfgPath, plan.Config, 0o600); err != nil {
		return nil, fmt.Errorf("写入临时测速配置失败：%w", err)
	}

	cmd := exec.Command(exe, "run", "-c", cfgPath)
	cmd.Dir = tmpDir
	hideWindow(cmd)
	var stderrBuf limitedBuffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("启动临时测速内核失败：%w", err)
	}
	releaseJob, jobErr := attachKillOnCloseJob(cmd.Process.Pid)
	if jobErr != nil && ProbeWarningHook != nil {
		ProbeWarningHook("probe_job_attach_failed", jobErr)
	}
	activeProbeMu.Lock()
	activeProbeCmd = cmd
	activeProbeMu.Unlock()

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
		releaseJob()
		activeProbeMu.Lock()
		if activeProbeCmd == cmd {
			activeProbeCmd = nil
		}
		activeProbeMu.Unlock()
	}()

	cli := clash.NewWithSecret(apiPort, apiSecret)
	if err := waitProbeAPI(ctx, cli, done, 6*time.Second); err != nil {
		if detail := strings.TrimSpace(firstLine(stderrBuf.String())); detail != "" {
			return nil, fmt.Errorf("临时测速内核未就绪（%v）：%s", err, detail)
		}
		return nil, fmt.Errorf("临时测速内核未就绪：%w", err)
	}

	targetResults := make([]ProbeResult, len(plan.Targets))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for idx, target := range plan.Targets {
		wg.Add(1)
		go func(i int, t ProbeTarget) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				targetResults[i] = ProbeResult{
					Profile:  t.Profile,
					Protocol: t.Protocol,
					DelayMS:  -1,
					OK:       false,
					Error:    "测速超时",
				}
				return
			}
			ms, err := cli.DelayContext(ctx, t.Tag, "")
			if err != nil || ms <= 0 {
				msg := "超时"
				if err != nil {
					msg = err.Error()
				}
				targetResults[i] = ProbeResult{
					Profile:  t.Profile,
					Protocol: t.Protocol,
					DelayMS:  -1,
					OK:       false,
					Error:    msg,
				}
				return
			}
			targetResults[i] = ProbeResult{
				Profile:  t.Profile,
				Protocol: t.Protocol,
				DelayMS:  ms,
				OK:       true,
			}
		}(idx, target)
	}
	wg.Wait()

	results = append(results, targetResults...)
	return results, nil
}

func waitProbeAPI(ctx context.Context, cli *clash.Client, done <-chan error, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := cli.Version(ctx); err == nil {
			return nil
		}
		select {
		case waitErr := <-done:
			if waitErr != nil {
				return fmt.Errorf("进程提前退出：%w", waitErr)
			}
			return fmt.Errorf("进程提前退出")
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
			if time.Now().After(deadline) {
				return fmt.Errorf("等待 clash_api 超时")
			}
		}
	}
}

func removeTempDirWithRetry(dir string) error {
	var lastErr error
	for i := 0; i < 6; i++ {
		if err := os.RemoveAll(dir); err == nil {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return lastErr
}

type limitedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	const maxLen = 4096
	if b.buf.Len() < maxLen {
		remain := maxLen - b.buf.Len()
		if len(p) > remain {
			_, _ = b.buf.Write(p[:remain])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
