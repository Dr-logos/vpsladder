package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"time"

	"vpsladder/internal/core"
)

// tunHealthCheck 是 TUN 启动后的系统栈连通性探针（测试可替换）。
var (
	tunHealthCheck        = defaultTunHealthCheck
	tunSettleWait         = 1000 * time.Millisecond
	tunRetryPause         = 600 * time.Millisecond
	tunRoundTimeout       = 5500 * time.Millisecond
	tunSingleProbeTimeout = 5000 * time.Millisecond
)

// defaultTunHealthCheck 在 TUN 启动后通过系统网络栈（不走本地 HTTP 代理端口）
// 并行验证代理通路与国内直连通路，最多尝试 2 轮（给冷启动路由生效与首次 QUIC/TLS 握手留余量），
// 防止路由回路、网卡冲突或高延迟误判导致整机断网。
func defaultTunHealthCheck(routeMode string) error {
	if tunSettleWait > 0 {
		time.Sleep(tunSettleWait)
	}
	return runTunHealthCheckWithRetry(routeMode, 2, tunRetryPause, func(rm string) (error, error) {
		ctx, cancel := context.WithTimeout(context.Background(), tunRoundTimeout)
		defer cancel()

		var (
			wg        sync.WaitGroup
			proxyErr  error
			directErr error
		)

		// 1) 验证 TUN 代理通路（海外目标）
		wg.Add(1)
		go func() {
			defer wg.Done()
			proxyErr = probeSystemStack(ctx, []string{
				"http://cp.cloudflare.com/generate_204",
				"https://cp.cloudflare.com/generate_204",
			})
		}()

		// 2) 智能分流模式下同时验证 direct 直连通路，防止 direct 拨号全部超时导致国内/本机服务断网
		if rm == core.RouteModeRule {
			wg.Add(1)
			go func() {
				defer wg.Done()
				directErr = probeSystemStack(ctx, []string{
					"http://connect.rom.miui.com/generate_204",
					"http://www.baidu.com/",
				})
			}()
		}

		wg.Wait()
		return proxyErr, directErr
	})
}

func runTunHealthCheckWithRetry(routeMode string, maxAttempts int, pause time.Duration, roundFn func(string) (proxyErr, directErr error)) error {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	var lastProxyErr, lastDirectErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		lastProxyErr, lastDirectErr = roundFn(routeMode)
		if lastProxyErr == nil && lastDirectErr == nil {
			if attempt > 1 {
				aiEvent("info", "tun_probe_recovered", map[string]any{"attempt": attempt, "routeMode": routeMode})
			}
			return nil
		}
		aiEvent("warn", "tun_probe_attempt_failed", map[string]any{
			"attempt":   attempt,
			"max":       maxAttempts,
			"routeMode": routeMode,
			"proxyErr":  errString(lastProxyErr),
			"directErr": errString(lastDirectErr),
		})
		if attempt < maxAttempts && pause > 0 {
			time.Sleep(pause)
		}
	}

	if lastDirectErr != nil && lastProxyErr != nil {
		return fmt.Errorf("直连与代理均不可达（direct=%v；proxy=%v）", lastDirectErr, lastProxyErr)
	}
	if lastDirectErr != nil {
		return fmt.Errorf("国内直连出站（direct）不可达：%v", lastDirectErr)
	}
	if lastProxyErr != nil {
		return fmt.Errorf("海外代理通路不可达：%v", lastProxyErr)
	}
	return nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// probeTrace 记录单次系统栈 HTTP 探测各阶段状态，用于精准定位 DNS / TCP / TLS / 等待响应头耗时。
type probeTrace struct {
	mu          sync.Mutex
	stage       string
	remoteAddr  string
	dnsDur      time.Duration
	dialDur     time.Duration
	tlsDur      time.Duration
	startedAt   time.Time
	dnsStart    time.Time
	dialStart   time.Time
	tlsStart    time.Time
}

func (p *probeTrace) setStage(s string) {
	p.mu.Lock()
	p.stage = s
	p.mu.Unlock()
}

func (p *probeTrace) summary() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	total := time.Since(p.startedAt).Milliseconds()
	parts := []string{fmt.Sprintf("阶段=%s", p.stage), fmt.Sprintf("总耗时=%dms", total)}
	if p.remoteAddr != "" {
		parts = append(parts, "目标="+p.remoteAddr)
	}
	if p.dnsDur > 0 {
		parts = append(parts, fmt.Sprintf("DNS=%dms", p.dnsDur.Milliseconds()))
	}
	if p.dialDur > 0 {
		parts = append(parts, fmt.Sprintf("TCP=%dms", p.dialDur.Milliseconds()))
	}
	if p.tlsDur > 0 {
		parts = append(parts, fmt.Sprintf("TLS=%dms", p.tlsDur.Milliseconds()))
	}
	return strings.Join(parts, " ")
}

// probeSystemStack 绕过所有环境变量与 WinINET 系统代理，直接走 OS 系统网络栈（即 TUN 网卡）并行发起 HTTP 探测。
// 同一组 URL 并行探测、任意一个成功即通过并取消其余请求，避免首个 URL 卡住耗尽上下文“饿死”备用地址（F2）。
func probeSystemStack(ctx context.Context, urls []string) error {
	if len(urls) == 0 {
		return fmt.Errorf("无可用探测地址")
	}
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		idx int
		err error
	}
	ch := make(chan result, len(urls))

	for i, rawURL := range urls {
		go func(idx int, u string) {
			tr := &http.Transport{
				Proxy:               nil, // 强制走操作系统网络栈，不读系统代理或 HTTP_PROXY
				DisableKeepAlives:   true,
				TLSHandshakeTimeout: 4000 * time.Millisecond,
			}
			defer tr.CloseIdleConnections()
			cli := &http.Client{
				Transport: tr,
				Timeout:   tunSingleProbeTimeout,
			}
			pt := &probeTrace{stage: "初始化", startedAt: time.Now()}
			trace := &httptrace.ClientTrace{
				DNSStart: func(_ httptrace.DNSStartInfo) {
					pt.mu.Lock()
					pt.stage = "DNS解析"
					pt.dnsStart = time.Now()
					pt.mu.Unlock()
				},
				DNSDone: func(_ httptrace.DNSDoneInfo) {
					pt.mu.Lock()
					if !pt.dnsStart.IsZero() {
						pt.dnsDur = time.Since(pt.dnsStart)
					}
					pt.mu.Unlock()
				},
				ConnectStart: func(_, addr string) {
					pt.mu.Lock()
					pt.stage = "TCP连接"
					pt.remoteAddr = addr
					pt.dialStart = time.Now()
					pt.mu.Unlock()
				},
				ConnectDone: func(_, addr string, _ error) {
					pt.mu.Lock()
					if addr != "" {
						pt.remoteAddr = addr
					}
					if !pt.dialStart.IsZero() {
						pt.dialDur = time.Since(pt.dialStart)
					}
					pt.mu.Unlock()
				},
				TLSHandshakeStart: func() {
					pt.mu.Lock()
					pt.stage = "TLS握手"
					pt.tlsStart = time.Now()
					pt.mu.Unlock()
				},
				TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
					pt.mu.Lock()
					if !pt.tlsStart.IsZero() {
						pt.tlsDur = time.Since(pt.tlsStart)
					}
					pt.mu.Unlock()
				},
				WroteRequest: func(_ httptrace.WroteRequestInfo) {
					pt.setStage("等待响应头")
				},
				GotFirstResponseByte: func() {
					pt.setStage("已收响应")
				},
			}
			req, err := http.NewRequestWithContext(httptrace.WithClientTrace(probeCtx, trace), "GET", u, nil)
			if err != nil {
				ch <- result{idx: idx, err: fmt.Errorf("[%s] %v", pt.summary(), err)}
				return
			}
			resp, err := cli.Do(req)
			if err != nil {
				ch <- result{idx: idx, err: fmt.Errorf("[%s] %v", pt.summary(), err)}
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 500 {
				ch <- result{idx: idx, err: nil}
				return
			}
			ch <- result{idx: idx, err: fmt.Errorf("[%s] HTTP %d", pt.summary(), resp.StatusCode)}
		}(i, rawURL)
	}

	errs := make([]string, len(urls))
	failed := 0
	for i := 0; i < len(urls); i++ {
		res := <-ch
		if res.err == nil {
			cancel()
			return nil
		}
		errs[res.idx] = fmt.Sprintf("%s: %v", urls[res.idx], res.err)
		failed++
	}
	if failed == 0 {
		return fmt.Errorf("无可用探测地址")
	}
	var parts []string
	for _, e := range errs {
		if e != "" {
			parts = append(parts, e)
		}
	}
	return fmt.Errorf("%s", strings.Join(parts, "；"))
}

// collectTunNetworkDiag 采集本机活动网卡与常见冲突虚拟网卡名称（无外联、无敏感信息），写入事件日志辅助排障。
func collectTunNetworkDiag() map[string]any {
	ifaces, err := net.Interfaces()
	if err != nil {
		return map[string]any{"ifaceErr": err.Error()}
	}
	var active []string
	var vpnHints []string
	vpnKeywords := []string{"radmin", "zerotier", "tailscale", "wireguard", "wintun", "tap", "tun", "clash", "mihomo", "vethernet"}
	for _, it := range ifaces {
		if it.Flags&net.FlagUp == 0 || it.Flags&net.FlagLoopback != 0 {
			continue
		}
		active = append(active, it.Name)
		low := strings.ToLower(it.Name)
		for _, kw := range vpnKeywords {
			if strings.Contains(low, kw) {
				vpnHints = append(vpnHints, it.Name)
				break
			}
		}
	}
	return map[string]any{
		"activeIfaces": active,
		"vpnAdapters":  vpnHints,
	}
}

// rollbackTunState 将持久化配置与运行态的 TUN 开关强制回滚为 false。
func (a *App) rollbackTunState(reason string) {
	s := a.readSettings()
	s.TunMode = false
	_ = a.writeSettings(s)
	proxyMu.Lock()
	activeTunMode = false
	proxyErr = reason
	curProto := currentNode
	prof := proxyProfile
	proxyMu.Unlock()
	diag := collectTunNetworkDiag()
	diag["reason"] = reason
	diag["profile"] = prof
	diag["protocol"] = curProto
	aiEvent("warn", "tun_rollback", diag)
}

// runTunWatchdog 执行 TUN 自检，失败时自动停内核、持久化关闭 TUN 并回调重启普通模式。
func (a *App) runTunWatchdog(routeMode string, check func(string) error, stopFn func(), restartNonTun func()) error {
	if check == nil {
		return nil
	}
	if err := check(routeMode); err != nil {
		proxyMu.Lock()
		curProto := currentNode
		proxyMu.Unlock()
		hint := ""
		if curProto == "hy2" && strings.Contains(err.Error(), "海外代理通路不可达") {
			hint = "；提示：当前使用 Hysteria2（UDP），若网络对 UDP 限速或存在 Radmin/ZeroTier 等虚拟网卡，建议先切换为 VLESS-REALITY 再开启 TUN"
		}
		msg := fmt.Sprintf("TUN 连通性自检未通过，已自动关闭并回滚到普通模式：%v%s", err, hint)
		a.rollbackTunState(msg)
		if stopFn != nil {
			stopFn()
		}
		if restartNonTun != nil {
			restartNonTun()
		}
		return fmt.Errorf("%s", msg)
	}
	return nil
}
