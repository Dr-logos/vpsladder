package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"reflect"
	"strings"
	"sync"
	"time"

	"vpsladder/internal/core"
)

// tunRoundResult 结构化封装单轮系统栈探针结果，避免 proxyErr / directErr 返回值顺序混淆。
type tunRoundResult struct {
	ProxyErr  error
	DirectErr error
}

// tunProtoFallbackHooks 定义 TUN 自检轮间的事务型协议热切钩子：
// 1) OnProxyOnlyFail：仅在第 1 轮直连通过且代理失败时切换运行中 selector，不修改 currentNode 与持久化偏好；
// 2) OnRecovered：仅在切换后的第 2 轮探测通过时校验同一会话并原子提交 currentNode、提示与持久化偏好。
type tunProtoFallbackHooks struct {
	OnProxyOnlyFail func() (attempted bool, fromProto, toProto string)
	OnRecovered     func(fromProto, toProto string) bool
}

// tunHealthCheck 是 TUN 启动后的系统栈连通性探针（测试可替换）。
var (
	tunHealthCheck        = defaultTunHealthCheck
	tunRoundCheckFn       = defaultTunRoundProbe
	tunSettleWait         = 1000 * time.Millisecond
	tunRetryPause         = 600 * time.Millisecond
	tunProtoSwitchSettle  = 300 * time.Millisecond
	tunRoundTimeout       = 5500 * time.Millisecond
	tunSingleProbeTimeout = 5000 * time.Millisecond
)

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		if ctx != nil {
			return ctx.Err()
		}
		return nil
	}
	if ctx == nil {
		time.Sleep(d)
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func defaultTunRoundProbe(ctx context.Context, routeMode string) tunRoundResult {
	if ctx == nil {
		ctx = context.Background()
	}
	roundCtx, cancel := context.WithTimeout(ctx, tunRoundTimeout)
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
		proxyErr = probeSystemStack(roundCtx, []string{
			"http://cp.cloudflare.com/generate_204",
			"https://cp.cloudflare.com/generate_204",
		})
	}()

	// 2) 智能分流模式下同时验证 direct 直连通路，防止 direct 拨号全部超时导致国内/本机服务断网
	if routeMode == core.RouteModeRule {
		wg.Add(1)
		go func() {
			defer wg.Done()
			directErr = probeSystemStack(roundCtx, []string{
				"http://connect.rom.miui.com/generate_204",
				"http://www.baidu.com/",
			})
		}()
	}

	wg.Wait()
	return tunRoundResult{ProxyErr: proxyErr, DirectErr: directErr}
}

// defaultTunHealthCheck 在 TUN 启动后通过系统网络栈（不走本地 HTTP 代理端口）
// 并行验证代理通路与国内直连通路，最多尝试 2 轮（给冷启动路由生效与首次 QUIC/TLS 握手留余量），
// 防止路由回路、网卡冲突或高延迟误判导致整机断网。
func defaultTunHealthCheck(routeMode string) error {
	_, _, err := defaultTunHealthCheckCtx(context.Background(), routeMode, nil)
	return err
}

func defaultTunHealthCheckCtx(ctx context.Context, routeMode string, hooks *tunProtoFallbackHooks) (protoSwitched bool, attemptedFallback bool, err error) {
	if err := sleepWithContext(ctx, tunSettleWait); err != nil {
		return false, false, err
	}
	return runTunHealthCheckWithRetryCtx(ctx, routeMode, 2, tunRetryPause, tunRoundCheckFn, hooks)
}

func formatTunProbeError(res tunRoundResult) error {
	if res.DirectErr != nil && res.ProxyErr != nil {
		return fmt.Errorf("直连与代理均不可达（direct=%v；proxy=%v）", res.DirectErr, res.ProxyErr)
	}
	if res.DirectErr != nil {
		return fmt.Errorf("国内直连出站（direct）不可达：%v", res.DirectErr)
	}
	if res.ProxyErr != nil {
		return fmt.Errorf("海外代理通路不可达：%v", res.ProxyErr)
	}
	return nil
}

func runTunHealthCheckWithRetryCtx(
	ctx context.Context,
	routeMode string,
	maxAttempts int,
	pause time.Duration,
	roundFn func(context.Context, string) tunRoundResult,
	hooks *tunProtoFallbackHooks,
) (protoSwitched bool, attemptedFallback bool, err error) {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	var (
		lastRes         tunRoundResult
		switchedInRound bool
		swFrom, swTo    string
	)
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if ctx != nil && ctx.Err() != nil {
			return false, attemptedFallback, ctx.Err()
		}
		lastRes = roundFn(ctx, routeMode)
		if ctx != nil && ctx.Err() != nil {
			return false, attemptedFallback, ctx.Err()
		}
		if lastRes.ProxyErr == nil && lastRes.DirectErr == nil {
			if switchedInRound && hooks != nil && hooks.OnRecovered != nil {
				committed := hooks.OnRecovered(swFrom, swTo)
				return committed, attemptedFallback, nil
			}
			if attempt > 1 {
				aiEvent("info", "tun_probe_recovered", map[string]any{"attempt": attempt, "routeMode": routeMode})
			}
			return false, attemptedFallback, nil
		}
		aiEvent("warn", "tun_probe_attempt_failed", map[string]any{
			"attempt":   attempt,
			"max":       maxAttempts,
			"routeMode": routeMode,
			"proxyErr":  errString(lastRes.ProxyErr),
			"directErr": errString(lastRes.DirectErr),
		})
		if attempt < maxAttempts {
			// 事务第一步：仅当直连健康（DirectErr==nil）且代理不通（ProxyErr!=nil）时，尝试热切备用协议再复测。
			// 此阶段只切运行中 selector，绝不提前改写 currentNode 或落盘偏好；第 2 轮失败则不提交。
			if lastRes.DirectErr == nil && lastRes.ProxyErr != nil && !attemptedFallback && hooks != nil && hooks.OnProxyOnlyFail != nil {
				if ok, fromP, toP := hooks.OnProxyOnlyFail(); ok {
					attemptedFallback = true
					switchedInRound = true
					swFrom, swTo = fromP, toP
				}
			}
			wait := pause
			if switchedInRound && tunProtoSwitchSettle > wait {
				wait = tunProtoSwitchSettle
			}
			if err := sleepWithContext(ctx, wait); err != nil {
				return false, attemptedFallback, err
			}
		}
	}

	return false, attemptedFallback, formatTunProbeError(lastRes)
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
	_ = a.updateSettings(func(s *settings) {
		s.TunMode = false
	})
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

func isDefaultTunHealthCheck(fn func(string) error) bool {
	if fn == nil {
		return false
	}
	return reflect.ValueOf(fn).Pointer() == reflect.ValueOf(defaultTunHealthCheck).Pointer()
}

// runTunWatchdogWithHooks 执行支持退出取消与轮间协议热切事务的 TUN 自检：
// - 若检测到应用退出取消（ctx.Err() != nil 或 quitting），直接停核释放锁，绝不篡改用户 TUN 设置或重启普通模式；
// - 若轮间热切备用协议后第 2 轮通过，返回 protoSwitched=true 供上层跳过重复的启动后协议守卫；
// - 若最终仍失败，自动回滚 TUN 设置、停核并回调重启普通模式。
func (a *App) runTunWatchdogWithHooks(
	ctx context.Context,
	routeMode string,
	check func(string) error,
	hooks *tunProtoFallbackHooks,
	stopFn func(),
	restartNonTun func(),
) (protoSwitched bool, err error) {
	if check == nil {
		return false, nil
	}
	var (
		attemptedFallback bool
		checkErr          error
	)
	if isDefaultTunHealthCheck(check) {
		protoSwitched, attemptedFallback, checkErr = defaultTunHealthCheckCtx(ctx, routeMode, hooks)
	} else {
		if ctx != nil && ctx.Err() != nil {
			checkErr = ctx.Err()
		} else {
			checkErr = check(routeMode)
		}
	}
	if checkErr == nil {
		return protoSwitched, nil
	}

	// 应用退出期间立即终止看门狗并停核，防止拖死 8 秒 OnShutdown 看门狗留下孤儿进程
	if errors.Is(checkErr, context.Canceled) || (ctx != nil && ctx.Err() != nil) || a.quitting.Load() {
		if stopFn != nil {
			stopFn()
		}
		return false, errAppQuitting
	}

	proxyMu.Lock()
	curProto := currentNode
	proxyMu.Unlock()
	hint := ""
	if attemptedFallback {
		hint = "；提示：已自动尝试切换备用协议仍不可达，若存在 Radmin/ZeroTier 等虚拟网卡冲突，建议先以普通模式使用"
	} else if curProto == "hy2" && strings.Contains(checkErr.Error(), "海外代理通路不可达") {
		hint = "；提示：当前使用 Hysteria2（UDP），若网络对 UDP 限速或存在 Radmin/ZeroTier 等虚拟网卡，建议先切换为 VLESS-REALITY 再开启 TUN"
	}
	msg := fmt.Sprintf("TUN 连通性自检未通过，已自动关闭并回滚到普通模式：%v%s", checkErr, hint)
	a.rollbackTunState(msg)
	if stopFn != nil {
		stopFn()
	}
	if restartNonTun != nil {
		restartNonTun()
	}
	return false, fmt.Errorf("%s", msg)
}
