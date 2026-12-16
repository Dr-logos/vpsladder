package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"vpsladder/internal/core"
)

// tunHealthCheck 是 TUN 启动后的系统栈连通性探针（测试可替换）。
var tunHealthCheck = defaultTunHealthCheck

// defaultTunHealthCheck 在 TUN 启动后 6 秒内通过系统网络栈（不走本地 HTTP 代理端口）
// 并行验证代理通路与国内直连通路，防止路由回路或网卡冲突导致整机断网。
func defaultTunHealthCheck(routeMode string) error {
	// 给 Windows 路由表和 wintun 网卡一点生效时间
	time.Sleep(800 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 5200*time.Millisecond)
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
	if routeMode == core.RouteModeRule {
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
	if directErr != nil && proxyErr != nil {
		return fmt.Errorf("直连与代理均不可达（direct=%v；proxy=%v）", directErr, proxyErr)
	}
	if directErr != nil {
		return fmt.Errorf("国内直连出站（direct）不可达：%v", directErr)
	}
	if proxyErr != nil {
		return fmt.Errorf("海外代理通路不可达：%v", proxyErr)
	}
	return nil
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
				TLSHandshakeTimeout: 3500 * time.Millisecond,
			}
			defer tr.CloseIdleConnections()
			cli := &http.Client{
				Transport: tr,
				Timeout:   4500 * time.Millisecond,
			}
			req, err := http.NewRequestWithContext(probeCtx, "GET", u, nil)
			if err != nil {
				ch <- result{idx: idx, err: err}
				return
			}
			resp, err := cli.Do(req)
			if err != nil {
				ch <- result{idx: idx, err: err}
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 500 {
				ch <- result{idx: idx, err: nil}
				return
			}
			ch <- result{idx: idx, err: fmt.Errorf("HTTP %d", resp.StatusCode)}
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

// rollbackTunState 将持久化配置与运行态的 TUN 开关强制回滚为 false。
func (a *App) rollbackTunState(reason string) {
	s := a.readSettings()
	s.TunMode = false
	_ = a.writeSettings(s)
	proxyMu.Lock()
	activeTunMode = false
	proxyErr = reason
	proxyMu.Unlock()
	aiEvent("warn", "tun_rollback", map[string]any{"reason": reason})
}

// runTunWatchdog 执行 TUN 自检，失败时自动停内核、持久化关闭 TUN 并回调重启普通模式。
func (a *App) runTunWatchdog(routeMode string, check func(string) error, stopFn func(), restartNonTun func()) error {
	if check == nil {
		return nil
	}
	if err := check(routeMode); err != nil {
		msg := fmt.Sprintf("TUN 连通性自检未通过，已自动关闭并回滚到普通模式：%v", err)
		a.rollbackTunState(msg)
		if stopFn != nil {
			stopFn()
		}
		if restartNonTun != nil {
			restartNonTun()
		}
		proxyMu.Lock()
		proxyErr = msg
		proxyMu.Unlock()
		return fmt.Errorf("%s", msg)
	}
	return nil
}
