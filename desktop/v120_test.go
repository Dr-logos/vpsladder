package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vpsladder/internal/core"
	"vpsladder/internal/service"
)

func TestSettingsRouteModeAndTunModePersistence(t *testing.T) {
	// 事件日志走默认数据目录解析；测试里指向临时目录，避免写入真实用户目录。
	t.Setenv("VPSLADDER_HOME", t.TempDir())
	svc, err := service.New(t.TempDir())
	if err != nil {
		t.Fatalf("service.New: %v", err)
	}
	a := &App{svc: svc}

	if got := a.RouteMode(); got != core.RouteModeRule {
		t.Fatalf("默认分流模式应为 rule，实际 %q", got)
	}
	st, err := a.SetRouteMode(core.RouteModeGlobal)
	if err != nil {
		t.Fatalf("SetRouteMode(global): %v", err)
	}
	if st.RouteMode != core.RouteModeGlobal || a.RouteMode() != core.RouteModeGlobal {
		t.Fatalf("全局模式未持久化: st=%q read=%q", st.RouteMode, a.RouteMode())
	}
	if _, err := a.SetRouteMode("unknown-mode"); err != nil {
		t.Fatalf("SetRouteMode(unknown): %v", err)
	}
	if a.RouteMode() != core.RouteModeRule {
		t.Fatalf("非法模式应回退为 rule，实际 %q", a.RouteMode())
	}

	// 关闭 TUN 无需管理员权限，必须成功
	if _, err := a.SetTunMode(false); err != nil {
		t.Fatalf("SetTunMode(false): %v", err)
	}
	// 非管理员开启 TUN 应返回 NEED_ADMIN 引导前缀
	if !isAdmin() {
		_, err := a.SetTunMode(true)
		if err == nil || !strings.HasPrefix(err.Error(), "NEED_ADMIN:") {
			t.Fatalf("非管理员开启 TUN 应返回 NEED_ADMIN 错误，实际 %v", err)
		}
	}
}

func TestTunWatchdogRollsBackOnFailure(t *testing.T) {
	svc, err := service.New(t.TempDir())
	if err != nil {
		t.Fatalf("service.New: %v", err)
	}
	a := &App{svc: svc}
	if err := a.writeSettings(settings{CloseAction: closeToTray, RouteMode: core.RouteModeRule, TunMode: true}); err != nil {
		t.Fatal(err)
	}
	proxyMu.Lock()
	activeTunMode = true
	proxyMu.Unlock()

	var order []string
	_, err = a.runTunWatchdogWithHooks(
		context.Background(),
		core.RouteModeRule,
		func(mode string) error { return fmt.Errorf("国内直连出站（direct）不可达：i/o timeout") },
		nil,
		func() { order = append(order, "stop") },
		func() { order = append(order, "restart-non-tun") },
	)
	if err == nil || !strings.Contains(err.Error(), "已自动关闭并回滚") {
		t.Fatalf("自检失败应返回回滚错误，实际 %v", err)
	}
	if a.TunMode() {
		t.Fatal("回滚后 settings.json 中的 tunMode 必须写回 false")
	}
	proxyMu.Lock()
	stillTun := activeTunMode
	proxyMu.Unlock()
	if stillTun {
		t.Fatal("回滚后运行态 activeTunMode 应为 false")
	}
	if len(order) != 2 || order[0] != "stop" || order[1] != "restart-non-tun" {
		t.Fatalf("回滚顺序不对: %v", order)
	}
}

func TestTunWatchdogKeepsTunWhenHealthy(t *testing.T) {
	svc, err := service.New(t.TempDir())
	if err != nil {
		t.Fatalf("service.New: %v", err)
	}
	a := &App{svc: svc}
	if err := a.writeSettings(settings{CloseAction: closeToTray, RouteMode: core.RouteModeRule, TunMode: true}); err != nil {
		t.Fatal(err)
	}

	stopped := false
	restarted := false
	_, err = a.runTunWatchdogWithHooks(
		context.Background(),
		core.RouteModeRule,
		func(string) error { return nil },
		nil,
		func() { stopped = true },
		func() { restarted = true },
	)
	if err != nil {
		t.Fatalf("自检通过不应报错: %v", err)
	}
	if stopped || restarted {
		t.Fatal("自检通过不应触发停止或回滚")
	}
	if !a.TunMode() {
		t.Fatal("自检通过后 tunMode 应保持为 true")
	}
}

func TestProbeSystemStackFallbackAndFailure(t *testing.T) {
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer badSrv.Close()

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer okSrv.Close()

	if err := probeSystemStack(context.Background(), []string{badSrv.URL, okSrv.URL}); err != nil {
		t.Fatalf("备用地址返回 204 时应通过，实际 %v", err)
	}
	if err := probeSystemStack(context.Background(), []string{badSrv.URL}); err == nil {
		t.Fatal("所有地址均返回 503 时应判定失败")
	}
}

func TestProbeSystemStackParallelDoesNotStarve(t *testing.T) {
	// F2: 首个地址永不响应时，并行探测不应饿死延迟 1.2s 返回 204 的第二个地址（旧顺序实现 4.5s+1.2s > 5.2s 会必然超时失败）
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer slowSrv.Close()

	fastSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(1200 * time.Millisecond):
			w.WriteHeader(http.StatusNoContent)
		case <-r.Context().Done():
		}
	}))
	defer fastSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5200*time.Millisecond)
	defer cancel()

	start := time.Now()
	if err := probeSystemStack(ctx, []string{slowSrv.URL, fastSrv.URL}); err != nil {
		t.Fatalf("F2 并行探测应由第二个地址通过，实际失败: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= 3500*time.Millisecond {
		t.Fatalf("F2 并行探测耗时过长 (%v)，疑似仍按顺序串行等待首个卡死地址", elapsed)
	}

	// 所有地址均失败时应合并返回多个地址错误
	bad1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer bad1.Close()
	bad2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer bad2.Close()
	err := probeSystemStack(context.Background(), []string{bad1.URL, bad2.URL})
	if err == nil || !strings.Contains(err.Error(), "HTTP 502") || !strings.Contains(err.Error(), "HTTP 503") {
		t.Fatalf("全部失败时应合并各地址错误，实际 %v", err)
	}
}
