package main

import (
	"context"
	"fmt"
	"sort"
	"sync/atomic"
	"time"

	"vpsladder/internal/core"
	"vpsladder/internal/model"
)

// LatencyValue 是单个节点单个协议的延迟结果。
type LatencyValue struct {
	Profile  string `json:"profile"`
	Protocol string `json:"protocol"` // "hy2" | "reality" | ""
	DelayMS  int    `json:"delayMs"`  // -1 表示超时、失败或无可用协议
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
}

// AllLatencies 是全节点或单节点延迟测量的聚合结果。
type AllLatencies struct {
	TestedAt string         `json:"testedAt"`
	Values   []LatencyValue `json:"values"`
}

var (
	latencyProbeBusy atomic.Bool

	// 以下两个函数变量仅用于单元测试注入桩实现。
	latencyTunStateFn = defaultLatencyTunState
	latencyRunner     = defaultLatencyRunner
)

func init() {
	core.ProbeWarningHook = func(kind string, err error) {
		if err == nil {
			return
		}
		aiEvent("warn", kind, map[string]any{"error": err.Error()})
	}
}

func defaultLatencyTunState() (running bool, tunOn bool, activeProf string) {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	running = coreMgr != nil && coreMgr.Running()
	tunOn = running && activeTunMode
	activeProf = proxyProfile
	return running, tunOn, activeProf
}

func defaultLatencyRunner(ctx context.Context, profs []model.Profile) ([]core.ProbeResult, error) {
	// 使用独立局部 core.Manager，仅校验/解出 sing-box.exe 并获取受 ACL 保护的内核目录，
	// 绝不读写全局 coreMgr / apiCli / proxyProfile / mixedPort / 流量统计等正式代理状态。
	mgr, err := core.New("")
	if err != nil {
		return nil, err
	}
	exe, err := mgr.EnsureExecutable()
	if err != nil {
		return nil, err
	}
	return core.RunEphemeralProbe(ctx, exe, mgr.Dir(), profs, 6)
}

// ProbeAllProfileLatencies 使用无入站临时 sing-box 内核并发测量全部已保存节点的各协议延迟：
// - 不启动、不停止、不切换正式本地代理，不触碰系统代理、TUN、lastProfile、2080/9090 端口或流量统计；
// - 若当前本程序 TUN 模式开启中，主动阻止直连测速并给出清晰提示（避免流量被 TUN 劫持失真，也不自动关闭 TUN）。
func (a *App) ProbeAllProfileLatencies() (*AllLatencies, error) {
	if _, tunOn, _ := latencyTunStateFn(); tunOn {
		return nil, fmt.Errorf("TUN 模式开启中；请在关闭 TUN 后测全部节点（不会自动修改你的 TUN 设置）")
	}
	if !latencyProbeBusy.CompareAndSwap(false, true) {
		return nil, fmt.Errorf("正在测速中，请稍候")
	}
	defer latencyProbeBusy.Store(false)

	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	profs, err := svc.List()
	if err != nil {
		return nil, err
	}
	if len(profs) == 0 {
		return nil, fmt.Errorf("还没有节点，先部署一个")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	raw, err := latencyRunner(ctx, profs)
	if err != nil {
		aiEvent("error", "probe_all_latencies", map[string]any{"profiles": len(profs), "error": err.Error()})
		return nil, err
	}
	out := buildAllLatencies(raw)
	aiEvent("info", "probe_all_latencies", map[string]any{"profiles": len(profs), "results": len(out.Values)})
	return out, nil
}

// ProbeProfileLatencies 测量单个指定节点的各协议延迟（供右侧面板「测延迟」按钮调用，未启动代理也能测）：
// - 若当前 TUN 开启且目标正是正在运行的节点，复用运行中内核 clash_api 测该节点；
// - 若当前 TUN 开启且目标不是正在运行的节点，拒绝直连测速并给出明确提示；
// - 其余情况（代理未运行或非 TUN 模式）使用同一无入站临时测速内核独立完成，不触碰正式代理状态。
func (a *App) ProbeProfileLatencies(name string) (*AllLatencies, error) {
	if name == "" {
		return nil, fmt.Errorf("请先选择一个节点")
	}
	_, tunOn, activeProf := latencyTunStateFn()
	if tunOn {
		if name == activeProf {
			if !latencyProbeBusy.CompareAndSwap(false, true) {
				return nil, fmt.Errorf("正在测速中，请稍候")
			}
			defer latencyProbeBusy.Store(false)
			items, err := a.ProbeAllDelays()
			if err != nil {
				aiEvent("error", "probe_profile_latencies", map[string]any{"profile": name, "mode": "tun", "error": err.Error()})
				return nil, err
			}
			var raw []core.ProbeResult
			for proto, ms := range items {
				if proto != "hy2" && proto != "reality" {
					continue
				}
				if ms > 0 {
					raw = append(raw, core.ProbeResult{Profile: name, Protocol: proto, DelayMS: ms, OK: true})
				} else {
					raw = append(raw, core.ProbeResult{Profile: name, Protocol: proto, DelayMS: -1, OK: false, Error: "超时"})
				}
			}
			out := buildAllLatencies(raw)
			aiEvent("info", "probe_profile_latencies", map[string]any{"profile": name, "mode": "tun", "results": len(out.Values)})
			return out, nil
		}
		return nil, fmt.Errorf("TUN 模式开启中；请在关闭 TUN 后测其它节点延迟（不会自动修改你的 TUN 设置）")
	}

	if !latencyProbeBusy.CompareAndSwap(false, true) {
		return nil, fmt.Errorf("正在测速中，请稍候")
	}
	defer latencyProbeBusy.Store(false)

	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	p, err := svc.Get(name)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	raw, err := latencyRunner(ctx, []model.Profile{p})
	if err != nil {
		aiEvent("error", "probe_profile_latencies", map[string]any{"profile": name, "error": err.Error()})
		return nil, err
	}
	out := buildAllLatencies(raw)
	aiEvent("info", "probe_profile_latencies", map[string]any{"profile": name, "results": len(out.Values)})
	return out, nil
}

func buildAllLatencies(raw []core.ProbeResult) *AllLatencies {
	vals := make([]LatencyValue, 0, len(raw))
	for _, r := range raw {
		delay := r.DelayMS
		ok := r.OK && delay > 0
		if !ok {
			delay = -1
		}
		vals = append(vals, LatencyValue{
			Profile:  r.Profile,
			Protocol: r.Protocol,
			DelayMS:  delay,
			OK:       ok,
			Error:    r.Error,
		})
	}
	sort.Slice(vals, func(i, j int) bool {
		if vals[i].Profile != vals[j].Profile {
			return vals[i].Profile < vals[j].Profile
		}
		// hy2 排在 reality 前，便于卡片统一展示顺序
		return protoSortOrder(vals[i].Protocol) < protoSortOrder(vals[j].Protocol)
	})
	return &AllLatencies{
		TestedAt: time.Now().Format("15:04:05"),
		Values:   vals,
	}
}

func protoSortOrder(proto string) int {
	switch proto {
	case "hy2":
		return 0
	case "reality":
		return 1
	default:
		return 2
	}
}
