// Package ai 为 AI / 自动化工具提供机器可读的状态快照、健康检查和结构化事件日志。
//
// 这些接口只输出非敏感信息：节点地址、端口、开关状态、进程与端口是否可达。
// 任何 SSH 凭据、代理口令、UUID、clash_api secret 都不会出现在输出里。
package ai

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"vpsladder/internal/core"
	"vpsladder/internal/store"
	"vpsladder/internal/version"
)

// SettingsStatus 是 settings.json 的安全可读字段。
type SettingsStatus struct {
	CloseAction string `json:"closeAction"`
	RouteMode   string `json:"routeMode"`
	TunMode     bool   `json:"tunMode"`
}

// ProfileStatus 是单个节点档案的脱敏摘要（不含任何口令 / 密钥）。
type ProfileStatus struct {
	Name        string `json:"name"`
	Source      string `json:"source"`
	Attached    bool   `json:"attached,omitempty"`
	Layout      string `json:"layout,omitempty"`
	Host        string `json:"host"`
	SSHPort     int    `json:"sshPort,omitempty"`
	Reality     bool   `json:"reality"`
	Hy2         bool   `json:"hy2"`
	RealityPort int    `json:"realityPort,omitempty"`
	Hy2Port     int    `json:"hy2Port,omitempty"`
	Hy2Pinned   bool   `json:"hy2Pinned"`
	UpdatedAt   string `json:"updatedAt,omitempty"`
}

// RuntimeStatus 描述本机代理内核当前状态（全部来自本地文件 / 本地探测）。
type RuntimeStatus struct {
	CorePID         int      `json:"corePid,omitempty"`
	CoreRunning     bool     `json:"coreRunning"`
	MixedPort       int      `json:"mixedPort,omitempty"`
	APIPort         int      `json:"apiPort,omitempty"`
	MixedListening  *bool    `json:"mixedListening,omitempty"`
	APIReachable    *bool    `json:"apiReachable,omitempty"`
	TunInbound      bool     `json:"tunInbound"`
	TunAdapterUp    *bool    `json:"tunAdapterUp,omitempty"`
	Inbounds        []string `json:"inbounds,omitempty"`
	ConfigRouteMode string   `json:"configRouteMode,omitempty"`
}

// TrafficStatus 是累计流量（traffic.json）。
type TrafficStatus struct {
	TotalUp   int64 `json:"totalUp"`
	TotalDown int64 `json:"totalDown"`
}

// LogsStatus 给出日志文件位置与最近一条内核错误。
type LogsStatus struct {
	CoreLog       string `json:"coreLog"`
	EventsLog     string `json:"eventsLog"`
	CoreLogBytes  int64  `json:"coreLogBytes,omitempty"`
	LastCoreError string `json:"lastCoreError,omitempty"`
}

// Status 是 `ladder ai status` 的完整输出。
type Status struct {
	Time             time.Time       `json:"time"`
	Version          string          `json:"version"`
	OS               string          `json:"os"`
	Arch             string          `json:"arch"`
	DataDir          string          `json:"dataDir"`
	ProfileCount     int             `json:"profileCount"`
	Profiles         []ProfileStatus `json:"profiles"`
	Settings         SettingsStatus  `json:"settings"`
	Runtime          RuntimeStatus   `json:"runtime"`
	Traffic          TrafficStatus   `json:"traffic"`
	Logs             LogsStatus      `json:"logs"`
	ProfileListError string          `json:"profileListError,omitempty"`
}

type clientConfig struct {
	Inbounds []struct {
		Type       string `json:"type"`
		Listen     string `json:"listen"`
		ListenPort int    `json:"listen_port"`
	} `json:"inbounds"`
	Experimental struct {
		ClashAPI struct {
			ExternalController string `json:"external_controller"`
			Secret             string `json:"secret"`
		} `json:"clash_api"`
	} `json:"experimental"`
	Route struct {
		RuleSet []json.RawMessage `json:"rule_set"`
	} `json:"route"`
}

func resolveRoot(root string) (string, error) {
	if root = strings.TrimSpace(root); root != "" {
		return root, nil
	}
	return store.ResolveRoot()
}

func readSettings(root string) SettingsStatus {
	s := SettingsStatus{CloseAction: "tray", RouteMode: "rule"}
	body, err := os.ReadFile(filepath.Join(root, "settings.json"))
	if err != nil {
		return s
	}
	_ = json.Unmarshal(body, &s)
	if s.CloseAction != "quit" {
		s.CloseAction = "tray"
	}
	if s.RouteMode != core.RouteModeGlobal {
		s.RouteMode = core.RouteModeRule
	}
	return s
}

func readTraffic(root string) TrafficStatus {
	var t TrafficStatus
	if body, err := os.ReadFile(filepath.Join(root, "traffic.json")); err == nil {
		_ = json.Unmarshal(body, &t)
	}
	return t
}

func readClientConfig(root string) (*clientConfig, error) {
	body, err := os.ReadFile(filepath.Join(root, "core", "client.json"))
	if err != nil {
		return nil, err
	}
	var c clientConfig
	if err := json.Unmarshal(body, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

func readCorePID(root string) int {
	body, err := os.ReadFile(filepath.Join(root, "core", "core.pid"))
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(body)))
	return n
}

func portOpen(port int) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 400*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func splitPort(addr string) int {
	_, p, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}

// apiProbe 用本地 clash_api 的 Bearer secret 请求 /version，确认控制面可用。
func apiProbe(c *clientConfig) bool {
	if c == nil {
		return false
	}
	addr := strings.TrimSpace(c.Experimental.ClashAPI.ExternalController)
	if addr == "" {
		return false
	}
	req, err := http.NewRequest("GET", "http://"+addr+"/version", nil)
	if err != nil {
		return false
	}
	if s := c.Experimental.ClashAPI.Secret; s != "" {
		req.Header.Set("Authorization", "Bearer "+s)
	}
	cli := &http.Client{Timeout: 1200 * time.Millisecond}
	resp, err := cli.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

// BuildStatus 汇总本机全部可读状态。root 为空时使用默认数据目录。
func BuildStatus(root string) (*Status, error) {
	r, err := resolveRoot(root)
	if err != nil {
		return nil, err
	}
	st := &Status{
		Time:     time.Now(),
		Version:  version.Version,
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		DataDir:  r,
		Settings: readSettings(r),
		Traffic:  readTraffic(r),
		Logs: LogsStatus{
			CoreLog:   filepath.Join(r, "core", "core.log"),
			EventsLog: EventsPath(r),
		},
	}
	if fi, err := os.Stat(st.Logs.CoreLog); err == nil {
		st.Logs.CoreLogBytes = fi.Size()
	}
	if lines, err := ReadTail(st.Logs.CoreLog, 200); err == nil {
		for i := len(lines) - 1; i >= 0; i-- {
			u := strings.ToUpper(lines[i])
			if strings.Contains(u, "ERROR") || strings.Contains(u, "FATAL") {
				st.Logs.LastCoreError = truncate(lines[i], 300)
				break
			}
		}
	}

	if s, err := store.New(r); err != nil {
		st.ProfileListError = err.Error()
	} else if profs, err := s.List(); err != nil {
		st.ProfileListError = err.Error()
	} else {
		st.ProfileCount = len(profs)
		for _, p := range profs {
			ps := ProfileStatus{
				Name:     p.Connection.Name,
				Source:   p.EffectiveSource(),
				Attached: p.Attached,
				Layout:   p.Plan.Layout,
				Host:     p.Connection.Host,
				SSHPort:  p.Connection.Port,
				Reality:  p.Plan.UseReality,
				Hy2:      p.Plan.UseHy2,
			}
			if p.Plan.UseReality {
				ps.RealityPort = p.Plan.Reality.Port
			}
			if p.Plan.UseHy2 {
				ps.Hy2Port = p.Plan.Hy2.Port
				ps.Hy2Pinned = p.Plan.Hy2.CertPinSHA256 != ""
			}
			if !p.UpdatedAt.IsZero() {
				ps.UpdatedAt = p.UpdatedAt.Format(time.RFC3339)
			}
			st.Profiles = append(st.Profiles, ps)
		}
	}

	cfg, cfgErr := readClientConfig(r)
	if cfgErr == nil && cfg != nil {
		for _, in := range cfg.Inbounds {
			st.Runtime.Inbounds = append(st.Runtime.Inbounds, in.Type)
			if in.Type == "mixed" && in.ListenPort > 0 {
				st.Runtime.MixedPort = in.ListenPort
			}
			if in.Type == "tun" {
				st.Runtime.TunInbound = true
			}
		}
		st.Runtime.APIPort = splitPort(cfg.Experimental.ClashAPI.ExternalController)
		st.Runtime.ConfigRouteMode = "global"
		if len(cfg.Route.RuleSet) > 0 {
			st.Runtime.ConfigRouteMode = "rule"
		}
	}

	pid := readCorePID(r)
	st.Runtime.CorePID = pid
	st.Runtime.CoreRunning = pid > 0 && core.CoreProcessAlive(pid)
	if st.Runtime.CoreRunning {
		if st.Runtime.MixedPort > 0 {
			ok := portOpen(st.Runtime.MixedPort)
			st.Runtime.MixedListening = &ok
		}
		ok := apiProbe(cfg)
		st.Runtime.APIReachable = &ok
		if st.Runtime.TunInbound {
			_, err := net.InterfaceByName("vpsladder-tun")
			up := err == nil
			st.Runtime.TunAdapterUp = &up
		}
	}
	return st, nil
}

// Check 是单条健康检查结果：Status 取 pass / warn / fail / skip。
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// CheckReport 是 `ladder ai check` 的输出。
type CheckReport struct {
	Time    time.Time `json:"time"`
	OK      bool      `json:"ok"`
	Summary string    `json:"summary"`
	Checks  []Check   `json:"checks"`
}

// RunChecks 基于 BuildStatus 做一组本地健康检查；不连接远端、不改任何状态。
func RunChecks(root string) CheckReport {
	rep := CheckReport{Time: time.Now()}
	st, err := BuildStatus(root)
	if err != nil {
		rep.Checks = append(rep.Checks, Check{Name: "status", Status: "fail", Detail: err.Error()})
		rep.Summary = "status unavailable"
		return rep
	}
	add := func(name, status, detail string) {
		rep.Checks = append(rep.Checks, Check{Name: name, Status: status, Detail: detail})
	}

	if fi, err := os.Stat(st.DataDir); err != nil || !fi.IsDir() {
		add("data_dir", "fail", "数据目录不存在："+st.DataDir)
	} else {
		add("data_dir", "pass", st.DataDir)
	}

	if st.ProfileCount > 0 {
		add("profiles", "pass", fmt.Sprintf("%d 个节点档案", st.ProfileCount))
	} else {
		add("profiles", "warn", "没有任何节点档案")
	}
	if st.ProfileListError != "" {
		add("profiles_readable", "fail", st.ProfileListError)
	}

	switch {
	case st.Runtime.CoreRunning:
		add("core_process", "pass", fmt.Sprintf("sing-box pid %d", st.Runtime.CorePID))
	case st.Runtime.CorePID > 0:
		add("core_process", "warn", "core.pid 存在但对应进程不是运行中的 sing-box（陈旧 pid 文件）")
	default:
		add("core_process", "skip", "代理未运行")
	}

	if st.Runtime.CoreRunning && st.Runtime.MixedPort > 0 {
		if st.Runtime.MixedListening != nil && *st.Runtime.MixedListening {
			add("mixed_port", "pass", fmt.Sprintf("127.0.0.1:%d 可连接", st.Runtime.MixedPort))
		} else {
			add("mixed_port", "fail", fmt.Sprintf("127.0.0.1:%d 不可连接", st.Runtime.MixedPort))
		}
	} else {
		add("mixed_port", "skip", "代理未运行")
	}

	if st.Runtime.CoreRunning {
		if st.Runtime.APIReachable != nil && *st.Runtime.APIReachable {
			add("clash_api", "pass", "clash_api /version 可用")
		} else {
			add("clash_api", "fail", "clash_api 不可达（可能端口或 secret 不匹配）")
		}
	} else {
		add("clash_api", "skip", "代理未运行")
	}

	if st.Runtime.CoreRunning && st.Runtime.TunInbound {
		if st.Runtime.TunAdapterUp != nil && *st.Runtime.TunAdapterUp {
			add("tun_adapter", "pass", "vpsladder-tun 存在")
		} else {
			add("tun_adapter", "fail", "vpsladder-tun 网卡不存在")
		}
	} else {
		add("tun_adapter", "skip", "未启用 TUN 或代理未运行")
	}

	passes, warns, fails := 0, 0, 0
	for _, c := range rep.Checks {
		switch c.Status {
		case "pass":
			passes++
		case "warn":
			warns++
		case "fail":
			fails++
		}
	}
	rep.OK = fails == 0
	rep.Summary = fmt.Sprintf("%d passed, %d warning, %d failed, %d skipped", passes, warns, fails, len(rep.Checks)-passes-warns-fails)
	return rep
}
