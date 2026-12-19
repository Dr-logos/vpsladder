package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"vpsladder/internal/core"
	"vpsladder/internal/model"
	"vpsladder/internal/qr"
	"vpsladder/internal/service"
	"vpsladder/internal/version"
)

// App 是暴露给前端的门面。
type App struct {
	ctxMu           sync.RWMutex
	ctx             context.Context
	svcMu           sync.Mutex
	svc             *service.Service
	lifeMu          sync.Mutex
	lifeCtx         context.Context
	lifeCancel      context.CancelFunc
	selfCheckMu     sync.Mutex
	selfCheckCancel context.CancelFunc
	selfCheckGen    uint64
	exportDirMu     sync.RWMutex
	lastExportDir   string
	cfg             Config
	quitting        atomic.Bool
}

// lifecycleContext 返回随应用退出立即取消的根上下文，供启动等待、TUN 自检与本机自检统一响应退出。
func (a *App) lifecycleContext() context.Context {
	a.lifeMu.Lock()
	defer a.lifeMu.Unlock()
	if a.lifeCtx == nil {
		a.lifeCtx, a.lifeCancel = context.WithCancel(context.Background())
		if a.quitting.Load() {
			a.lifeCancel()
		}
	}
	return a.lifeCtx
}

// cancelLifecycle 立即取消一切在途启动等待、TUN 看门狗探测与自检请求，防止退出时阻塞超过 8 秒看门狗宽限期。
func (a *App) cancelLifecycle() {
	a.lifeMu.Lock()
	if a.lifeCtx == nil {
		a.lifeCtx, a.lifeCancel = context.WithCancel(context.Background())
	}
	cancel := a.lifeCancel
	a.lifeMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (a *App) setContext(ctx context.Context) {
	a.ctxMu.Lock()
	a.ctx = ctx
	a.ctxMu.Unlock()
}

func (a *App) getContext() context.Context {
	a.ctxMu.RLock()
	ctx := a.ctx
	a.ctxMu.RUnlock()
	return ctx
}

// Config 是本地路径信息，前端启动时读一次。
type Config struct {
	Home       string `json:"home"`
	KnownHosts string `json:"knownHosts"`
	Version    string `json:"version"`
	Platform   string `json:"platform"`
}

// NewApp 构造 App。
func NewApp() *App {
	return &App{}
}

func (a *App) startup(ctx context.Context) {
	a.setContext(ctx)
	// 首次运行落一份默认设置，方便用户直接看到/编辑
	if p, err := a.settingsPath(); err == nil {
		if _, err := os.Stat(p); err != nil {
			_ = a.writeSettings(settings{CloseAction: closeToTray, RouteMode: "rule"})
		}
	}
	s := a.readSettings()
	loadSavedTraffic()
	tunPending := s.TunMode && !isAdmin()
	proxyMu.Lock()
	activeRouteMode = s.RouteMode
	activeTunMode = s.TunMode && isAdmin()
	activeTunPending = tunPending
	lastProfile = s.LastProfile
	if len(s.Protocols) > 0 {
		savedProtocols = make(map[string]string, len(s.Protocols))
		for k, v := range s.Protocols {
			savedProtocols[k] = v
		}
	} else {
		savedProtocols = nil
	}
	savedLastProtocol = s.LastProtocol
	proxyMu.Unlock()
	if tunPending {
		aiEvent("warn", "tun_needs_admin", map[string]any{"tunModeSetting": true, "isAdmin": false})
	}
	a.cleanupStaleSystemProxy()
	// R2：启动时清理上次强杀/崩溃遗留的临时测速目录（含 probe.json 凭据）
	if mgr, err := core.New(""); err == nil {
		if n, cErr := core.CleanupStaleProbeDirs(mgr.Dir()); n > 0 || cErr != nil {
			fields := map[string]any{"cleaned": n}
			if cErr != nil {
				fields["error"] = cErr.Error()
			}
			aiEvent("info", "stale_probe_dirs_cleaned", fields)
		}
	}
}

// beforeClose 按设置处理关闭：默认收进托盘，也可直接退出。
func (a *App) beforeClose(ctx context.Context) bool {
	if a.quitting.Load() {
		a.cancelLifecycle()
		return false
	}
	if a.readSettings().CloseAction == closeQuit {
		a.quitting.Store(true)
		a.cancelLifecycle()
		return false // 放行关闭，shutdown 会停掉内核
	}
	runtime.WindowHide(ctx)
	return true
}

// shutdown 在窗口关闭时停掉本地内核与在途临时测速进程，避免留下孤儿进程。
func (a *App) shutdown(_ context.Context) {
	// I3：通知退出看门狗已正常进入 OnShutdown，并在清理完成后彻底取消兜底强退计时器
	notifyTrayShutdownEntered()
	defer notifyTrayShutdownCompleted()
	a.quitting.Store(true)
	a.cancelLifecycle()
	closeTrayPopupFn()
	// 仅在系统代理确实由本程序接管时才还原，避免误关用户正在使用的其他代理软件
	core.StopActiveProbe()
	a.restoreSystemProxyIfOwned()
	_, _ = a.StopProxy()
}

func (a *App) ensure() (*service.Service, error) {
	a.svcMu.Lock()
	defer a.svcMu.Unlock()
	if a.svc != nil {
		return a.svc, nil
	}
	svc, err := service.New("")
	if err != nil {
		return nil, err
	}
	a.svc = svc
	return svc, nil
}

// Env 返回本地环境信息。
func (a *App) Env() (Config, error) {
	svc, err := a.ensure()
	if err != nil {
		return Config{}, err
	}
	a.cfg = Config{
		Home:       svc.Store.Root,
		KnownHosts: svc.KnownHostsPath(),
		Version:    version.Version,
		Platform:   goruntime.GOOS + "/" + goruntime.GOARCH,
	}
	return a.cfg, nil
}

func (a *App) emit(e service.Event) {
	ctx := a.getContext()
	if ctx == nil {
		return
	}
	runtime.EventsEmit(ctx, "deploy:event", e)
}

func (a *App) hooks() service.Hooks {
	return service.Hooks{
		Event: func(e service.Event) { a.emit(e) },
		HostKey: func(host, fp string, isNew bool) {
			msg := "已校验主机指纹 " + fp
			if isNew {
				msg = "首次连接 " + host + "，已记录指纹 " + fp
			}
			a.emit(service.Event{Kind: "info", Percent: 4, Message: msg})
		},
	}
}

// redactProfile 清除不应暴露给前端 WebView2 的敏感 SSH 凭据与服务端密钥（仅保留连接元信息与非敏感展示参数）。
func redactProfile(p model.Profile) model.Profile {
	p.Connection.Password = ""
	p.Connection.KeyInline = ""
	p.Connection.Passphrase = ""
	p.Plan.Reality.PrivateKey = ""
	p.Plan.Hy2.Password = ""
	return p
}

// Deploy 执行部署。需要覆盖时返回 NEED_CONFIRM 前缀的错误。
func (a *App) Deploy(req service.Request) (*service.Result, error) {
	result, err := a.deploy(req)
	name := req.Name
	if name == "" {
		name = req.Host
	}
	if err != nil {
		aiEvent("error", "deploy", map[string]any{"profile": name, "error": err.Error()})
		return nil, err
	}
	aiEvent("info", "deploy", map[string]any{"profile": name})
	return result, nil
}

func formatNeedConfirmError(err error) error {
	var target *service.NeedConfirmError
	if errors.As(err, &target) && target.Risk.Title != "" {
		if b, mErr := json.Marshal(target.Risk); mErr == nil {
			return errors.New("NEED_CONFIRM_JSON:" + string(b))
		}
	}
	return errors.New("NEED_CONFIRM:" + err.Error())
}

func (a *App) deploy(req service.Request) (*service.Result, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	result, err := svc.Deploy(context.Background(), req, a.hooks())
	if err != nil {
		if service.IsNeedConfirm(err) {
			return nil, formatNeedConfirmError(err)
		}
		return nil, wrapPlanDriftErr(err)
	}
	if result != nil {
		// UX-13：若覆盖部署命中当前正在运行的节点，自动用新凭据/端口平滑重启本地代理并保留系统代理/TUN 状态
		targetName := result.Profile.Connection.Name
		if targetName == "" {
			targetName = req.Name
			if targetName == "" {
				targetName = req.Host
			}
		}
		if restartErr := a.restartActiveProfileAfterMutation(targetName); restartErr != nil {
			result.Warnings = append(result.Warnings, restartErr.Error())
		}
		result.Profile = redactProfile(result.Profile)
	}
	return result, nil
}

// Preview 只做本地渲染。
func (a *App) Preview(req service.Request) (*service.Preview, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	return svc.Preview(req)
}

// ListProfiles 返回本地档案（向前端隐藏 SSH 密码/私钥/口令，避免进入 WebView2 内存）。
func (a *App) ListProfiles() ([]model.Profile, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	list, err := svc.List()
	if err != nil {
		return nil, err
	}
	for i := range list {
		list[i] = redactProfile(list[i])
	}
	return list, nil
}

// VerifyNode 复查远端节点。
func (a *App) VerifyNode(name string) (map[string]string, error) {
	res, err := a.verifyNode(name)
	if err != nil {
		aiEvent("error", "verify_node", map[string]any{"profile": name, "error": err.Error()})
	} else {
		aiEvent("info", "verify_node", map[string]any{"profile": name})
	}
	return res, err
}

func (a *App) verifyNode(name string) (map[string]string, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	return svc.Verify(context.Background(), name, a.hooks())
}

// UninstallNode 卸载远端节点并删除本地档案。
func (a *App) UninstallNode(name string, purge bool) error {
	err := a.uninstallNode(name, purge)
	if err != nil {
		aiEvent("error", "uninstall", map[string]any{"profile": name, "purge": purge, "error": err.Error()})
	} else {
		aiEvent("info", "uninstall", map[string]any{"profile": name, "purge": purge})
	}
	return err
}

func (a *App) uninstallNode(name string, purge bool) error {
	svc, err := a.ensure()
	if err != nil {
		return err
	}
	// UX-05：若正在运行该节点，卸载前先安全释放系统代理并停内核，避免卸载后浏览器指向死端口断网
	if a.isProfileRunning(name) {
		_ = a.Disconnect()
	}
	return svc.Uninstall(context.Background(), name, purge, a.hooks())
}

// ShareNode 返回节点的通用链接与本软件专用链接（protocols 为空时包含全部已启用协议）。
// 事件日志中不记录链接原文与凭据。
func (a *App) ShareNode(name string, protocols []string) (*service.ShareBundle, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	bundle, err := svc.ShareLinks(name, protocols)
	if err != nil {
		aiEvent("error", "share_exported", map[string]any{"profile": name, "error": err.Error()})
		return nil, err
	}
	aiEvent("info", "share_exported", map[string]any{
		"profile":    bundle.Name,
		"source":     bundle.Source,
		"hasReality": bundle.HasReality,
		"hasHy2":     bundle.HasHy2,
	})
	return bundle, nil
}

// PreviewImportLink 解析分享链接并返回预览摘要（不写盘、不连网、不记凭据日志）。
func (a *App) PreviewImportLink(raw string) (*service.ImportPreview, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	return svc.PreviewShareLink(raw)
}

// ImportShareLink 从分享链接导入本地节点（纯本地操作，绝不连接或修改远端 VPS）。
// 若覆盖当前正在运行的同名节点，先自动停掉本地代理并还原系统代理，避免旧内核与新档案错位（R5）。
func (a *App) ImportShareLink(req service.ImportRequest) (*service.Result, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	if req.Overwrite {
		targetName := strings.TrimSpace(req.Name)
		if targetName == "" {
			if pv, pvErr := svc.PreviewShareLink(req.Link); pvErr == nil {
				targetName = pv.Name
			}
		}
		if targetName != "" {
			proxyMu.Lock()
			isCurrent := coreMgr != nil && coreMgr.Running() && proxyProfile == targetName
			proxyMu.Unlock()
			if isCurrent {
				a.restoreSystemProxyIfOwned()
				_, _ = a.StopProxy()
			}
		}
	}
	res, err := svc.ImportShareLink(req)
	if err != nil {
		if service.IsDuplicateName(err) {
			return nil, errors.New("DUPLICATE_NAME:" + err.Error())
		}
		aiEvent("error", "import_link", map[string]any{"name": req.Name, "error": err.Error()})
		return nil, err
	}
	if res != nil {
		res.Profile = redactProfile(res.Profile)
		aiEvent("info", "import_link", map[string]any{
			"profile":    res.Profile.Connection.Name,
			"hasReality": res.Profile.Plan.UseReality,
			"hasHy2":     res.Profile.Plan.UseHy2,
		})
	}
	return res, nil
}

// DeleteLocalNode 仅允许删除分享链接导入的本地节点档案（绝不连接远端）；SSH 节点必须走卸载流程（R6）。
// 若该节点正在运行则先停止代理并还原系统代理。
func (a *App) DeleteLocalNode(name string) error {
	svc, err := a.ensure()
	if err != nil {
		return err
	}
	prof, err := svc.Get(name)
	if err != nil {
		return err
	}
	if !prof.IsImported() {
		return errors.New("该节点为 SSH 部署节点，不能直接删除本地档案，请使用「卸载」")
	}
	proxyMu.Lock()
	isCurrent := coreMgr != nil && coreMgr.Running() && proxyProfile == name
	proxyMu.Unlock()
	if isCurrent {
		a.restoreSystemProxyIfOwned()
		_, _ = a.StopProxy()
	}
	if err := svc.RemoveLocal(name); err != nil {
		aiEvent("error", "delete_local_node", map[string]any{"profile": name, "error": err.Error()})
		return err
	}
	aiEvent("info", "delete_local_node", map[string]any{"profile": name})
	return nil
}

// ---- v1.6.0 挂接已有节点（Attach / RefreshAttach / Detach，全程只读远端，事件零敏感凭据）----

// AttachPreview 连接远端受管 VPS 并只读解析节点信息，返回预览摘要（不修改远端，不落盘）。
func (a *App) AttachPreview(req service.AttachRequest) (*service.AttachPreview, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	pv, err := svc.AttachPreview(context.Background(), req, a.hooks())
	if err != nil {
		aiEvent("error", "attach_preview", map[string]any{"host": req.Host, "error": err.Error()})
		return nil, err
	}
	aiEvent("info", "attach_preview", map[string]any{
		"profile":    pv.LocalName,
		"layout":     pv.Layout,
		"hasReality": pv.UseReality,
		"hasHy2":     pv.UseHy2,
		"shareCount": pv.ShareCount,
	})
	return pv, nil
}

// Attach 只读读取远端受管节点并在本机建立 source=ssh 挂接档案（绝不修改远端配置或重启服务）。
func (a *App) Attach(req service.AttachRequest) (*service.Result, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	if req.Overwrite && strings.TrimSpace(req.Name) != "" {
		targetName := strings.TrimSpace(req.Name)
		proxyMu.Lock()
		isCurrent := coreMgr != nil && coreMgr.Running() && proxyProfile == targetName
		proxyMu.Unlock()
		if isCurrent {
			a.restoreSystemProxyIfOwned()
			_, _ = a.StopProxy()
		}
	}
	res, err := svc.Attach(context.Background(), req, a.hooks())
	if err != nil {
		if service.IsDuplicateName(err) {
			return nil, errors.New("DUPLICATE_NAME:" + err.Error())
		}
		aiEvent("error", "attach", map[string]any{"profile": req.Name, "error": err.Error()})
		return nil, err
	}
	if res != nil {
		res.Profile = redactProfile(res.Profile)
		aiEvent("info", "attach", map[string]any{
			"profile":    res.Profile.Connection.Name,
			"layout":     res.Profile.Plan.EffectiveLayout(),
			"hasReality": res.Profile.Plan.UseReality,
			"hasHy2":     res.Profile.Plan.UseHy2,
		})
	}
	return res, nil
}

// RefreshAttach 使用本机已保存的 SSH 凭据重新只读读取远端主配置并刷新本地档案与客户端产物。
func (a *App) RefreshAttach(name string) (*service.Result, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	proxyMu.Lock()
	isCurrent := coreMgr != nil && coreMgr.Running() && proxyProfile == name
	proxyMu.Unlock()
	if isCurrent {
		a.restoreSystemProxyIfOwned()
		_, _ = a.StopProxy()
	}
	res, err := svc.RefreshAttach(context.Background(), name, a.hooks())
	if err != nil {
		aiEvent("error", "attach_refresh", map[string]any{"profile": name, "error": err.Error()})
		return nil, err
	}
	if res != nil {
		res.Profile = redactProfile(res.Profile)
		aiEvent("info", "attach_refresh", map[string]any{
			"profile":    res.Profile.Connection.Name,
			"layout":     res.Profile.Plan.EffectiveLayout(),
			"hasReality": res.Profile.Plan.UseReality,
			"hasHy2":     res.Profile.Plan.UseHy2,
		})
	}
	return res, nil
}

// DetachNode 断开挂接：仅删除本机挂接档案，绝不连接或影响远端服务器。
func (a *App) DetachNode(name string) error {
	svc, err := a.ensure()
	if err != nil {
		return err
	}
	proxyMu.Lock()
	isCurrent := coreMgr != nil && coreMgr.Running() && proxyProfile == name
	proxyMu.Unlock()
	if isCurrent {
		a.restoreSystemProxyIfOwned()
		_, _ = a.StopProxy()
	}
	if err := svc.Detach(name); err != nil {
		aiEvent("error", "detach_node", map[string]any{"profile": name, "error": err.Error()})
		return err
	}
	aiEvent("info", "detach_node", map[string]any{"profile": name})
	return nil
}

func wrapPlanDriftErr(err error) error {
	if err != nil && service.IsPlanDrift(err) {
		return errors.New("PLAN_DRIFT:" + err.Error())
	}
	return err
}

// ---- v1.5.0 受控分享管理与主凭据轮换（所有事件日志绝不记录分享链接、UUID 或密码）----

// ListShares 经 SSH 获取指定节点的受控分享列表与实时累计用量。
func (a *App) ListShares(nodeName string) (*model.SharesSnapshot, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	snap, err := svc.ListShares(context.Background(), nodeName)
	if err != nil {
		aiEvent("error", "shares_list", map[string]any{"profile": nodeName, "error": err.Error()})
		return nil, err
	}
	aiEvent("info", "shares_list", map[string]any{"profile": nodeName, "count": len(snap.Shares), "backend": snap.CounterBackend})
	return snap, nil
}

// CreateShare 创建一条独立凭据与独立端口的受控分享。
func (a *App) CreateShare(nodeName string, req service.CreateShareRequest) (*service.CreateShareResult, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	res, err := svc.CreateShare(context.Background(), nodeName, req)
	if err != nil {
		aiEvent("error", "share_create", map[string]any{"profile": nodeName, "label": req.Label, "error": err.Error()})
		return nil, wrapPlanDriftErr(err)
	}
	aiEvent("info", "share_create", map[string]any{
		"profile":    nodeName,
		"shareId":    res.Share.ID,
		"label":      res.Share.Label,
		"port":       res.Share.Port,
		"hasReality": res.Share.HasReality,
		"hasHy2":     res.Share.HasHy2,
		"quotaBytes": res.Share.QuotaBytes,
		"expiresAt":  res.Share.ExpiresAt,
	})
	return res, nil
}

// SetShareEnabled 暂停或恢复受控分享（暂停通过防火墙即时阻断，不中断主节点）。
func (a *App) SetShareEnabled(nodeName, shareID string, enabled bool) (*model.SharesSnapshot, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	snap, err := svc.SetShareEnabled(context.Background(), nodeName, shareID, enabled)
	if err != nil {
		aiEvent("error", "share_toggle", map[string]any{"profile": nodeName, "shareId": shareID, "enabled": enabled, "error": err.Error()})
		return nil, wrapPlanDriftErr(err)
	}
	aiEvent("info", "share_toggle", map[string]any{"profile": nodeName, "shareId": shareID, "enabled": enabled})
	return snap, nil
}

// UpdateShare 修改受控分享的备注、流量配额或有效期（不重启 sing-box）。
func (a *App) UpdateShare(nodeName string, req service.UpdateShareRequest) (*model.SharesSnapshot, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	snap, err := svc.UpdateShare(context.Background(), nodeName, req)
	if err != nil {
		aiEvent("error", "share_update", map[string]any{"profile": nodeName, "shareId": req.ID, "error": err.Error()})
		return nil, wrapPlanDriftErr(err)
	}
	aiEvent("info", "share_update", map[string]any{
		"profile":    nodeName,
		"shareId":    req.ID,
		"label":      req.Label,
		"quotaBytes": req.QuotaBytes,
		"expiresAt":  req.ExpiresAt,
	})
	return snap, nil
}

// DeleteShare 彻底删除（吊销）受控分享。
func (a *App) DeleteShare(nodeName, shareID string) (*model.SharesSnapshot, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	snap, err := svc.DeleteShare(context.Background(), nodeName, shareID)
	if err != nil {
		aiEvent("error", "share_delete", map[string]any{"profile": nodeName, "shareId": shareID, "error": err.Error()})
		return nil, wrapPlanDriftErr(err)
	}
	aiEvent("info", "share_delete", map[string]any{"profile": nodeName, "shareId": shareID})
	return snap, nil
}

// RotateNodeCredentials 轮换主节点凭据（作废旧版主凭据分享链接，同时保留 v1.5.0 受控分享）。
func (a *App) RotateNodeCredentials(nodeName string) (*service.Result, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	res, err := svc.RotateCredentials(context.Background(), nodeName, a.hooks())
	if err != nil {
		aiEvent("error", "rotate_credentials", map[string]any{"profile": nodeName, "error": err.Error()})
		return nil, wrapPlanDriftErr(err)
	}
	if res != nil {
		// UX-14：主凭据已轮换，若当前本地代理正运行该节点，自动平滑重启加载新 UUID / HY2 口令
		if restartErr := a.restartActiveProfileAfterMutation(nodeName); restartErr != nil {
			res.Warnings = append(res.Warnings, restartErr.Error())
		}
		res.Profile = redactProfile(res.Profile)
	}
	aiEvent("info", "rotate_credentials", map[string]any{"profile": nodeName})
	return res, nil
}

// ExportNode 重新导出客户端产物。
func (a *App) ExportNode(name string) (map[string]string, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	files, _, err := svc.Export(name, "")
	return files, err
}

// ProfileDir 返回节点产物目录。
func (a *App) ProfileDir(name string) (string, error) {
	svc, err := a.ensure()
	if err != nil {
		return "", err
	}
	return svc.ProfileDir(name), nil
}

// QRItem 是一个节点的二维码。
type QRItem struct {
	Label string `json:"label"`
	Link  string `json:"link"`
	PNG   string `json:"png"`
}

// PortCheck 是单个本地代理端口的探测结果。
type PortCheck struct {
	Port           int    `json:"port"`
	Listening      bool   `json:"listening"`
	IP             string `json:"ip"`
	Loc            string `json:"loc"`
	Colo           string `json:"colo"`
	Google         string `json:"google"`
	Verdict        string `json:"verdict"`
	MatchedProfile string `json:"matchedProfile,omitempty"`
	OK             bool   `json:"ok"`
}

// SelfCheckResult 是本机代理自检结果。
type SelfCheckResult struct {
	Expect        string      `json:"expect"`
	ExpectProfile string      `json:"expectProfile,omitempty"`
	CheckedAt     string      `json:"checkedAt"`
	Ports         []PortCheck `json:"ports"`
	AnyListen     bool        `json:"anyListen"`
	Summary       string      `json:"summary"`
	SummaryLevel  string      `json:"summaryLevel"` // ok | warn | bad
}

var lookupHostIPs = func(host string) []net.IP {
	ips, _ := net.LookupIP(host)
	return ips
}

func canonicalIPString(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return ""
	}
	return ip.String()
}

// collectProfileIPs 收集单个节点所有可能的公网出口 IP（直填 IP、HostInfo 公网 IPv4/IPv6、域名解析结果）（UX-03）。
func collectProfileIPs(p model.Profile, resolver func(string) []net.IP) []string {
	seen := make(map[string]struct{})
	addIP := func(raw string) {
		if c := canonicalIPString(raw); c != "" {
			seen[c] = struct{}{}
		}
	}
	addIP(p.Connection.Host)
	addIP(p.Plan.Host)
	addIP(p.HostInfo.PublicIPv4)
	addIP(p.HostInfo.PublicIPv6)

	host := strings.TrimSpace(p.Connection.Host)
	if host == "" {
		host = strings.TrimSpace(p.Plan.Host)
	}
	if host != "" && net.ParseIP(host) == nil && resolver != nil {
		for _, ip := range resolver(host) {
			if ip != nil {
				seen[ip.String()] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	return out
}

// selectSelfCheckBaseline 优先选择当前运行节点 → 上次使用节点 → 列表首个节点作为自检基准（UX-01），
// 并同时收集其余已保存节点的出口 IP 供辅助识别。
func selectSelfCheckBaseline(profs []model.Profile, runningProfile, lastProfile string, resolver func(string) []net.IP) (expectProfile, expectHost string, expectIPs []string, otherProfiles map[string]string) {
	otherProfiles = make(map[string]string)
	targetName := preferredProfileName(profs, runningProfile, lastProfile)
	for _, p := range profs {
		ips := collectProfileIPs(p, resolver)
		if p.Connection.Name == targetName {
			expectProfile = p.Connection.Name
			expectHost = strings.TrimSpace(p.Connection.Host)
			if expectHost == "" {
				expectHost = strings.TrimSpace(p.Plan.Host)
			}
			expectIPs = ips
		} else {
			for _, ip := range ips {
				if _, exists := otherProfiles[ip]; !exists {
					otherProfiles[ip] = p.Connection.Name
				}
			}
		}
	}
	return expectProfile, expectHost, expectIPs, otherProfiles
}

// classifyPortCheck 对单个端口的实测结果分级判定（UX-01 / UX-02 / UX-03）。
func classifyPortCheck(pc PortCheck, activeMixedPort int, expectProfile string, expectIPs []string, otherProfiles map[string]string) PortCheck {
	if !pc.Listening {
		pc.Verdict = "未监听"
		pc.OK = false
		return pc
	}
	if pc.IP == "" {
		if pc.Verdict == "" {
			pc.Verdict = "拿不到出口信息"
		}
		pc.OK = false
		return pc
	}
	gotIP := canonicalIPString(pc.IP)
	matchesBaseline := false
	for _, want := range expectIPs {
		if gotIP != "" && gotIP == want {
			matchesBaseline = true
			break
		}
	}
	googleOK := pc.Google == "204"
	switch {
	case matchesBaseline && googleOK:
		pc.Verdict = "走的是本节点"
		pc.MatchedProfile = expectProfile
		pc.OK = true
	case matchesBaseline:
		pc.Verdict = "出口对，但 Google 不通"
		pc.MatchedProfile = expectProfile
		pc.OK = false
	case googleOK && activeMixedPort > 0 && pc.Port == activeMixedPort:
		// NAT / IPv6 双栈 / CDN 域名等导致出口 IP 与节点地址不同，但本程序混合端口确实已通 Google 204
		pc.Verdict = "本机代理可出网"
		pc.MatchedProfile = expectProfile
		pc.OK = true
	case googleOK:
		if otherName, ok := otherProfiles[gotIP]; ok {
			pc.Verdict = "已保存节点"
			pc.MatchedProfile = otherName
		} else {
			pc.Verdict = "其它出口"
		}
		pc.OK = false
	default:
		pc.Verdict = "其它出口（Google 不通）"
		pc.OK = false
	}
	return pc
}

// summarizeSelfCheck 汇总所有端口结果，避免有端口正常出网（Google 204）时仍误报红字“没有一条能正常出网”（UX-02）。
func summarizeSelfCheck(ports []PortCheck, anyListen bool, expectProfile string) (summary, level string) {
	for _, pc := range ports {
		if pc.OK {
			if pc.Verdict == "走的是本节点" {
				if expectProfile != "" {
					return fmt.Sprintf("%d 端口正在通过当前节点（%s · %s）出网", pc.Port, expectProfile, pc.IP), "ok"
				}
				return fmt.Sprintf("%d 端口正在通过 %s 出网", pc.Port, pc.IP), "ok"
			}
			return fmt.Sprintf("%d 端口可正常出网（出口 %s，未能与节点地址直接比对）", pc.Port, pc.IP), "ok"
		}
	}
	for _, pc := range ports {
		if pc.Listening && pc.Google == "204" {
			if pc.MatchedProfile != "" {
				return fmt.Sprintf("%d 端口可正常出网（出口 %s，对应节点 %s）", pc.Port, pc.IP, pc.MatchedProfile), "warn"
			}
			return fmt.Sprintf("%d 端口可正常出网（出口 %s，非当前基准节点）", pc.Port, pc.IP), "warn"
		}
	}
	if anyListen {
		return "端口在监听，但没有一条能正常出网", "bad"
	}
	return "没有检测到本地代理端口：客户端没启动，或端口不在常见列表里", "bad"
}

var selfCheckProbeFn = probeLocalProxyCtx

// SelfCheck 探测本机常见代理端口：是否在监听、出口 IP、能否打开 Google。
// 每次调用会自动取消上一轮仍在等待的过期探测，避免切协议或反复刷新时旧阻塞请求堆积。
func (a *App) SelfCheck() (*SelfCheckResult, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	profs, _ := svc.List()

	ctx, cancel := context.WithTimeout(a.lifecycleContext(), 18*time.Second)
	a.selfCheckMu.Lock()
	if a.selfCheckCancel != nil {
		a.selfCheckCancel()
	}
	a.selfCheckGen++
	myGen := a.selfCheckGen
	a.selfCheckCancel = cancel
	a.selfCheckMu.Unlock()
	defer func() {
		cancel()
		a.selfCheckMu.Lock()
		if a.selfCheckGen == myGen {
			a.selfCheckCancel = nil
		}
		a.selfCheckMu.Unlock()
	}()

	proxyMu.Lock()
	curPort := mixedPort
	runningProf := ""
	activePort := 0
	if coreMgr != nil && coreMgr.Running() {
		runningProf = proxyProfile
		activePort = mixedPort
	}
	proxyMu.Unlock()

	expectProfile, expectHost, expectIPs, otherProfiles := selectSelfCheckBaseline(profs, runningProf, a.readSettings().LastProfile, lookupHostIPs)

	ports := selfCheckPorts(curPort)
	out := make([]PortCheck, len(ports))
	var wg sync.WaitGroup
	for i, p := range ports {
		wg.Add(1)
		go func(idx, port int) {
			defer wg.Done()
			pc := selfCheckProbeFn(ctx, port)
			out[idx] = classifyPortCheck(pc, activePort, expectProfile, expectIPs, otherProfiles)
		}(i, p)
	}
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	anyListen := false
	for _, pc := range out {
		if pc.Listening {
			anyListen = true
			break
		}
	}
	summary, level := summarizeSelfCheck(out, anyListen, expectProfile)

	return &SelfCheckResult{
		Expect:        expectHost,
		ExpectProfile: expectProfile,
		CheckedAt:     time.Now().Format("15:04:05"),
		Ports:         out,
		AnyListen:     anyListen,
		Summary:       summary,
		SummaryLevel:  level,
	}, nil
}

func selfCheckPorts(activeMixed int) []int {
	ports := []int{7890, 2080, 10811, 1080, 8889}
	if activeMixed <= 0 {
		return ports
	}
	for _, p := range ports {
		if p == activeMixed {
			return ports
		}
	}
	return append([]int{activeMixed}, ports...)
}

func probeLocalProxyCtx(ctx context.Context, port int) PortCheck {
	pc := PortCheck{Port: port}
	if ctx.Err() != nil {
		return pc
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	dialer := &net.Dialer{Timeout: 600 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return pc
	}
	_ = conn.Close()
	pc.Listening = true

	proxyURL, _ := url.Parse("http://" + addr)
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		TLSHandshakeTimeout:   6 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Timeout: 9 * time.Second, Transport: tr}

	req, err := http.NewRequestWithContext(ctx, "GET", "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		pc.Verdict = "端口在听，但代理不通"
		return pc
	}
	resp, err := cli.Do(req)
	if err != nil {
		pc.Verdict = "端口在听，但代理不通"
		return pc
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	_ = resp.Body.Close()
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ip="):
			pc.IP = strings.TrimPrefix(line, "ip=")
		case strings.HasPrefix(line, "loc="):
			pc.Loc = strings.TrimPrefix(line, "loc=")
		case strings.HasPrefix(line, "colo="):
			pc.Colo = strings.TrimPrefix(line, "colo=")
		}
	}

	if ctx.Err() != nil {
		return pc
	}
	gtr := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSHandshakeTimeout: 5 * time.Second}
	defer gtr.CloseIdleConnections()
	gcli := &http.Client{Timeout: 7 * time.Second, Transport: gtr}
	greq, gerr := http.NewRequestWithContext(ctx, "GET", "https://www.google.com/generate_204", nil)
	if gerr == nil {
		if gr, err := gcli.Do(greq); err == nil {
			pc.Google = fmt.Sprintf("%d", gr.StatusCode)
			_ = gr.Body.Close()
		} else {
			pc.Google = "失败"
		}
	} else {
		pc.Google = "失败"
	}
	return pc
}

// QRCodes 返回该节点全部协议二维码（data URL）。
func (a *App) QRCodes(name string) ([]QRItem, error) {
	svc, err := a.ensure()
	if err != nil {
		return nil, err
	}
	p, err := svc.Get(name)
	if err != nil {
		return nil, err
	}
	links := qr.Split(p.URIs)
	var out []QRItem
	for _, label := range []string{"reality", "hy2"} {
		link, ok := links[label]
		if !ok {
			continue
		}
		dataURL, err := qr.DataURL(link, 420)
		if err != nil {
			return nil, err
		}
		out = append(out, QRItem{Label: label, Link: link, PNG: dataURL})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("这个节点还没有分享链接，先部署一次")
	}
	return out, nil
}

// PickKeyFile 打开文件选择框挑私钥。
func (a *App) PickKeyFile() (string, error) {
	ctx := a.getContext()
	if ctx == nil {
		return "", fmt.Errorf("窗口还没准备好")
	}
	dir := ""
	if home, err := os.UserHomeDir(); err == nil {
		if _, err := os.Stat(filepath.Join(home, ".ssh")); err == nil {
			dir = filepath.Join(home, ".ssh")
		}
	}
	path, err := runtime.OpenFileDialog(ctx, runtime.OpenDialogOptions{
		Title:            "选择 SSH 私钥",
		DefaultDirectory: dir,
	})
	if err != nil {
		return "", err
	}
	return path, nil
}

func (a *App) setLastExportDir(dir string) {
	a.exportDirMu.Lock()
	a.lastExportDir = strings.TrimSpace(dir)
	a.exportDirMu.Unlock()
}

func (a *App) getLastExportDir() string {
	a.exportDirMu.RLock()
	dir := a.lastExportDir
	a.exportDirMu.RUnlock()
	return dir
}

// OpenFolder 在资源管理器里打开本地目录（仅允许本工具数据目录及其子目录，或最近一次导出配置的目标目录，拒绝 UNC 与目录逃逸）。
func (a *App) OpenFolder(path string) error {
	svc, err := a.ensure()
	if err != nil {
		return err
	}
	clean, err := validateLocalDirInScope(path, svc.Store.Root, a.getLastExportDir())
	if err != nil {
		return err
	}
	var cmd *exec.Cmd
	switch goruntime.GOOS {
	case "windows":
		// SEC-04: 使用绝对系统路径调用 explorer.exe，防范 PATH 污染劫持
		cmd = exec.Command(windowsExplorerPath(), clean)
	case "darwin":
		cmd = exec.Command("open", clean)
	default:
		cmd = exec.Command("xdg-open", clean)
	}
	return cmd.Start()
}

func windowsExplorerPath() string {
	for _, env := range []string{"SystemRoot", "WINDIR"} {
		if root := strings.TrimSpace(os.Getenv(env)); root != "" {
			return filepath.Join(root, "explorer.exe")
		}
	}
	return `C:\Windows\explorer.exe`
}

func validateLocalDirInScope(path, allowedRoot string, extraExactDirs ...string) (string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", fmt.Errorf("路径为空")
	}
	if strings.HasPrefix(trimmed, `\\`) || strings.HasPrefix(trimmed, "//") {
		return "", fmt.Errorf("不允许打开 UNC 远程路径")
	}
	clean := filepath.Clean(trimmed)
	if strings.HasPrefix(clean, `\\`) || strings.HasPrefix(clean, "//") {
		return "", fmt.Errorf("不允许打开 UNC 远程路径")
	}
	info, err := os.Stat(clean)
	if err != nil {
		return "", fmt.Errorf("目录不存在：%s", clean)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("目标不是目录：%s", clean)
	}
	targetCanon, err := canonicalDir(clean)
	if err != nil {
		return "", fmt.Errorf("解析目录路径失败：%w", err)
	}
	if rootTrim := strings.TrimSpace(allowedRoot); rootTrim != "" {
		if rootCanon, err := canonicalDir(rootTrim); err == nil && isSameOrSubDir(rootCanon, targetCanon) {
			return targetCanon, nil
		}
	}
	for _, extra := range extraExactDirs {
		extraTrim := strings.TrimSpace(extra)
		if extraTrim == "" {
			continue
		}
		if extraCanon, err := canonicalDir(extraTrim); err == nil && isSameDir(extraCanon, targetCanon) {
			return targetCanon, nil
		}
	}
	return "", fmt.Errorf("仅允许打开本工具数据目录或最近导出目录：%s", clean)
}

func canonicalDir(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	realPath, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	return filepath.Clean(realPath), nil
}

func normalizePathForCompare(p string) string {
	clean := filepath.Clean(p)
	if goruntime.GOOS == "windows" {
		return strings.ToLower(clean)
	}
	return clean
}

func isSameDir(a, b string) bool {
	return normalizePathForCompare(a) == normalizePathForCompare(b)
}

func isSameOrSubDir(base, target string) bool {
	rel, err := filepath.Rel(normalizePathForCompare(base), normalizePathForCompare(target))
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

// CopyText 写系统剪贴板。
func (a *App) CopyText(text string) error {
	ctx := a.getContext()
	if ctx == nil {
		return fmt.Errorf("窗口还没准备好")
	}
	runtime.ClipboardSetText(ctx, text)
	return nil
}

// AutostartEnabled 读取开机自启状态。
func (a *App) AutostartEnabled() bool { return autostartEnabled() }

// SetAutostart 开关开机自启。
func (a *App) SetAutostart(enable bool) error { return setAutostart(enable) }
