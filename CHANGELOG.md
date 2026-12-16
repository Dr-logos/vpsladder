# 变更日志 / Changelog

版本号唯一来源是根目录 `VERSION` 文件，构建时通过 `-ldflags` 注入；直接 `go build` 得到的开发版本为 `0.0.0-dev`。

## 1.6.11 — 2026-12-16（首个公开发布版）

面向开源公开发布的完整正式定版，提供桌面端（`vpsladder-gui.exe`）与命令行（`ladder.exe`）双形态统一发行包。

### 核心能力
- **一键部署与独立共存**：仅需输入服务器地址、名称、密钥与 SSH 端口，自动完成远端环境探测、端口避让回退、REALITY 伪装目标实测与 `sing-box v1.14.9` 部署（VLESS-REALITY TCP + Hysteria2 UDP）；默认独立安装在 `/etc/vpsladder/` 与 `vpsladder-sing-box.service`，不改动远端已有 `sing-box` 服务与系统软件源，支持 `uninstall --purge` 可逆清理。
- **内置客户端与多模式代理**：桌面端内嵌精简版官方 `sing-box.exe`（已剔除未使用的 `libcronet.dll`）、官方签名 `wintun.dll` 与离线国内外分流规则集（`geosite-cn.srs`、`geoip-cn.srs`），支持智能分流 / 全局代理切换、WinINET 系统代理、Wintun 虚拟网卡 TUN 模式（含 6 秒双路并行连通性守护与失败自动回滚）、实时速率曲线、活动连接查看、扫码导入与系统托盘常驻。
- **受控分享管理与主凭据轮换**：支持为访客创建独立端口（默认 `20000–20099`）与独立凭据的受控分享，内置基于 `nftables` / `iptables` 的内核级用量统计、流量配额、有效期与即时暂停/封禁（开机零窗口恢复），并支持一键轮换主节点凭据而不影响受控分享；访客端可通过「导入分享链接」纯本地 3 步即用。
- **多设备只读挂接（Attach）**：支持通过 SSH 只读挂接已有受管节点实现多设备同权管理，写操作与重部署自动校验远端配置防漂移，并支持仅删本地的「断开挂接」。
- **AI / 自动化接口**：`ladder.exe ai status | check | logs` 输出脱敏 JSON 状态快照、健康检查与结构化事件日志。

### 安全、隐私与供应链加固
- **凭据与权限保护**：Windows 下 `profile.json` 内 SSH 凭据与服务端主代理密钥均经当前用户作用域 DPAPI 静态加密并原子写盘；默认目录、自定义 `-home` 与迁移目录均自动收紧 Windows NTFS DACL；本地 `clash_api` 强制使用随机 24 位 Bearer Secret 鉴权并拒绝空口令请求。
- **系统调用与远端加固**：生产代码全部 Windows DLL 调用统一使用 `golang.org/x/sys/windows.NewLazySystemDLL`（防 CWE-427 侧加载），目录打开使用绝对路径 `SystemRoot\explorer.exe`；远端脚本全程采用 `umask 077 && mktemp -d` 私有临时目录与 `trap` 自动清理，时间戳备份仅留最近 5 份（`original.*` 永久保留）；服务端以无登录低权用户 `sing-box` + systemd 沙盒运行，路由层启用域名解析后阻断私网/云元数据 SSRF，Hysteria2 强制证书固定与静态 404 伪装。
- **日志与隐私透明**：本机 `core.log` 与 `events.jsonl` 启用 5 MiB 自动轮转（留 1 份 `.1` 旧档）；`vpsladder` 自身零遥测，全部功能性外部网络访问端点均在 `README.md` 透明列明。
- **开源合规与构建溯源**：提供根目录 `SECURITY.md`、完整 `docs/SECURITY.md`、`THIRD_PARTY_NOTICES.md`、`LICENSES/`、精确到上游 40 位 commit SHA 的 `internal/core/assets/PROVENANCE.md`（发行包内位于 `docs/PROVENANCE.md`）、增强型 `SBOM.txt`、`SHA256SUMS.txt` 以及固定 Action SHA 的 CI 与自动发版工作流（`.github/workflows/ci.yml`、`.github/workflows/release.yml`，支持 GitHub Artifact Attestations SLSA Build Level 2 风格构建证明）。

### 透明说明
- 当前 Windows 可执行文件尚未购置 Authenticode 代码签名证书，首次运行如遇 SmartScreen 提示，请先核对 `SHA256SUMS.txt`（或 GitHub 构建溯源证明）后再继续；
- 本版安全、隐私与受控分享守护逻辑均已通过双模块 141 项自动化单测（含真实 POSIX `sh` / `awk` 与 `sing-box check` 实跑）与 `govulncheck` 零可达漏洞扫描；部分远端极端场景（如整机重启后封禁恢复、纯 `iptables` 宿主机路径、真机域名解析云元数据阻断与主凭据轮换实操）留待后续真机专项持续补充验证。
