# vpsladder

[![Release](https://img.shields.io/github/v/release/Dr-logos/vpsladder?label=release)](https://github.com/Dr-logos/vpsladder/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Dr-logos/vpsladder/total)](https://github.com/Dr-logos/vpsladder/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/Dr-logos/vpsladder/ci.yml?branch=main&label=CI)](https://github.com/Dr-logos/vpsladder/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/Dr-logos/vpsladder)](LICENSE)
[![Platform: Windows 10/11](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6)](https://github.com/Dr-logos/vpsladder/releases/latest)

**简体中文** | [English](README.en.md)

**用 Windows 桌面端或命令行，一键把 systemd Linux VPS 部署为 VLESS-REALITY + Hysteria2（sing-box）节点并直接连接使用。**
只需填写 **地址 / 名称 / SSH 密钥或密码 / 端口** 四个字段——无需域名、无需申请证书、无需手写 JSON；内置本地代理与 TUN、无代理全节点测速、独立凭据受控分享。本仓库源码采用 **MIT** 许可证开源，Windows 预编译发行包按上游许可内嵌未修改的 **GPL-3.0-or-later** `sing-box` 二进制与离线规则集（详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 与 [PROVENANCE.md](internal/core/assets/PROVENANCE.md)，附 GitHub Actions 干净构建、SBOM 与 GitHub Artifact Attestations / SLSA Build Level 2 构建溯源证明）。

**[下载最新版（Windows x64 免安装）](https://github.com/Dr-logos/vpsladder/releases/latest)** ·
[3 步导入朋友链接](#桌面版) ·
[自建一键部署](#桌面版) ·
[命令行](#命令行) ·
[与面板/脚本的对比](#它和现成脚本有什么不同) ·
[常见问题](#常见问题-faq) ·
[安全设计](docs/SECURITY.md)

<details>
<summary>下载完整性与供应链溯源校验（SHA-256 + SLSA Build Level 2）</summary>

```powershell
# 1. 核对压缩包 SHA-256（与 Release 页 SHA256SUMS.txt 比对）
Get-FileHash .\vpsladder-*-windows-amd64.zip -Algorithm SHA256

# 2. 使用 GitHub CLI 校验 GitHub Artifact Attestations（SLSA Build Level 2 构建溯源证明，可选）
gh attestation verify .\vpsladder-*-windows-amd64.zip --repo Dr-logos/vpsladder
```

</details>

![主界面](docs/screenshot-main.png)

## 环境要求

**VPS（部署目标）**

- **Linux + systemd**：Debian 10+ / Ubuntu 18.04+ / CentOS 7+ / Rocky / Alma / Arch / openSUSE 等
- **不支持**：Alpine、OpenWrt、Windows 服务器、以及没有 systemd 的容器（部分 LXC / OpenVZ）
- **架构**：amd64、arm64（还支持 armv7 / armv6 / 386 / riscv64，sing-box 官方包均有对应 SHA-256）
- **SSH**：仅支持 `root`（`uid=0`）登录，密码或 SSH 私钥均可（工具不走交互式 `sudo` 提权）
- **依赖**：有 apt-get / dnf / yum / pacman / zypper 之一（或已装好 curl、openssl、tar、iproute2、procps）
- **网络**：有公网 IPv4（域名也可以）；443 被占用会自动换端口（8443 / 2053 / …）

**本机**：Windows 10/11 x64 + WebView2 Runtime（Win11 自带）。

## 两种用法

| | 桌面版 `vpsladder-gui.exe` | 命令行 `ladder.exe` |
| --- | --- | --- |
| 适合 | 点几下就完事、要复制链接 | 批量、脚本化、远程 shell |
| 安装 | 免安装，双击即用（Win10/11 自带 WebView2） | 免安装 |
| 进度 | 进度条 + 实时日志 | 终端逐行输出 |

## 桌面版

**如果你收到了朋友发的分享链接（3 步即用，无需 VPS）：**

1. 解压官方发行包，双击运行 `vpsladder-gui.exe`，点左上角 **＋**（新建节点）→ 切换到 **「导入分享链接」**；
2. 粘贴 `vpsladder://import?...`（或 `vless://...`）链接，点 **「解析链接」** → **「导入到节点列表」**（纯本地导入，不连接也不修改对方服务器）；
3. 在左侧点击导入的节点，点右上角 **「启动」** 并打开 **「系统代理」**，待下方「本机代理状态」出现 **「本节点」** 与 Google **204** 即可上网。

**如果你自己有一台 VPS（一键部署）：**

1. 点左上角 **＋ 新建节点**，右侧滑出抽屉，填 **VPS 地址 / 名称 / 密钥 / SSH 端口**；
2. 点抽屉底部 **开始部署**，看右栏进度和日志；部署成功抽屉自动收起；
3. 完成后在「部署完成」卡片里 **复制** `vless://` / `hysteria2://`，或直接打开产物目录拿 `mihomo.yaml`。

界面分三块：最左是「节点列表」竖列（高亮标识当前运行/选中节点，运行中点击另一节点可直接平滑切换并保留系统代理与 TUN 状态，悬停出「⋯」菜单：分享管理/验证/二维码/导出/卸载），右侧上「本地代理」显示当前运行节点与速率曲线、下「本机代理状态」按当前运行节点校验每个端口出口，最下面「运行日志」默认收起、部署时自动展开。

要点：

- **密钥**：root 密码、私钥路径、私钥全文都行，程序自动判断；也可以点「选私钥」挑文件。
- **预演配置**：不连服务器，先把节点链接、sing-box 服务端配置、mihomo/sing-box 客户端配置、两个远端脚本全部摊开给你看。
- **高级选项**：协议开关、REALITY/Hysteria2 端口、伪装域名、SSH 用户、BBR、跳过指纹校验。
- **已保存节点**：SSH 自建节点支持「分享管理 / 轮换主凭据 / 验证 / 二维码 / 导出 / 卸载」；也可在「新建节点」抽屉切换到「导入分享链接」纯本地导入朋友节点（不连接、不修改对方 VPS）。
- **受控分享管理（v1.5.0）**：在自建节点菜单点「分享管理」，可为每位朋友创建**独立凭据与独立端口**（默认端口池 `20000–20099`，同分享 TCP/UDP 共端口，若使用云厂商安全组请放行该范围），支持查看累计上下行用量（`nftables` 优先、回退 `iptables/ip6tables`，Delta 持久化防重启归零）、设置流量配额与有效期、按需自动守护与防火墙即时暂停/封禁（不重启主节点）、随时删除吊销，主节点凭据不会被分享；如需作废旧版主凭据链接，可直接使用「轮换主凭据」（v1.6.0 起保留 REALITY 密钥对与 ShortID，全部受控分享均保持可用无需重发）。
- **挂接已有节点（v1.6.0）**：在另一台电脑打开「新建节点 → 挂接已有节点」或命令行执行 `ladder attach -host <IP> -secret ~/.ssh/id_ed25519`（或省略 `-secret` 经环境变量 `VPSLADDER_SECRET` 传入），只读读取远端已由 vpsladder 管理的配置并在本机建档，获得与部署机同等的使用与管理权限（不修改远端、不重启服务）；多设备修改主配置或轮换主凭据后，其他设备写操作会被自动拦截并引导一键「刷新挂接」；支持「断开挂接（仅删本地）」。注意：v1.6.0 起本地 `profile.json` 中的 REALITY 私钥与 Hysteria2 密码也纳入 Windows DPAPI 加密（向后兼容读取旧明文，**升级保存后请勿降级回 v1.5.x**）。
- **独立共存与轻量化远端**：默认将配置、服务与内核隔离安装在 `/etc/vpsladder/config.json`、`vpsladder-sing-box.service` 与 `/usr/local/bin/vpsladder-sing-box`，自动避让已占端口，不触碰远端已有的 `sing-box` 服务与 APT 软件源；服务端采用零外网回源的静态 404 伪装、`ip_is_private` + `100.64.0.0/10` 私网/云元数据阻断、按内存动态注入 `GOMEMLIMIT` 与 `LimitNOFILE=65535`，零额外常驻守护进程。
- **分享安全提示**：`vpsladder://` 本软件专用链接与 `vless://` / `hysteria2://` 通用链接均等同于对应分享凭据，请勿发到公开群。

![预演](docs/screenshot-preview.png)

## 命令行

```powershell
.\ladder.exe                                                                      # 四步向导：地址 → 名称 → 密钥（隐藏输入）→ 端口
.\ladder.exe setup -host 203.0.113.10 -name rn-1                                  # 省略 -secret 时交互输入密码（不回显、不进命令历史）
.\ladder.exe setup -host 203.0.113.10 -name rn-1 -secret ~/.ssh/id_ed25519 -port 22
.\ladder.exe setup -host 203.0.113.10 -name rn-1 -secret ~/.ssh/id_ed25519 -dry-run  # 只生成，不连服务器
```

| 命令 | 作用 |
| --- | --- |
| `ladder setup` | 部署（部署完自动复查） |
| `ladder inspect -host <IP>` | **只读**体检：系统、已装代理、运行中的服务、监听端口、会用到哪些端口 |
| `ladder list` | 列出本地已保存节点 |
| `ladder show <名称>` | 查看节点参数与分享链接 |
| `ladder verify <名称>` | 复查远端服务 + 从本机对 REALITY 做真实 TLS 握手 |
| `ladder qr <名称>` | 在终端打印二维码，同时写出 `qr-reality.png` / `qr-hy2.png` |
| `ladder export <名称> [-out 目录] [-print]` | 重新导出客户端配置 |
| `ladder share <名称> [-only all\|app\|general] [-proto ...] [-json]` | 导出本软件专用链接（`vpsladder://`）与通用链接（链接含节点凭据，切勿发公开群） |
| `ladder shares <节点> list\|new\|pause\|resume\|update\|rm\|usage` | 受控分享管理：独立凭据与端口（`20000–20099`）、配额/有效期、即时暂停与吊销 |
| `ladder rotate <名称>` | 轮换主节点凭据（作废旧版主凭据分享链接，完整保留受控分享） |
| `ladder attach -host <IP> [-secret ~/.ssh/id_ed25519]` | **只读**挂接已有受管节点到本机，实现多设备同权管理（`-refresh <名称>` 同步远端变更；密码可通过 `VPSLADDER_SECRET` 传入） |
| `ladder detach <名称>` | 断开挂接（仅删本机档案，绝不连接或修改远端 VPS） |
| `ladder import [-name 名称] [-yes] <链接\|文件\|->` | 从分享链接纯本地导入节点（不连接、不修改远端 VPS） |
| `ladder uninstall <名称> [-purge] [-local]` | 卸载远端服务与分享守护（独立布局仅删自身组件；旧版仅检测到 `original.*` 原件时自动还原，历史时间戳备份仅提示手工核对且 `--purge` 保守保留备份与原目录） |

密码不想出现在命令历史里，就放在环境变量：

```powershell
$env:VPSLADDER_SECRET = '你的root密码'
.\ladder.exe setup -host 203.0.113.10 -name rn-1 -port 22
```

**端口是算出来的，不是写死的**：部署前会读远端监听表，443 被占就退到 8443，再被占就继续退；自己上次部署占用的端口（记录在 `/etc/vpsladder/state.json`）会被识别并原样复用，所以重跑不会把节点挪走。机器上已有 xray / hysteria / nginx 时，新节点会自动避开它们的端口，两者并存。

### setup 参数

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `-host` | — | VPS 地址（IP 或域名） |
| `-name` | 同 host | 节点名，决定本地档案目录名和客户端显示名 |
| `-secret` | — | 密码 / 私钥路径 / 私钥内容，自动识别 |
| `-port` | 22 | SSH 端口 |
| `-user` | root | SSH 用户（仅支持 `root` / `uid=0`） |
| `-key-file` | — | 显式指定私钥文件 |
| `-passphrase` | — | 加密私钥的口令 |
| `-proto` | `reality,hy2` | 可用 `reality` / `hy2` / `all` |
| `-sni` | 自动实测 | REALITY 伪装域名；不指定时在 VPS 上实测候选目标 |
| `-reality-port` | 443 | 被占用时自动回退 8443 → 2053 → 2083 → 2087 → 2096 → 9443 → 4443 |
| `-hy2-port` | 443 | UDP，同样会回退 |
| `-no-bbr` | 关 | 不写 BBR sysctl |
| `-dry-run` | 关 | 只渲染，不连服务器 |
| `-insecure-hostkey` | 关 | 跳过主机指纹校验（重装系统后临时用） |
| `-home` | `%LOCALAPPDATA%\vpsladder` | 本地档案根目录 |
| `-yes` | 关 | 远端已有配置时不询问，直接备份后覆盖 |

## 当客户端用（本地代理）

右栏「本地代理」卡片可以直接把节点跑起来，不需要再装 Clash：

- **启动 / 停止**：拉起内嵌的 sing-box 内核（首次启动自动解压内核、离线分流规则集与官方签名版 `wintun.dll` 到 `%LOCALAPPDATA%\vpsladder\core\`）
- **实时速率**：下行 / 上行，1 秒一采样，下面那条是最近 90 秒的曲线
- **节点切换**：Hysteria2 ↔ VLESS-REALITY，运行中随时切，不用重启
- **智能分流 / 全局代理**：默认开启「智能分流」（离线 `geosite-cn.srs` + `geoip-cn.srs`，国内网站与局域网直连、海外走代理，DNS 自动分流），也可一键切回「全局代理」
- **系统代理**：一键写 WinINET（`127.0.0.1:2080` + 内网绕过），关闭时恢复；不勾就只提供本地端口，由你手动指定
- **TUN 模式**：开启虚拟网卡（内嵌 WireGuard 官方签名版 `wintun.dll`）接管游戏、终端与全部桌面软件流量；未提权时点击会引导通过系统 UAC 一键以管理员身份重启
- **测延迟**：对当前节点做一次 5 秒超时的 HTTP 探测

本地混合代理监听 `127.0.0.1:2080`（HTTP + SOCKS5 同一个口），clash_api 在 `9090`。

关窗口时内核会一起停掉（`OnShutdown`）；如果窗口被强制结束留下孤儿进程，下次启动会按 `core/core.pid` 清理。
## 托盘常驻

关闭窗口不会退出程序，而是收进任务栏托盘：

![托盘](docs/screenshot-tray.png)

托盘菜单：

| 项 | 行为 |
| --- | --- |
| 显示窗口 | 把主界面叫回来 |
| 流量状态（只读） | 每秒刷新 `↓ x MB/s ↑ y MB/s` |
| 启动 / 停止代理 | 直接控制本地内核 |
| 系统代理（勾选） | 一键接管/释放 WinINET |
| 开机自启（勾选） | 写 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`，登录后带 `--minimized` 直接躺托盘 |
| 退出 | 停内核、退出进程 |

鼠标悬停托盘图标会显示当前速率和线路名。

> Windows 11 默认把新图标放进折叠区（`⌄`）。需要常驻时在「设置 → 任务栏 → 其他系统托盘图标」里把它打开；程序本身不修改这个注册表项。
## 怎么确认它在工作

桌面版右栏有个常驻的「本机代理状态」面板，启动即自检、也可点「刷新」：

它检查 7890 / 2080 / 10811 / 1080 / 8889 五个常见本地端口，每个给出四列：

| 列 | 含义 |
| --- | --- |
| 出口 IP | 经过这个端口出去的网站看到的地址 |
| 位置 | Cloudflare 边缘机房（US/LAX） |
| Google | 访问 `google.com/generate_204` 的状态码，204 = 能翻 |
| 结论 | 出口 IP 匹配当前运行（或基准）节点且 Google 204 → 「本节点」；命中其它已保存节点 → 「节点:<名称>」；若为本机活跃监听端口（如 NAT/IPv6 出口不同）且 Google 204 → 「可出网」 |

三个判定缺一不可：**端口在听**（客户端活着）、**出口 IP 对**（流量确实走 VPS）、**Google 204**（真的能翻）。
同一台 VPS 上的旧客户端会显示相同出口，要区分新旧就看端口号。

## 扫码导入

桌面版点节点上的「二维码」，或命令行：

```powershell
.\ladder.exe qr my-vps
```

终端会直接画出二维码（手机对着屏幕扫），同时把 512×512 的 PNG 写到产物目录，`mihomo.yaml` 里也有同样的两条。

二维码由 `ladder qr <节点>` 生成，产物在节点目录下的 `qr-*.png`（截图已移除以避免泄露真实凭据）。

REALITY 的链接参数较多（uuid / pbk / sid / sni / fp），二维码密度高但仍是标准 QR，微信、相机、Shadowrocket、v2rayNG 都能直接识别。
## 它到底做了什么

```
四个字段
   │
   ├─ sshx    连上去（密码/私钥自动识别 · 主机指纹首次信任）
   ├─ probe   探测系统、架构、公网 IP、NAT、443 占用
   ├─ plan    端口冲突回退 · 实测 REALITY 伪装目标 · crypto/rand 生成凭据
   ├─ apply   装依赖 → 装 sing-box（远端失败则本机下载再上传）→ 写配置
   │          → sing-box check → 备份 → 原子替换 → 起服务 → 放行端口 → 开 BBR
   └─ report  vless:// · hysteria2:// · mihomo.yaml · sing-box-client.json
```

远端留下的东西（默认独立共存布局，全部可逆，不触碰远端原有 `sing-box` 与 APT 源）：

```
/etc/vpsladder/config.json                       # 服务端配置（0640，root:sing-box）
/etc/systemd/system/vpsladder-sing-box.service   # 独立低权 systemd 服务
/usr/local/bin/vpsladder-sing-box                # 独立 sing-box 内核（经 SHA-256 校验）
/etc/vpsladder/cert/server.{crt,key}             # Hysteria2 自签证书（私钥 0640）
/etc/vpsladder/backup/                           # 每次覆盖前的备份（0700）
/etc/vpsladder/state.json                        # 部署状态记录（0600）
/etc/vpsladder/shares.json                       # 受控分享元数据（创建分享后生成，0600）
/etc/vpsladder/share-limits.tsv                  # 受控分享配额与到期规则（0600）
/etc/vpsladder/share-usage.tsv                   # 受控分享累计用量持久化（0600）
/usr/local/libexec/vpsladder/share-guard.sh      # 按需启用的受控分享守护脚本
/etc/systemd/system/vpsladder-share-guard.{service,timer}  # 开机优先恢复封禁 + 定时计数
/etc/sysctl.d/99-vpsladder-bbr.conf              # 可选（仅显式开启 BBR 时写入）
```

> 兼容说明：v1.4.1 之前部署的旧节点沿用 `/etc/sing-box/config.json` 与 `sing-box.service`（`legacy` 布局），可继续管理与安全卸载。

本机产物：

```
%LOCALAPPDATA%\vpsladder\
  known_hosts.json                  # 主机指纹（TOFU）
  profiles\<名称>\
    profile.json                    # 连接参数 + 节点参数 + 产物路径
    links.txt                       # vless:// 和 hysteria2://
    mihomo.yaml                     # Clash Verge / Mihomo 直接导入
    sing-box-client.json            # sing-box 客户端（本地 127.0.0.1:2080 混合端口）
```

## 它和现成脚本有什么不同

| 维度 | Shell 一键脚本 | Web 面板（如 3x-ui / s-ui） | **vpsladder** |
| --- | --- | --- | --- |
| 运行位置与交互 | 需 SSH 登录服务器敲菜单 | 需在 VPS 常驻 Web 面板并暴露/反代管理端口 | **Windows 本机桌面端 / CLI 编排**，4 个字段零登录，远端零常驻面板 |
| 客户端集成 | 仅出链接，需另装第三方客户端 | 仅出链接/订阅，需另装第三方客户端 | **内置 sing-box 本地代理、系统代理、TUN 与无代理全节点测速**；朋友 3 步导入即用 |
| 多人分享控制 | 多为共享同一主凭据，难单独吊销 | 依赖面板常驻进程与数据库 | **独立凭据 + 独立端口（`20000–20099`）**、`nftables/iptables` 配额/到期与即时防火墙暂停，不重启主节点 |
| 幂等与防破坏 | 多数重跑直接覆盖 | 面板升级或误改可能影响全节点 | 先 `sing-box check` 再备份、原子替换，失败自动回滚；独立 `/etc/vpsladder` 共存不碰现有服务 |
| 凭据与主机安全 | 部分脚本固定 seed 或跳过主机校验 | 需额外保护面板口令与 Web 攻击面 | `crypto/rand` 随机凭据 + **SSH TOFU 主机指纹校验** + 本机 **Windows DPAPI** 加密 |
| 端口与目标探测 | 端口冲突常需手动调整 | 需手动规划端口与 SNI | 自动探测 443 占用并回退；在 VPS 侧实测 TLS 1.3 + HTTP/2 可达后再选 REALITY 目标 |
| 供应链透明 | 多数 `curl \| bash` 在线拉取 | 二进制与依赖来源分散 | MIT 开源、GitHub Actions 干净构建、**SHA-256 + SBOM + GitHub Artifact Attestations（SLSA Build Level 2）**、零遥测 |

实现思路参考了 [`FengZi1221/proxy-installer`](https://github.com/FengZi1221/proxy-installer)（MIT）的远程部署流程、[`XTLS/Xray-install`](https://github.com/XTLS/Xray-install) 的二进制安装方式，以及 [`0verme/ssh-proxy-node-deployer`](https://github.com/0verme/ssh-proxy-node-deployer) 的验收口径（REALITY 目标必须在服务端实测）。代码为本项目独立实现。

## 安全与保密设计

详细威胁模型、边界说明与安全漏洞上报指引见 [`SECURITY.md`](SECURITY.md) 与 [`docs/SECURITY.md`](docs/SECURITY.md)，核心保护如下：

- **本地敏感凭据静态加密、NTFS 权限收紧与原子落盘**：Windows 下 `profile.json` 中的 SSH 密码、内联私钥、私钥口令，以及 REALITY 服务端私钥与 Hysteria2 主密码（v1.6.0+）均通过系统 DPAPI（当前用户作用域）加密存储（`dpapi:v1:` 前缀），跨用户或跨机器无法解密；默认目录与自定义 `-home` 首次创建及目录迁移均自动收紧 Windows NTFS DACL 为当前用户 / `SYSTEM` / `Administrators`，并采用临时文件 + `Sync` + 原子替换写盘防止意外断电损毁档案（向后兼容旧版明文；**升级至 v1.6.0+ 后请勿与旧版程序（如 v1.5.x）混用同一数据目录或降级运行**，程序也会对损坏/残余 DPAPI 密文主动拦截报错）。
- **Windows DLL 侧加载与绝对路径加固（v1.6.9）**：全部 Windows 系统 DLL 调用统一经 `golang.org/x/sys/windows.NewLazySystemDLL`（仅从 `System32` 加载，杜绝 CWE-427 侧加载劫持）；打开目录通过 `SystemRoot\explorer.exe` 绝对路径调用；本机 `core.log` 与 `events.jsonl` 启用 5 MiB 自动轮转（保留 1 份 `.1` 旧档）。
- **本地控制 API 鉴权**：每次启动内嵌 sing-box 内核时动态生成 24 位随机 `clash_api` Secret，所有本地控制请求强制携带 `Authorization: Bearer` 令牌，防止本机网页或未授权进程读取连接域名或篡改节点。
- **主机指纹校验（TOFU）与防漂移**：SSH 首次连接记录主机公钥指纹至 `known_hosts.json`，后续指纹变更立即中止；多设备协作时写操作与重部署自动比对远端主配置，漂移立即中止并引导只读「刷新挂接」。
- **服务端最小权限、临时目录隔离与 SSRF 阻断**：服务端以无登录低权用户 `sing-box` 运行并启用 systemd 沙盒；远端脚本全程使用 `umask 077` 私有 `mktemp -d` 临时目录并 `trap` 清理（无 `/tmp` 固定名日志残留），时间戳备份自动仅留最近 5 份（`original.*` 永久保留）；路由层强制 `action: "resolve"` 先解析域名再拦截 `ip_is_private` 与 `100.64.0.0/10`（封堵内网与云元数据 `169.254.169.254` SSRF）；Hysteria2 强制 SPKI/DER 证书固定与本地静态 404 伪装（零外网回源）。
- **导出包隔离敏感凭据与供应链溯源**：配置导出 zip 仅打包客户端产物（`links.txt` / `mihomo.yaml` / `sing-box-client.json` / 二维码），强制排除含 SSH 凭据与服务端私钥的 `profile.json`；正式发布归档附带含内嵌资产哈希的 `SBOM.txt`、`docs/PROVENANCE.md` 与 `SHA256SUMS.txt`（已从内嵌 `sing-box` 包剔除运行期未使用的 `libcronet.dll`）。
- **零遥测与可逆清理**：`vpsladder` 自身不收集、不上传任何用户数据，不含遥测；所有远端改动均可经 `uninstall --purge` 清理。

### 参考标准与自查边界

本项目的安全设计与工程自检参考了以下公开标准（仅作工程对标，不代表通过任何第三方机构认证）：

- [OWASP ASVS 5.0.0](https://asvs.owasp.org/)（2025-05-30）与 [OWASP Top 10:2025](https://top10.owasp.org/2025/)
- [OWASP Top 10 Privacy Risks v2.0](https://owasp.org/projects/top-10-privacy-risks)
- [NIST SP 800-218 SSDF v1.1](https://csrc.nist.gov/pubs/sp/800/218/final)（含 v1.2 草案）与 [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final)
- [CIS Debian Linux 12 Benchmark v2.0.0](https://www.cisecurity.org/benchmark/debian_linux)
- [SLSA v1.2](https://slsa.dev/spec/v1.2/)、[OpenSSF Scorecard](https://github.com/ossf/scorecard) 与 NTIA SBOM 规范

### 外部网络访问端点说明（隐私透明）

`vpsladder` 自身不含任何遥测、统计或向开发者回传数据的行为；下列外部请求均为功能性网络通信：

| 场景 | 访问端点 | 触发时机与目的 |
|---|---|---|
| 本地代理内置 DNS | `https://1.1.1.1`（Cloudflare DoH，经代理）、`223.5.5.5:53`（阿里公共 DNS，智能分流国内域名直连） | 运行本地代理期间自动解析域名 |
| 连通性与出口自检 | `www.cloudflare.com/cdn-cgi/trace`、`www.google.com/generate_204`、`cp.cloudflare.com/generate_204`、`connect.rom.miui.com/generate_204`、`www.baidu.com` | 界面自检、测延迟、开启 TUN 模式后的最多 2 轮（约 12 秒）双路连通性守护 |
| 部署期公网 IP 探测（VPS 侧） | `api.ipify.org`、`ifconfig.me/ip`、`ip.sb`、`api64.ipify.org` | 部署或只读体检时在 VPS 上探测公网 IPv4/IPv6 与 NAT |
| 部署期 REALITY 目标实测（VPS 侧） | `gateway.icloud.com`、`www.apple.com`、`www.microsoft.com`、`www.cloudflare.com`、`www.lovelive-anime.jp`、`dl.google.com` | 未手动指定 SNI 时在 VPS 上探测可用的 TLS 1.3 + HTTP/2 伪装目标 |
| 部署期内核与依赖安装 | `https://github.com/SagerNet/sing-box/releases/download/v1.14.9/...`（强制核对 `internal/apply/apply.go` 内置官方 SHA-256）、VPS 系统自带包管理器镜像源 | 远端缺少 `sing-box` 或基础工具时按需下载安装 |
| 运行时组件按需安装 | Microsoft 官方 WebView2 引导程序 / 下载服务 | Windows 缺少 Edge WebView2 Runtime 时触发，适用 Microsoft 许可与隐私声明 |

> **日志隐私与轮转提示**：本机 `core/core.log`（内置内核默认 `warn` 级别，出错或 DNS 异常时可能含目标域名）与 `logs/events.jsonl`（不含密码、私钥、UUID 或链接）仅保存在本机数据目录，并在超过 **5 MiB** 时自动轮转为 `.1` 旧档（最多保留 1 份旧档）；导出的外部客户端配置（`mihomo.yaml` / `sing-box-client.json`）默认 `info` 级别，请按需清理与妥善保管。

### 部署后 VPS 加固建议（CIS 宿主项）

`vpsladder` 仅负责代理服务本身与隔离配置，不改动宿主机通用系统策略。完成部署后建议按 CIS Debian Linux 12 Benchmark 对 VPS 宿主机执行以下基础加固：

1. **SSH 访问收紧**：优先启用 SSH 公钥认证，逐步禁用 `PasswordAuthentication` 与密码形式 `root` 登录（在确认公钥可正常登录且本机档案已切换为私钥后再关闭）；建议在云厂商安全组限制 SSH（`22` 端口）的来源 IP 范围。
2. **防火墙最小放行**：保持云安全组 / 主机防火墙默认入站拒绝策略，仅放行 SSH、主节点端口（如 `443` 或回退端口）以及受控分享实际使用的端口区间（默认 `20000–20099` TCP/UDP）。
3. **系统安全更新**：开启 `unattended-upgrades`（Debian/Ubuntu）或 `dnf-automatic`（RHEL/Rocky/Alma）定期获取内核与基础库安全补丁。
4. **审计与日志留存**：按需启用 `auditd` 与 `systemd-journald` 磁盘配额限制，关注 `/var/log/auth.log`（或 `journalctl -u ssh`）异常爆破记录。

## 验证与排障

桌面版点节点上的「验证」，或命令行 `ladder verify <名称>`。它会做两件事：

1. 远端：`systemctl is-active`、`sing-box check`、`ss` 端口监听逐条核对；
2. 本机：对 REALITY 端口发起一次 **TLS1.3 握手**（SNI 用伪装域名）。REALITY 正常时，客户端看到的是透传的真实站点证书链，握手通过即代表节点真的能用。

| 提示 | 原因 |
| --- | --- |
| `认证失败：... 拒绝了当前密码/私钥` | 密码错，或私钥没进 `authorized_keys` |
| `连接被拒绝` / `连接超时` | 端口不对 / 机器没开机 / 本机出站被限 |
| `主机指纹与上次不同，已中止` | 重装过系统：删掉 `known_hosts.json` 里对应条目，再用「跳过主机指纹校验」复核 |
| `远端没有 systemd` | 极简容器或 Alpine，本工具依赖 systemd |
| `远端当前用户不是 root` | 仅支持 `root`（`uid=0`），工具不执行 `sudo` 提权，请改用 `root` 账号登录 |
| `配置未通过 sing-box check` | 配置没被覆盖，旧配置仍在跑，看日志里打印的 check 输出 |

## 常见问题 (FAQ)

- **需要域名或 SSL 证书吗？**
  不需要。VLESS-REALITY 直接复用在 VPS 上实测通过的真实 TLS 1.3 目标站点；Hysteria2 使用自动生成的自签证书并强制启用 **SPKI / DER 证书固定（Certificate Pinning）**，无需购买域名或续签证书。
- **会覆盖服务器上已有的 `sing-box`、`nginx` 或 `xray` 吗？**
  不会。默认采用独立隔离布局（`/etc/vpsladder/config.json`、`vpsladder-sing-box.service`、`/usr/local/bin/vpsladder-sing-box`），部署前会检测监听端口并自动避开已占用的 `443` 等端口，不修改系统 APT 源或其他服务。
- **支持哪些 VPS 系统与本机环境？**
  本机需要 Windows 10/11 x64（含 WebView2 Runtime）；远端 VPS 需要带 `systemd` 的 Linux（Debian / Ubuntu / CentOS / Rocky / Alma / Arch / openSUSE 等，支持 `amd64`、`arm64` 等架构）。不支持 Alpine、OpenWrt 或无 systemd 的容器。
- **本机保存的 SSH 密码和私钥安全吗？**
  Windows 下 `profile.json` 中的 SSH 密码、私钥内容、私钥口令以及服务端 REALITY 私钥和 Hysteria2 口令均通过系统 **DPAPI**（当前用户作用域）加密存储，且数据目录自动收紧 NTFS ACL 为当前用户 / `SYSTEM` / `Administrators`；配置导出 zip 强制排除 `profile.json`。详见 [docs/SECURITY.md](docs/SECURITY.md)。
- **怎么给朋友分享节点而不泄露自己的主凭据？**
  在自建节点的「分享管理」或命令行 `ladder shares <节点> new` 中为每位朋友创建**独立凭据与独立端口**的受控分享，可设置流量配额与有效期，随时通过防火墙即时暂停或彻底吊销，且不会中断主节点连接。朋友只需解压官方发行包，3 步导入链接即可使用。
- **换一台电脑怎么接管已部署的 VPS？**
  无需重新部署。在新电脑的「新建节点 → 挂接已有节点」或运行 `ladder attach -host <IP> -secret <密钥>` 即可只读同步远端受管配置；多设备发生配置变更时写操作会自动防漂移拦截并提示一键「刷新挂接」。
- **为什么双击 `vpsladder-gui.exe` 时 Windows SmartScreen 会弹出未知发布者提示？**
  当前开源发行版尚未购置商业 Authenticode 代码签名证书，这是 Windows 对未签名开源程序的默认拦截。请先从 [GitHub Releases](https://github.com/Dr-logos/vpsladder/releases/latest) 下载，按上方命令核对 `SHA256SUMS.txt` 与 GitHub Artifact Attestations（SLSA Build Level 2）无误后再放行。
- **不启动本地代理也能测所有节点延迟吗？**
  可以。点击左侧节点栏顶部 `⏱` 按钮（或右侧「测延迟」）会拉起一次性无入站临时测速内核，并发测量全部节点的 `Hysteria2` 与 `VLESS-REALITY` 延迟后立即清理退出，绝不触碰正式代理、系统代理或 TUN 状态。
- **如何彻底卸载？**
  在桌面版节点菜单点「卸载」或命令行执行 `ladder uninstall <名称> -purge`，可清理远端服务、配置、定时守护与本地档案；若仅需移除挂接机的本地档案，使用「断开挂接（`ladder detach`）」即可，绝不触碰远端服务器。
- **有订阅服务器或跨平台桌面端吗？**
  本项目定位为轻量、零常驻面板的个人自建工具，不包含订阅服务器；桌面端当前支持 Windows 10/11 x64，同时导出标准 `vless://`、`hysteria2://`、`mihomo.yaml`、`sing-box-client.json` 与二维码，可在任意平台的兼容客户端直接使用。

## 已知限制

- 只支持 **systemd** 的 Linux（Debian/Ubuntu/CentOS/Rocky/Alma/Arch/openSUSE），不支持 Alpine/OpenWrt/容器内无 init。
- Hysteria2 采用自签证书 + **SPKI SHA-256 / DER SHA-256 证书固定（Certificate Pinning）**，新部署与受控分享默认关闭 `insecure` / `skip-cert-verify`；仅 v1.3.0 前部署且尚未点击「验证」的旧档案暂走兼容模式（点一次「验证」即自动升级为严格固定）。自 `v1.6.14` 起，含 Hysteria2 的 `vpsladder://` 专用分享链接强制要求携带 SPKI `pin`，不含 `pin` 的极旧链接将被拒绝导入，请先在源节点点击一次「验证」刷新指纹后重新导出。如需浏览器直接信任的公共 CA 证书则需自有域名。
- 没有订阅服务器：产物是本机文件 + 分享链接（或通过「受控分享管理」向朋友下发独立凭据链接）。
- 桌面版暂不支持取消进行中的部署（连接阶段有 20s 超时兜底）。

## 开发与发布流程

```
VERSION            版本号唯一来源（改这里）
CHANGELOG.md       每个版本记录改了什么
build.ps1          读 VERSION → ldflags 注入 → 出 CLI + GUI
```

**日常改动**

```powershell
# 1. 改代码
# 2. 跑测试
go vet ./... ; go test ./...
# 3. 本地构建验证
.\build.ps1
# 4. 提交（约定式前缀）
git add -A
git commit -m "feat: 节点卡显示实时延迟"
```

**发版**（务必**先提交确保工作树干净再构建**，否则二进制 buildinfo 中会带 `vcs.modified=true`）：

```powershell
# 1. 更新 VERSION、desktop/wails.json 与 CHANGELOG.md
# 2. 全量跑门禁校验（根 + desktop 的 go vet / go test、5 份远端脚本 sh -n、前端 JS 语法）
go vet ./... ; go test -count=1 ./...
Push-Location desktop; go vet ./... ; go test -count=1 ./...; Pop-Location
# 3. 先提交并打附注标签，确认 git status --short 为空
git add -A
git commit -m "chore(release): release v1.6.12"
git tag -a v1.6.12 -m "v1.6.12: ..."
# 4. 在干净工作树上构建并打包发布归档（含 SBOM.txt、docs/PROVENANCE.md 与 SHA256SUMS.txt；推送 v* 标签时 .github/workflows/release.yml 也会在 GitHub Actions 自动构建、发布并签发 GitHub Artifact Attestations / SLSA Build Level 2 构建溯源证明）
.\build.ps1 -Package
# 5. 校验版本号、VCS 戳（vcs.modified=false）与压缩包 SHA-256
.\ladder.exe version
go version -m .\ladder.exe
Get-Content .\dist\SHA256SUMS.txt
```

**约定**

- `ladder.exe` / `vpsladder-gui.exe` 是构建产物，不入库；仓库里只有源码与内核包
- 裸 `go build` 得到的版本号是 `0.0.0-dev`，只有走 `build.ps1` 才是正式版本
- 内核包 `internal/core/assets/sing-box-windows-amd64.zip`（27.2 MB，已剔除未使用的 `libcronet.dll`）入库以保证可复现；
  将来若推 GitHub 且嫌大，再迁 Git LFS；公开发布仅推送脱敏后的发布仓，切勿直接推送含个人提交邮箱的开发仓
- 当前正式发行包中的 Windows 可执行文件尚未进行 Authenticode 代码签名，分发与下载时请通过 `SHA256SUMS.txt` 与 `SBOM.txt` 核验完整性
## 开发

需要 **Go 1.27.5+**（与 `go.mod` / `desktop/go.mod` 一致）与 Wails CLI v2：

```powershell
.\build.ps1                 # 同时构建 ladder.exe 与 vpsladder-gui.exe
.\build.ps1 -SkipGui        # 只构建 CLI

go test ./...               # 单元测试
```

真实 sshd 联调（可选）：

```powershell
$env:VPSLADDER_E2E_HOST='127.0.0.1'; $env:VPSLADDER_E2E_PORT='2222'
$env:VPSLADDER_E2E_USER='ubuntu'; $env:VPSLADDER_E2E_KEY='C:\path\id_ed25519'
go test ./internal/sshx -run TestTransportE2E -v
```

目录：

```
main.go                     CLI 入口
internal/model              数据类型
internal/service            编排层（CLI 与 GUI 共用）
internal/sshx               SSH 连接 / 指纹库 / 流式执行 / 上传
internal/probe              远端探测 + REALITY 目标实测
internal/plan               端口规划
internal/creds              crypto/rand 凭据
internal/apply              服务端配置渲染 + 部署/卸载脚本
internal/report             客户端产物（URI / mihomo / sing-box）
internal/verify             远端复查 + REALITY 握手
internal/store              本地档案
internal/cli                命令行与向导
desktop/                    Wails 桌面端（main.go / app.go / frontend/dist）
```

桌面端不依赖 npm：`frontend/dist` 是手写 HTML/CSS/JS，`wails build` 直接把它嵌进 exe。

## 给 AI / 自动化用的接口

除了给人用的命令，ladder.exe 还提供机器可读（JSON）的只读接口和结构化事件日志：

```powershell
ladder.exe ai status        # 状态快照
ladder.exe ai check         # 健康检查（退出码 0=通过 1=警告 2=失败）
ladder.exe ai logs -n 100   # 最近内核日志 + 事件日志
```

- 输出不包含任何密码、密钥、UUID 或 clash_api secret；
- 事件日志位于 <数据目录>\logs\events.jsonl，记录部署、验证、代理启停、TUN 切换 / 回滚等事件；
- 详见 [docs/AI.md](docs/AI.md)。

## 引用与感谢

本项目本身以 **MIT License** 发布；完整的第三方版权、许可证全文、资产校验和与合规说明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)、`internal/core/assets/PROVENANCE.md`（发行包内位于 `docs/PROVENANCE.md`）与 `LICENSES/`。特别感谢以下开源项目、上游社区与标准组织：

### 核心内嵌与运行期组件
- **[sing-box](https://github.com/SagerNet/sing-box)**（SagerNet / nekohasekai，GPL-3.0-or-later，附 GPLv3 第 7 条附加条款）— 代理内核。本项目仅由 `vpsladder-gui.exe` 内嵌原样未修改的官方 Windows v1.14.9 `sing-box.exe` 与 `LICENSE`（已剔除运行期未使用的 `libcronet.dll`）并以独立子进程调用，对应源码：<https://github.com/SagerNet/sing-box/tree/v1.14.9>。
- **[sing-geosite](https://github.com/SagerNet/sing-geosite) / [sing-geoip](https://github.com/SagerNet/sing-geoip)**（SagerNet，GPL-3.0-or-later）— 离线国内外分流规则集。上游数据源包括 **[v2fly/domain-list-community](https://github.com/v2fly/domain-list-community)**（MIT License，`Copyright (c) 2018-2019 V2Ray`）以及 **MaxMind GeoLite2**（受 MaxMind GeoLite2 EULA 及署名条款约束：This product includes GeoLite2 Data created by MaxMind, available from <https://www.maxmind.com>.）。
- **[Wintun](https://www.wintun.net/)**（WireGuard LLC / Jason A. Donenfeld，Wintun Prebuilt Binaries License）— Windows 虚拟网卡驱动，原样官方签名 DLL，仅由 `sing-box` 通过官方 Permitted API 调用。
- **[Wails v2](https://github.com/wailsapp/wails)**（Lea Anthony & contributors，MIT）— Go 桌面应用框架。
- **Microsoft Edge WebView2 Runtime**（Microsoft 专有，免费使用）— 本项目不随包分发运行时；若系统缺失则引导通过 Microsoft 官方安装程序下载安装，其组件行为适用 Microsoft 许可与隐私声明，不属于 `vpsladder` 自身遥测。
- **[fyne.io/systray](https://github.com/fyne-io/systray)**（Fyne 社区，fork 自 `getlantern/systray`，Apache-2.0）— 系统托盘支持。
- **[go-qrcode](https://github.com/skip2/go-qrcode)**（Tom Harwood，MIT）— 节点二维码生成。
- **Go 工具链与 `golang.org/x/*`**（The Go Authors，BSD-3-Clause，含 Additional IP Rights Grant / Patents）— SSH、系统调用、网络与终端基础库。其余实际链接的 Go 第三方模块（与 `SBOM.txt` 实测 23 个外部模块逐一对应）完整版权清单见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

### 设计思路参考与行业标准
- 远程部署流程、二进制安装思路与 REALITY 服务端实测验收口径分别参考了 [`FengZi1221/proxy-installer`](https://github.com/FengZi1221/proxy-installer)（MIT）、[`XTLS/Xray-install`](https://github.com/XTLS/Xray-install)（GPL-3.0，仅参考安装思路，未复用源码）与 [`0verme/ssh-proxy-node-deployer`](https://github.com/0verme/ssh-proxy-node-deployer)（MIT）；本项目代码全部独立实现。
- 安全与隐私验收基线参考了 **OWASP**、**NIST**、**CIS**、**SLSA** 与 **OpenSSF** 等社区维护的公开标准文档。

感谢所有为 Go 生态、网络工具与开源社区作出贡献的开发者。

## 免责声明

本项目仅供学习、研究与个人自用，请在**你自己拥有或已获得授权管理**的服务器上使用。

- 软件按“原样（AS IS）”提供，不附带任何明示或暗示的担保；作者不对使用本软件造成的任何直接或间接损失负责。
- 使用者应自行遵守所在司法辖区适用的法律法规与网络服务条款，因使用本软件产生的后果由使用者自行承担。
- 本项目不提供任何代理服务、订阅或服务器；`vpsladder` 自身不收集、不上传任何用户数据，不含遥测（第三方运行环境与功能性网络端点说明见上文及 [docs/SECURITY.md](docs/SECURITY.md)）。

完整声明见 [DISCLAIMER.md](DISCLAIMER.md)。

---

如果 `vpsladder` 帮你节省了部署与维护时间，欢迎给项目点个 **Star**；遇到问题、适配建议或功能反馈，欢迎直接在 [GitHub Issues](https://github.com/Dr-logos/vpsladder/issues) 中提交（提交前请务必移除真实服务器 IP、SSH 凭据与分享链接）。

## 许可

MIT。
