# 安全与保密说明（SECURITY）

本文档说明 `vpsladder`（`v1.6.12` 正式发布版）在凭据保护、通信隔离、服务端最小权限、受控分享隔离、多端协作防护、供应链溯源及已知安全边界方面的设计。安全漏洞上报指引见仓库根目录 [`SECURITY.md`](../SECURITY.md)。

---

## 一、核心安全与保密机制

### 1. 本地凭据静态加密、NTFS 权限收紧与原子写盘（Windows DPAPI）
- 节点档案（`%LOCALAPPDATA%\vpsladder\profiles\<name>\profile.json`）中的全部高敏字段：
  - SSH 凭据：`connection.password`、`connection.key_inline`、`connection.passphrase`
  - 服务端代理密钥（`v1.6.0+`）：`plan.reality.private_key`、`plan.hy2.password`
  在落盘前统一经 Windows `CryptProtectData`（当前用户作用域、`CRYPTPROTECT_UI_FORBIDDEN`）加密，以 `dpapi:v1:<base64>` 形式存储。
- **自动收紧 Windows NTFS DACL**：无论默认数据目录、自定义 `-home` 目录首次创建，还是桌面端迁移数据目录，均自动调用 `store.RestrictDirToOwner` 将目录 DACL 设为受保护显式权限 `D:P(A;OICI;FA;;;当前用户)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`，阻止同机其他非管理员账户读取档案与日志。
- 密文严格绑定当前 Windows 用户账户与本机密钥体系：即使 `profile.json` 被拷贝到其他机器或其他 Windows 账户，也无法解密出 SSH 密码、私钥或主代理密钥；跨机器迁移列表时保留非敏元信息并无条件清空全部 5 个敏感字段，加载单档案明确报错。
- `profile.json` 与 `location.txt` 均通过同目录临时文件 + `0600` 权限 + `Sync` + 原子重命名写入，防范断电或进程异常中止导致的档案截断损毁。
- **升级与混用防护**：向后兼容透明读取旧版明文档案并在下次保存时升级为密文；**但 `v1.6.0+` 保存后的档案不可与旧版程序（如 `v1.5.x`）混用同一数据目录或降级运行**。`store.Load` 已加入防御性校验，若检测到损坏或残余 `dpapi:v1:` 密文块会立即明确报错，避免把密文当作代理口令发送。
- 非 Windows 平台（CLI）依赖目录 `0700` 与文件 `0600` 权限保护，并对跨平台 Windows DPAPI 密文按 16 字节块头精确识别拦截。

### 2. 本地代理控制面（`clash_api`）强制鉴权
- 每次启动本地 `sing-box` 内核时，通过 `crypto/rand` 生成一次性 24 位随机 `secret`，写入 `client.json`（`0600`）的 `experimental.clash_api.secret`。
- `internal/clash` 所有控制与监控请求（`/traffic`、`/connections`、`/proxies/...`）均强制携带 `Authorization: Bearer <secret>` 请求头，已移除历史无鉴权构造器并在客户端侧拒绝空 `secret` 请求，防止本机恶意网页（DNS Rebinding 等）或未授权本地进程窃取活动连接域名或篡改代理出站。
- 代理入站与控制面仅监听回环地址 `127.0.0.1`，不向局域网暴露。
- **使用说明**：控制面不支持也不建议接入外部第三方 Web 面板，请直接使用内置桌面界面控制。

### 3. 远端 SSH 连接、主机指纹（TOFU）、临时目录隔离与服务端最小权限
- 使用 `golang.org/x/crypto/ssh` 直连目标 VPS，首次连接将主机 SHA256 公钥指纹记录至 `known_hosts.json` 并提示；后续指纹变更立即中止（仅用户显式跳过时放行）。
- 所有服务端凭据（VLESS UUIDv4、X25519 密钥对、ShortID、Hysteria2 24 位无偏口令、受控分享独立凭据）均使用密码学安全随机源 `crypto/rand` 生成，不从固定种子派生。
- **远端私有临时目录与历史备份保留上限**：
  - `bootstrap.sh`、`apply.sh` 与 `SyncServerConfig` 全部使用 `umask 077 && mktemp -d /tmp/vpsladder-*.XXXXXX` 创建私有临时目录并注册 `trap 'rm -rf ...' EXIT`，消除共享 `/tmp` 固定名日志导致的符号链接风险（CWE-377）与残余日志；
  - 远端备份目录 `/etc/vpsladder/backup/`（`0700`）中的时间戳备份（含历史配置）在每次部署与分享同步成功后自动仅保留最近 **5** 份，同时永久保留用于接管还原/卸载的 `original.*` 原件。
- 远端文件上传前置 `umask 077` 消除临时权限窗口；默认采用**独立共存布局**（`/etc/vpsladder/config.json`、`vpsladder-sing-box.service`、`/usr/local/bin/vpsladder-sing-box`），绝不触碰远端已有 `sing-box` 服务与 APT 软件源。
- 服务端以专用无登录低权账号 `sing-box` 运行，仅赋予 `CAP_NET_ADMIN` / `CAP_NET_BIND_SERVICE` 最小能力集与配置/密钥组只读权限（`0640`），启用 `NoNewPrivileges=yes`、`ProtectSystem=strict`、`ProtectHome=yes`、`PrivateTmp=yes`、`LimitNOFILE=65535`，并按 VPS 内存动态注入 `GOMEMLIMIT` 防止 OOM。
- `apply.sh` 落地 systemd 单元前强制校验生成文件非空且包含 `ExecStart=`（防范空单元覆盖）；探测脚本 `detect.sh` 与 `DetectRemoteConfigLayout` 同样强制非空有效校验，杜绝 0 字节残留文件误判。
- 远端及本机回退安装 `sing-box` 均固定版本（`1.14.9`）并严格核对官方 SHA-256 校验和，临时目录使用 `mktemp -d` 并限制解压大小上限。

### 4. 服务端 SSRF 阻断、静态伪装与 Hysteria2 证书固定
- **域名与 IP 双重 SSRF 防护**：服务端 `route.rules` 强制首条执行 `{"action": "resolve"}` 解析域名，随后立即阻断 `ip_is_private: true` 与 CGNAT `100.64.0.0/10`，封堵通过代理访问 VPS 本机回环（`127.0.0.1`）、内网地址及云厂商元数据接口（`169.254.169.254`）的直连与 DNS 绕过攻击。
- **零外网回源伪装**：Hysteria2 入站采用本地静态 HTTP 404 字符串伪装，不向任何外部站点反代回源，消除主动探测放大与外部依赖风险。
- **Hysteria2 证书固定（Certificate Pinning）**：部署与挂接均经已校验指纹的 SSH 通道提取远端证书并计算 SPKI SHA-256 与 DER SHA-256 指纹；客户端配置与分享链接默认启用严格证书固定并关闭 `insecure` / `skip-cert-verify`，防路径主动 MITM 窃取 Hysteria2 口令。
- **Windows TUN 防泄漏**：TUN 模式启用 IPv4 + IPv6 ULA 双栈地址（`172.19.0.1/30`、`fdfe:dcba:9876::1/126`），IPv4-only 节点开启 TUN 时 DNS 自动收敛为 `ipv4_only`，阻断双栈网络下的 IPv6 绕行泄漏。

### 5. 受控分享隔离、内核级守护与主凭据轮换
- **独立凭据与独立端口**：每条受控分享拥有独立端口（默认池 `20000–20099`）、独立 VLESS UUID 与独立 Hysteria2 密码（且仅对分享 HY2 启用 `ignore_client_bandwidth: true` 防止单一访客拥塞争抢），主节点凭据永不暴露给访客。
- **内核级精确计数与开机零窗口封禁**：`share-guard.sh`（纯 POSIX `sh` + 兼容 `mawk`/`gawk` 的 `awk`，`awk` 异常即以退出码 31 fail-safe 中止、不清空用量与既有封禁规则）优先使用 `nftables` 命名计数器与集合粗筛（回退 `iptables/ip6tables --line-numbers` 逆序清理），累计用量 Delta 持久化防重启归零；开机服务 `vpsladder-share-guard.service` 声明 `Before=vpsladder-sing-box.service sing-box.service`，确保 VPS 重启后先恢复封禁规则再拉起代理服务。
- **主凭据安全轮换**：轮换仅更新主 REALITY UUID 与主 Hysteria2 密码，保留 REALITY X25519 密钥对、ShortID 与证书指纹；可立即作废历史泄露的主凭据链接，同时保证全部受控分享持续可用。
- **分享链接安全校验**：`vpsladder://import?...` 强制剥离 SSH 凭据与 REALITY 私钥，解析层拒绝超长输入、未知版本/字段及非受支持协议；事件日志（`events.jsonl`）与 `ladder ai` 命令严禁输出任何链接、密码、UUID 或密钥。

### 6. 只读挂接（Attach）与多设备漂移保护
- 挂接仅允许 `root` SSH 访问已由 `vpsladder` 完整管理的节点（`isolated` 布局要求 `vpsladder-sing-box.service` 非空且含 `managed by vpsladder` 与 `ExecStart=`，或存在非空 `state.json`；拒绝接管第三方 `sing-box` 与 0 字节半成品残留），全程零远端写入、零服务重启，远端配置读取限定于白名单受管路径。
- 多设备协作时，任何写操作（分享变更、凭据轮换）及同主机重部署均自动执行 `EnsureRemoteMatchesProfile` 漂移校验，一旦检测到远端主配置已变更即中止操作并引导执行只读「刷新挂接」，防止旧设备用过期参数覆盖现网。

### 7. 本地进程、DLL 侧加载防护、内核完整性与供应链溯源
- **消除 Windows DLL 侧加载与相对路径执行**：全部 Windows 系统 DLL（`crypt32.dll`、`kernel32.dll`、`wininet.dll`、`shell32.dll` 等）统一采用 `golang.org/x/sys/windows.NewLazySystemDLL`（强制仅从系统目录加载，生产代码中 `syscall.NewLazyDLL` 已清零，防止 CWE-427 侧加载劫持）；`OpenFolder` 通过 `SystemRoot`/`WINDIR` 拼接绝对路径调用 `explorer.exe`。
- **精简内嵌内核包与完整性校验**：`vpsladder-gui.exe` 内嵌的 `sing-box-windows-amd64.zip` 仅保留官方 v1.14.9 原样未修改的 `sing-box.exe` 与 `LICENSE`，剔除运行期未加载的 `libcronet.dll`；每次启动本地内核前对磁盘 `sing-box.exe` 与 `wintun.dll` 逐字节/SHA-256 核验，篡改即原子覆写重解，阻断低权限进程投毒后借 UAC 提权执行。
- **本机日志轮转与保留边界**：`core/core.log`（内置默认 `warn` 级别，错误或 DNS 异常时可能含目标域名）与 `logs/events.jsonl`（不含凭据或链接）均设置 **5 MiB** 体积阈值，超限自动轮转为 `.1` 旧档（至多保留 1 份旧档，不无限增长）；外部导出的 `mihomo.yaml` / `sing-box-client.json` 默认 `info` 级别，请按需清理。
- 孤儿进程清理（`core.pid`）强杀前经 Windows `QueryFullProcessImageNameW` 校验映像名确为 `sing-box.exe`，防止 PID 复用误杀。
- 节点名净化（`store.slug`）拦截 `.`、`..` 与路径分隔符；`OpenFolder` 拒绝文件与 UNC 路径；导出 zip 净化条目名杜绝 ZipSlip 并强制排除 `profile.json`；单实例互斥量采用严格 SDDL 与本地锁文件防跨权限竞争。
- 桌面端 Go 后端经 `redactProfile` 向 WebView2 剥离 SSH 密码、私钥、口令及 REALITY 私钥、HY2 主密码；前端配置严格 CSP（`default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'`），全部动态渲染点经 HTML 转义或纯 DOM API 构造，并配置前端静态单测校验 `innerHTML` 赋值与转义守卫。
- **构建溯源与增强型 SBOM**：正式发布构建统一启用 `-trimpath` 与 `-s -w`（剔除本机源码路径与符号表，保留 Git `vcs.revision` 供溯源），发布归档附带无本机路径的增强型 `SBOM.txt`（含 UTC 构建时间、全部内嵌第三方资产字节数与 SHA-256、以及双二进制完整 `go version -m` 模块清单）、`docs/PROVENANCE.md` 与 `SHA256SUMS.txt`；仓库配置 Dependabot、锁定 Action SHA 的 CI/Release 工作流（含 GitHub Artifact Attestations 构建证明）与锁定版本的 `govulncheck`（双模块可达漏洞为 **0**）。
- **零遥测边界与外部端点透明**：`vpsladder` 自身不含遥测、统计或向开发者回传数据的逻辑；桌面端已移除代理空载期间的周期性外部出口轮询，仅在用户主动触发自检/测速或 TUN 守护校验时发起必要探测；全部功能性外部网络访问端点（内置 DNS、连通性自检、部署期公网 IP/REALITY 探测、GitHub sing-box 下载与系统包源、以及缺失 WebView2 Runtime 时的 Microsoft 官方引导程序）均已在 `README.md` 逐项列明。
- TUN 模式内嵌的 `wintun.dll` 为 WireGuard LLC 官方签名版本（0.14.1 amd64），默认 `strict_route=false` 并通过 `route_exclude_address` 排除局域网、常见虚拟网卡段与节点自身解析地址（IPv4-only 节点额外在直连规则后拦截海外 IPv6 防双栈黑洞）；开启后自动执行最多 2 轮（约 12 秒）双路系统栈并发连通性自检（同组多个探测地址并行发起，任一成功即通过并取消其余请求，防单一阻断地址饿死备用地址），异常时自动关闭 TUN、回滚到普通模式并对称恢复原有系统代理。

---

## 二、已知安全边界、部署后 VPS 加固与使用建议

1. **客户端产物与分享链接本身含代理连接凭据**：`links.txt`、`mihomo.yaml`、`sing-box-client.json`、`qr-*.png`、运行期 `core/client.json` 以及 `vpsladder://` / `vless://` / `hysteria2://` 链接均等同于对应线路的访问钥匙（不含 VPS SSH 密码），请勿发到公开群或公开图床。
2. **给他人使用优先走「受控分享管理」**：请勿随意导出「主凭据链接」发给朋友；若曾发出主凭据链接，可随时使用「轮换主凭据」一键作废旧主链接且不影响受控分享。
3. **旧节点 Hysteria2 兼容模式**：`v1.3.0` 前部署且尚未点击「验证」的旧节点无证书指纹，会临时走兼容模式；点击一次「验证」即可自动补齐指纹并切换为严格证书固定。
4. **切勿跨版本降级或混用目录**：`v1.6.0+` 保存过的节点档案含新增 DPAPI 加密字段，请勿与 `v1.5.x` 旧版程序混用同一数据目录或降级运行，否则旧版本无法解密代理密钥。
5. **未签名二进制核验说明**：当前正式发行包中的 `ladder.exe` 与 `vpsladder-gui.exe` 尚未进行 Authenticode 代码签名（Windows SmartScreen 首次运行可能提示未知发布者）；下载或拷贝后请务必先用 `SHA256SUMS.txt`、`SBOM.txt` 或 GitHub Release 构建溯源证明（`gh attestation verify`）核验完整性。
6. **部署后 VPS 宿主加固（CIS Debian Linux 12 Benchmark 宿主项）**：`vpsladder` 不接管宿主机通用运维策略，建议部署完成后自行落实：
   - 配置 SSH 公钥认证，并逐步禁用 `PasswordAuthentication` 与密码形式 `root` 登录；
   - 在云厂商安全组收紧 SSH（`22` 端口）来源 IP，仅放行主节点端口与受控分享端口池（默认 `20000–20099` TCP/UDP）；
   - 开启系统自动安全更新（`unattended-upgrades` / `dnf-automatic`）；
   - 按需启用 `auditd` 并监控 SSH 登录日志异常爆破。

---

## 三、安全问题反馈

完整安全政策见仓库根目录 [`SECURITY.md`](../SECURITY.md)。如发现潜在安全漏洞、凭据泄露隐患、权限边界缺陷或第三方许可/供应链问题：

- **请勿**在公开 Issue 或讨论区贴出含真实服务器 IP、SSH 凭据、节点链接或未修复利用细节的复现片段；
- **推荐上报渠道**：请通过本仓库顶部的 **Security → Advisories → Report a vulnerability**（GitHub Private Vulnerability Reporting）私密提交；
- **提交信息建议**：请附上受影响版本号（`ladder.exe version`）、操作系统环境、脱敏复现步骤及预期/实际行为；
- **响应预期**：维护者目标在收到有效报告后的 **7 个自然日** 内确认收悉并反馈初步处置计划。
