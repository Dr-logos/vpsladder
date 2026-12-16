# 第三方组件与致谢 / Third-Party Notices

vpsladder 本身以 MIT 许可发布（见 [LICENSE](LICENSE)）。本文件列出随本项目的二进制、发布包一起分发，
或在本项目中使用的第三方组件、版本、版权、许可证与来源。文中提及的项目名称仅用于指明来源，
**不代表这些项目对 vpsladder 的认可、赞助或关联**。

## 1. 内嵌的二进制与数据（仅内嵌于 `vpsladder-gui.exe`）

> 说明：以下 4 项资源由 `internal/core` 通过 `go:embed` 引用，仅链接进入桌面端 `vpsladder-gui.exe`（命令行工具 `ladder.exe` 未调用资源释放路径，Go 链接器已自动裁剪）。完整溯源表见 `internal/core/assets/PROVENANCE.md`（发行包内位于 `docs/PROVENANCE.md`）。

### sing-box 1.14.9

- **位置与精简说明**：`vpsladder-gui.exe` 内嵌 `internal/core/assets/sing-box-windows-amd64.zip`（28,524,219 字节，SHA-256：`3798C226FE2BB3F97A06661AE0218720DB4E11E30F1634F72F4272B23CDA6E6C`）。该归档由官方 `sing-box-1.14.9-windows-amd64.zip`（33,253,213 字节，SHA-256：`51FE912F6B357ACA1863A747E9E521603C922FDC1557EECBEF5F1271186C76F1`）剔除运行期未使用的 `libcronet.dll` 后重打包而成，仅包含以下 2 个**原样未修改**条目：
  - `sing-box-1.14.9-windows-amd64/sing-box.exe`（82,610,688 字节，SHA-256：`3B05BED4DCBFCAF2CEA3DE786486D8BCC0354582B104A31DB67C3A7C27FF9B2C`）
  - `sing-box-1.14.9-windows-amd64/LICENSE`（808 字节，SHA-256：`BB3805862B583AEE73AD6F7805EC634747A37257A637A3069857843F05EA589C`）
  首次启动时仅提取并校验 `sing-box.exe` 作为独立子进程运行（`sing-box check` / `sing-box run`）；不再随包分发 `libcronet.dll`。
- **许可证**：GNU General Public License v3.0 或更高版本（GPL-3.0-or-later），并包含一项 GPLv3 第 7 条附加条款：
  > In addition, no derivative work may use the name or imply association with this application without prior consent.
- **版权**：Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>
- **来源**：<https://github.com/SagerNet/sing-box>
- **对应源码（GPLv3 §6(d) 网络分发）**：
  - 源码仓库标签：<https://github.com/SagerNet/sing-box/tree/v1.14.9>
  - 源码归档下载：<https://github.com/SagerNet/sing-box/archive/refs/tags/v1.14.9.tar.gz>
  - 如上述上游地址暂时不可用，可通过本项目 GitHub 仓库的 Issues 或 Security Advisories 渠道联系维护者免费获取对应版本源码；`sing-box` 自身包含的 Go 依赖清单见其对应源码的 `go.mod`。
- **许可证全文**：`LICENSES/GPL-3.0.txt`
- **二进制修改说明**：`sing-box.exe` 与 `LICENSE` 均原样未修改，仅从归档中剔除运行期未加载的 `libcronet.dll`。

### sing-geosite / sing-geoip 规则集

- **文件与实测哈希**：
  - `internal/core/assets/geosite-cn.srs`（60,954 字节，SHA-256：`8B2890500FE029846C30F1E58F594DDD6FC75F75C4E887B04A52EF113A3F47FD`）
  - `internal/core/assets/geoip-cn.srs`（36,036 字节，SHA-256：`D6E50145AD38551756968453DAA4477A4B8446870DB93D4720FE1A2E5A390592`）
- **对应上游精确提交与源码**：
  - `sing-geosite`：`rule-set` 分支提交 `b3225c8972815c6cb619d25bee3886332cdeb859`（`2026-12-16`，<https://github.com/SagerNet/sing-geosite>）
  - `sing-geoip`：`rule-set` 分支提交 `c948ee42f8a031c96bda72b172dc97a9906083d5`（`2026-12-12`，<https://github.com/SagerNet/sing-geoip>）
  - 完整溯源与直链见仓库 `internal/core/assets/PROVENANCE.md`（发行包内位于 `docs/PROVENANCE.md`）。
- **许可证**：GPL-3.0-or-later（`LICENSES/GPL-3.0.txt`）；版权：Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>。
- **上游数据归属与条款**：
  - **GeoSite 域名数据**：源自 [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community)（MIT License，`Copyright (c) 2018-2019 V2Ray`）。
  - **GeoIP 数据**：经 `sing-geoip` 编译，上游数据源自 MaxMind GeoLite2，受 **MaxMind GeoLite2 EULA** 及署名条款约束（含旧版本停用周期与再分发条款，大规模公开发布前需评估替换为开放许可规则源）：This product includes GeoLite2 Data created by MaxMind, available from <https://www.maxmind.com>.

### Wintun 0.14.1

- **文件与实测哈希**：`internal/core/assets/wintun-amd64.dll`（427,552 字节，SHA-256：`E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE`），取自官方 `wintun-0.14.1.zip` 中 `bin/amd64/wintun.dll`，**原样未修改**。
- **版权**：WireGuard LLC
- **许可证**：Wintun Prebuilt Binaries License（非 GPL；全文见 `LICENSES/Wintun-Prebuilt-Binaries-License.txt`）
- **来源**：<https://www.wintun.net/>
- **合规边界说明**：按 Wintun Prebuilt Binaries License 第 3(d) 条允许与仅经 `wintun.h` Permitted API 调用该 DLL 的软件共同分发；同时从 GPLv3 视角，`vpsladder`（MIT）仅以独立子进程执行未修改的 `sing-box.exe`，而 `wintun.dll` 作为独立的 Windows 系统网络驱动库按需加载，二者以独立作品聚合形式同包提供，未对任何组件作反向工程、修改、移除声明或商业背书。

## 2. Go 模块依赖（实际链接进 exe 的，以发布包内 `SBOM.txt` 为准）

| 模块 | 版本 | 许可证 | 版权声明 |
|---|---|---|---|
| github.com/skip2/go-qrcode | v0.0.0-20200617195104-da1b6568686e | MIT | Copyright (c) 2014 Tom Harwood |
| golang.org/x/crypto | v0.57.0 | BSD-3-Clause | Copyright 2009 The Go Authors |
| golang.org/x/sys | v0.48.0 | BSD-3-Clause | Copyright 2009 The Go Authors |
| golang.org/x/term | v0.46.0 | BSD-3-Clause | Copyright 2009 The Go Authors |
| golang.org/x/net | v0.60.0 | BSD-3-Clause | Copyright 2009 The Go Authors |
| golang.org/x/text | v0.42.0 | BSD-3-Clause | Copyright 2009 The Go Authors |
| fyne.io/systray | v1.12.2 | Apache-2.0 | Fyne 社区（fork 自 `getlantern/systray`） |
| git.sr.ht/~jackmordaunt/go-toast/v2 | v2.0.3 | MIT OR Unlicense（双许可，取 MIT） | Copyright (c) 2023 Jack Mordaunt |
| github.com/bep/debounce | v1.2.1 | MIT | Copyright (c) 2016 Bjørn Erik Pedersen |
| github.com/gabriel-vasile/mimetype | v1.4.16 | MIT | Copyright (c) 2018 Gabriel Vasile |
| github.com/go-ole/go-ole | v1.3.0 | MIT | Copyright © 2013-2017 Yasuhiro Matsumoto |
| github.com/godbus/dbus/v5 | v5.1.0 | BSD-2-Clause | Copyright (c) 2013, Georg Reinke, Google |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause | Copyright (c) 2009,2014 Google Inc. |
| github.com/leaanthony/go-ansi-parser | v1.6.1 | MIT | Copyright (c) 2021-Present Lea Anthony |
| github.com/leaanthony/slicer | v1.6.0 | MIT | Copyright (c) 2019 Lea Anthony |
| github.com/leaanthony/u | v1.1.1 | MIT | Copyright (c) 2023-Present Lea Anthony |
| github.com/pkg/browser | v0.0.0-20240102092130-5ac0b6a4141c | BSD-2-Clause | Copyright (c) 2014, Dave Cheney |
| github.com/pkg/errors | v0.9.1 | BSD-2-Clause | Copyright (c) 2015, Dave Cheney |
| github.com/rivo/uniseg | v0.4.7 | MIT | Copyright (c) 2019 Oliver Kuederle |
| github.com/samber/lo | v1.49.1 | MIT | Copyright (c) 2022-2025 Samuel Berthe |
| github.com/tkrajina/go-reflector | v0.5.8 | Apache-2.0 | Tomo Krajina & contributors |
| github.com/wailsapp/go-webview2 | v1.0.22 | MIT | Copyright (c) 2020 John Chadwick; portions (c) 2017 Serge Zaitsev |
| github.com/wailsapp/wails/v2 | v2.17.2 | MIT | Copyright (c) 2018-Present Lea Anthony |

- 上表与 `v1.6.12` 实测 `go version -m`（`ladder.exe` 4 个、`vpsladder-gui.exe` 22 个，去重共 **23 个**第三方 Go 模块）逐一对齐；`desktop/go.mod` 中另有 9 个 Wails 开发期依赖模块（`gorilla/websocket`、`jchv/go-winloader`、`labstack/echo/v4`、`labstack/gommon`、`leaanthony/gosod`、`mattn/go-colorable`、`mattn/go-isatty`、`valyala/bytebufferpool`、`valyala/fasttemplate`）在生产构建（`-tags production`）下未链接进可执行文件。
- **Go 标准库 / 运行时与 `golang.org/x/*`**：Copyright The Go Authors，BSD-3-Clause（`LICENSES/BSD-3-Clause.txt`），并附带 Google Additional IP Rights Grant（`PATENTS`）。
- **Apache-2.0 模块**（`fyne.io/systray` 衍生自 `getlantern/systray`、`github.com/tkrajina/go-reflector`）：上游包内均未提供 `NOTICE` 文件，署名以项目名与上游贡献者为准。
- 各模块的许可证全文见 `LICENSES/`（MIT、BSD-2-Clause、BSD-3-Clause、Apache-2.0），原始 LICENSE 文件保留在其上游仓库与 Go 模块缓存中。

## 3. 构建期与运行期外部依赖（不随发布包分发）

- **Go 工具链**（BSD-3-Clause，含 Additional IP Rights Grant / Patents）：<https://go.dev>
- **Wails CLI v2**（MIT）：<https://github.com/wailsapp/wails>
- **Microsoft Edge WebView2 Runtime**（Microsoft 专有许可，免费使用）：本项目**不随包分发**运行时或安装引导程序（Wails 使用默认 `wv2runtime.download` 策略，未启用 `embed`）。若用户系统缺少运行时，程序会提示并通过 Microsoft 官方引导程序下载安装；其组件运行及 SmartScreen 等行为适用 Microsoft 许可与隐私声明（<https://aka.ms/privacy>），不属于 `vpsladder` 自身遥测。
- 界面使用 Windows 系统自带字体，未内置第三方字体文件。

## 4. 引用与感谢 / Acknowledgements

本项目本身以 **MIT License** 发布；特别感谢以下开源项目、上游社区与标准组织：

### 核心内嵌与运行期组件
- **[sing-box](https://github.com/SagerNet/sing-box)**（SagerNet / nekohasekai，GPL-3.0-or-later，附 GPLv3 第 7 条附加条款）— 代理内核。本项目仅由 `vpsladder-gui.exe` 内嵌原样未修改的官方 Windows v1.14.9 `sing-box.exe` 与 `LICENSE`（已剔除运行期未使用的 `libcronet.dll`）并以独立子进程调用，对应源码：<https://github.com/SagerNet/sing-box/tree/v1.14.9>。
- **[sing-geosite](https://github.com/SagerNet/sing-geosite) / [sing-geoip](https://github.com/SagerNet/sing-geoip)**（SagerNet，GPL-3.0-or-later）— 离线国内外分流规则集。上游数据源包括 **[v2fly/domain-list-community](https://github.com/v2fly/domain-list-community)**（MIT License，`Copyright (c) 2018-2019 V2Ray`）以及 **MaxMind GeoLite2**（受 MaxMind GeoLite2 EULA 及署名条款约束：This product includes GeoLite2 Data created by MaxMind, available from <https://www.maxmind.com>.）。
- **[Wintun](https://www.wintun.net/)**（WireGuard LLC / Jason A. Donenfeld，Wintun Prebuilt Binaries License）— Windows 虚拟网卡驱动，原样官方签名 DLL，仅由 `sing-box` 通过官方 Permitted API 调用。
- **[Wails v2](https://github.com/wailsapp/wails)**（Lea Anthony & contributors，MIT）— Go 桌面应用框架。
- **Microsoft Edge WebView2 Runtime**（Microsoft 专有，免费使用）— 本项目不随包分发运行时；若系统缺失则引导通过 Microsoft 官方安装程序下载安装，其组件行为适用 Microsoft 许可与隐私声明，不属于 `vpsladder` 自身遥测。
- **[fyne.io/systray](https://github.com/fyne-io/systray)**（Fyne 社区，fork 自 `getlantern/systray`，Apache-2.0）— 系统托盘支持。
- **[go-qrcode](https://github.com/skip2/go-qrcode)**（Tom Harwood，MIT）— 节点二维码生成。
- **Go 工具链与 `golang.org/x/*`**（The Go Authors，BSD-3-Clause，含 Additional IP Rights Grant / Patents）— SSH、系统调用、网络与终端基础库。其余实际链接的 Go 第三方模块（与 `SBOM.txt` 实测 23 个外部模块逐一对应）完整版权清单见第 2 节。

### 设计思路参考与行业标准
- 远程部署流程、二进制安装思路与 REALITY 服务端实测验收口径分别参考了 [`FengZi1221/proxy-installer`](https://github.com/FengZi1221/proxy-installer)（MIT）、[`XTLS/Xray-install`](https://github.com/XTLS/Xray-install)（GPL-3.0，仅参考安装思路，未复用源码）与 [`0verme/ssh-proxy-node-deployer`](https://github.com/0verme/ssh-proxy-node-deployer)（MIT）；本项目代码全部独立实现。
- 安全与隐私验收基线参考了 **OWASP**、**NIST**、**CIS**、**SLSA** 与 **OpenSSF** 等社区维护的公开标准文档。

感谢所有为 Go 生态、网络工具与开源社区作出贡献的开发者。

## 5. 许可证全文

完整许可证文本位于仓库的 [`LICENSES/`](LICENSES) 目录，并随发布包一并分发：

| 文件 | 对应 |
|---|---|
| `LICENSES/GPL-3.0.txt` | GNU General Public License v3.0（sing-box、sing-geosite、sing-geoip） |
| `LICENSES/MIT.txt` | MIT License（多数 Go 模块与 Wails） |
| `LICENSES/BSD-2-Clause.txt` | BSD 2-Clause（godbus/dbus、pkg/browser、pkg/errors） |
| `LICENSES/BSD-3-Clause.txt` | BSD 3-Clause（golang.org/x/*、google/uuid） |
| `LICENSES/Apache-2.0.txt` | Apache License 2.0（fyne.io/systray、tkrajina/go-reflector） |
| `LICENSES/Wintun-Prebuilt-Binaries-License.txt` | Wintun 预编译二进制许可（官方原文） |

## 6. 合规要点

- **sing-box** 采用 GPL-3.0-or-later + 第 7 条附加条款：本项目仅于 `vpsladder-gui.exe` 内嵌原样未修改的官方 `sing-box.exe` 与 `LICENSE`（剔除运行期未使用的 `libcronet.dll`），提供版权声明、完整 GPLv3 文本及 §6(d) 对应源码链接与归档下载（GitHub tag `v1.14.9`）；未使用 sing-box 名称暗示关联或背书。
- **sing-geosite / sing-geoip** 采用 GPL-3.0-or-later：附带许可证、版权、精确上游提交溯源清单（仓库内 `internal/core/assets/PROVENANCE.md`，发行包内 `docs/PROVENANCE.md`）与上游数据声明（`v2fly/domain-list-community` MIT 版权行与 MaxMind GeoLite2 EULA 及署名条款）。
- **Wintun** 采用 Prebuilt Binaries License：分发未修改的官方签名 DLL、仅通过 Permitted API 使用、保留全部声明、不作背书，并遵循与 GPLv3 独立聚合的边界。
- **Go 模块**：MIT / BSD-2 / BSD-3 / Apache-2.0 许可（含 Go 与 `golang.org/x/*` 专利授权条款）；23 个实际链接模块的版权声明见第 2 节，许可证全文随包提供。
