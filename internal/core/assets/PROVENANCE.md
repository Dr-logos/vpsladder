# 内嵌第三方资源溯源清单（Provenance）

本清单记录随 `vpsladder-gui.exe` 内嵌分发的全部第三方二进制与规则集文件（`ladder.exe` 未引用内嵌资源释放路径，Go 链接器在构建期已自动裁剪）。打包发布归档时，本文件同步输出至 `docs/PROVENANCE.md`，并与归档根目录 `SBOM.txt` 中的校验和保持一致。

| 文件 | 版本 / 精确上游提交 | 上游来源 | 大小（字节） | SHA-256 | 许可证 |
|---|---|---|---:|---|---|
| `sing-box-windows-amd64.zip` | `v1.14.9`（精简重打包：仅含原样 `sing-box.exe` + `LICENSE`，已剔除未使用的 `libcronet.dll`） | <https://github.com/SagerNet/sing-box/releases/tag/v1.14.9> | 28,524,219 | `3798C226FE2BB3F97A06661AE0218720DB4E11E30F1634F72F4272B23CDA6E6C` | GPL-3.0-or-later + §7 |
| `wintun-amd64.dll` | `0.14.1`（取自官方 `wintun-0.14.1.zip` 内 `bin/amd64/wintun.dll`，原样未修改） | <https://www.wintun.net/> | 427,552 | `E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE` | Wintun Prebuilt Binaries License |
| `geosite-cn.srs` | `rule-set@b3225c8972815c6cb619d25bee3886332cdeb859`（`2026-12-16`） | <https://raw.githubusercontent.com/SagerNet/sing-geosite/b3225c8972815c6cb619d25bee3886332cdeb859/geosite-cn.srs>（上游 `v2fly/domain-list-community`） | 60,954 | `8B2890500FE029846C30F1E58F594DDD6FC75F75C4E887B04A52EF113A3F47FD` | GPL-3.0-or-later / MIT（`Copyright (c) 2018-2019 V2Ray`） |
| `geoip-cn.srs` | `rule-set@c948ee42f8a031c96bda72b172dc97a9906083d5`（`2026-12-12`） | <https://raw.githubusercontent.com/SagerNet/sing-geoip/c948ee42f8a031c96bda72b172dc97a9906083d5/geoip-cn.srs>（上游 MaxMind GeoLite2） | 36,036 | `D6E50145AD38551756968453DAA4477A4B8446870DB93D4720FE1A2E5A390592` | GPL-3.0-or-later / MaxMind GeoLite2 EULA |

## 补充溯源说明

1. **`sing-box-windows-amd64.zip` 精简说明**：
   - 上游原始归档 `sing-box-1.14.9-windows-amd64.zip`（33,253,213 字节，SHA-256 `51FE912F6B357ACA1863A747E9E521603C922FDC1557EECBEF5F1271186C76F1`）包含 `sing-box.exe`、`libcronet.dll`（9,901,056 字节）与 `LICENSE`。
   - `vpsladder` 仅使用 `sing-box.exe`（`CGO: disabled`），运行期不提取也不加载 `libcronet.dll`。内嵌压缩包仅原样保留以下 2 个未修改条目（减少约 4.73 MB 体积并消除未使用的 Chromium/Cronet 二进制随包分发风险）：
     - `sing-box-1.14.9-windows-amd64/sing-box.exe`：82,610,688 字节，SHA-256 `3B05BED4DCBFCAF2CEA3DE786486D8BCC0354582B104A31DB67C3A7C27FF9B2C`
     - `sing-box-1.14.9-windows-amd64/LICENSE`：808 字节，SHA-256 `BB3805862B583AEE73AD6F7805EC634747A37257A637A3069857843F05EA589C`
   - 对应上游源码（GPLv3 §6(d)）：<https://github.com/SagerNet/sing-box/tree/v1.14.9> 与 <https://github.com/SagerNet/sing-box/archive/refs/tags/v1.14.9.tar.gz>。
2. **规则集上游版本与 MaxMind GeoLite2 EULA 说明**：
   - `geosite-cn.srs` 精确对应 `SagerNet/sing-geosite` `rule-set` 分支提交 `b3225c8972815c6cb619d25bee3886332cdeb859`（`2026-12-16`）；`geoip-cn.srs` 精确对应 `SagerNet/sing-geoip` `rule-set` 分支提交 `c948ee42f8a031c96bda72b172dc97a9906083d5`（`2026-12-12`）。
   - MaxMind GeoLite2 数据受 **MaxMind GeoLite2 EULA** 及署名条款约束（含旧版本停用周期与定期更新义务）：This product includes GeoLite2 Data created by MaxMind, available from <https://www.maxmind.com>.
3. **远端 Linux 部署期 `sing-box` 二进制溯源**：
   - 远端 VPS 部署固定拉取上游 `sing-box v1.14.9` 对应 Linux 架构归档，并强制核对 `internal/apply/apply.go`（`singBoxSHA256`）内置的官方 SHA-256 固定表（覆盖 `amd64` / `arm64` / `armv7` / `armv6` / `386` / `riscv64`）。
