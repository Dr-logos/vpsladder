# 给 AI / 自动化用的接口与日志

`ladder.exe` 提供一组机器可读（JSON）的只读命令，供 AI 代理或脚本做巡检与排障；
运行期各组件还会把关键事件写入结构化事件日志。所有输出**不含** SSH 密码、私钥、
REALITY 服务端私钥、代理口令、UUID、分享链接或 `clash_api` secret。

## 命令

```powershell
ladder.exe ai status [-home DIR]        # 当前状态快照
ladder.exe ai check  [-home DIR]        # 健康检查（含退出码）
ladder.exe ai logs   [-n 50] [-home DIR] # 最近内核日志 + 事件日志
```

- `-home DIR` 指定数据目录，省略时使用当前数据目录（支持迁移目录）。
- 输出均为缩进 JSON（UTF-8），写到 stdout；错误写到 stderr。
- 这些命令全程只读，不会启动 / 停止代理，也不会连接远端或修改配置。

### 退出码

| 命令 | 0 | 1 | 2 |
|---|---|---|---|
| `ai status` | 成功 | 读取失败 | 参数错误 |
| `ai check` | 全部通过 | 有警告（无失败） | 有失败项或参数错误 |
| `ai logs` | 成功 | 读取失败 | 参数错误 |

## `ai status` 输出

```json
{
  "time": "2026-12-16T18:00:00+08:00",
  "version": "1.6.12",
  "os": "windows",
  "arch": "amd64",
  "dataDir": "C:\\Users\\<you>\\AppData\\Local\\vpsladder",
  "profileCount": 1,
  "profiles": [
    {
      "name": "rn-1",
      "source": "ssh",
      "attached": false,
      "layout": "isolated",
      "host": "203.0.113.10",
      "sshPort": 22,
      "reality": true,
      "hy2": true,
      "realityPort": 8443,
      "hy2Port": 443,
      "hy2Pinned": true,
      "updatedAt": "2026-12-16T16:00:00+08:00"
    }
  ],
  "settings": { "closeAction": "tray", "routeMode": "rule", "tunMode": false, "lastProfile": "rn-1" },
  "runtime": {
    "corePid": 12345,
    "coreRunning": true,
    "mixedPort": 2080,
    "apiPort": 9090,
    "mixedListening": true,
    "apiReachable": true,
    "tunInbound": false,
    "inbounds": ["mixed"]
  },
  "traffic": { "totalUp": 5596, "totalDown": 120106 },
  "logs": {
    "coreLog": "...\\core\\core.log",
    "eventsLog": "...\\logs\\events.jsonl",
    "coreLogBytes": 2048,
    "lastCoreError": "…"
  }
}
```

字段说明：

| 字段 | 含义 |
|---|---|
| `profiles[].source` | 节点来源：`ssh`（通过 SSH 部署或挂接）或 `link`（通过分享链接纯本地导入，无远端 SSH 凭据） |
| `profiles[].attached` | 是否通过「挂接已有节点」建档（`true` 时支持「断开挂接（仅本地）」） |
| `profiles[].layout` | 远端布局：`isolated`（默认独立共存）或 `legacy`（旧版兼容）；旧档案可能省略 |
| `profiles[].hy2Pinned` | 是否已保存 Hysteria2 证书指纹；旧节点为 `false`，在节点菜单点「验证」后变 `true` |
| `runtime.coreRunning` | `core/core.pid` 中的 PID 对应的进程是否确为 `sing-box.exe` |
| `runtime.mixedListening` / `apiReachable` | 仅在内核运行时有值：TCP 能否连上混合端口 / clash_api `/version` 是否 200 |
| `runtime.tunInbound` | 最近一次生成的 `client.json` 是否带 tun 入站；`tun_adapter` 检查由 `ai check` 做 |
| `runtime.configRouteMode` | 由 `client.json` 推断的分流模式（`rule` / `global`） |
| `settings.*` | `settings.json` 中的用户设置 |

## `ai check` 输出

```json
{
  "time": "2026-12-16T18:00:00+08:00",
  "ok": true,
  "summary": "5 passed, 1 warning, 0 failed, 2 skipped",
  "checks": [
    { "name": "data_dir", "status": "pass", "detail": "C:\\Users\\..." },
    { "name": "profiles", "status": "pass", "detail": "1 个节点档案" },
    { "name": "core_process", "status": "pass", "detail": "sing-box pid 12345" },
    { "name": "mixed_port", "status": "pass", "detail": "127.0.0.1:2080 可连接" },
    { "name": "clash_api", "status": "pass", "detail": "clash_api /version 可用" },
    { "name": "tun_adapter", "status": "skip", "detail": "未启用 TUN 或代理未运行" }
  ]
}
```

`status` 取值：`pass` / `warn` / `fail` / `skip`。检查项：

| 名称 | 何时出现 | 失败含义 |
|---|---|---|
| `data_dir` | 总是 | 数据目录不可读 |
| `profiles` | 总是 | 没有节点档案时为 `warn` |
| `profiles_readable` | 仅在读取档案失败时 | 档案损坏或权限问题 |
| `core_process` | 总是 | `core.pid` 存在但进程不是 `sing-box.exe`（陈旧 pid）时为 `warn` |
| `mixed_port` | 内核运行时 | `127.0.0.1:<mixedPort>` 连不上 |
| `clash_api` | 内核运行时 | `/version` 不通（端口或 secret 不匹配） |
| `tun_adapter` | 内核运行且配置了 tun 时 | `vpsladder-tun` 网卡不存在 |

## `ai logs` 输出

```json
{
  "dataDir": "...",
  "coreLog": "...\\core\\core.log",
  "eventsLog": "...\\logs\\events.jsonl",
  "core": ["…sing-box 最后 n 行…"],
  "events": [ { "time": "...", "level": "info", "component": "cli", "event": "command", "fields": { "command": "ai", "exitCode": 0 } } ]
}
```

## 事件日志 `events.jsonl`

路径：`<数据目录>/logs/events.jsonl`（UTF-8，每行一个 JSON 对象）。

```json
{"time":"2026-12-16T18:00:00.000+08:00","level":"info","component":"cli","event":"command","fields":{"command":"ai","exitCode":0,"durationMs":3,"version":"1.6.12"}}
```

| 字段 | 取值 |
|---|---|
| `time` | RFC3339（毫秒） |
| `level` | `info` / `warn` / `error` |
| `component` | `cli` / `desktop` |
| `event` | 事件名（见下表） |
| `fields` | 附加字段；字符串超过 400 字符会被截断 |

当前记录的事件：

| 事件 | 来源 | 字段 |
|---|---|---|
| `command` | CLI | `command`、`exitCode`、`durationMs`、`version` |
| `deploy` | 桌面端 | `profile`、`error?` |
| `verify_node` | 桌面端 | `profile`、`error?` |
| `uninstall` | 桌面端 | `profile`、`purge`、`error?` |
| `proxy_started` / `proxy_start_failed` | 桌面端 | `profile`、`tun`（成功时）、`routeMode`（成功时）、`error`（失败时） |
| `proxy_stopped` | 桌面端 | `profile`、`hadCore` |
| `route_mode` | 桌面端 | `mode`、`error?` |
| `tun_mode` | 桌面端 | `enable`、`error?` |
| `tun_needs_admin` | 桌面端 | `tunModeSetting`、`isAdmin`（普通权限启动且启用了 TUN 时） |
| `tun_rollback` | 桌面端 | `reason`（TUN 自检失败自动回滚时） |
| `stale_proxy_cleaned` | 桌面端 | `action`、`server`（启动时清理上次强杀遗留的系统代理） |
| `share_exported` | 桌面端 | `profile`、`source`、`hasReality`、`hasHy2`（不含分享链接与凭据） |
| `import_link` | 桌面端 | `profile`、`hasReality`、`hasHy2`（不含导入链接与凭据） |
| `delete_local_node` | 桌面端 | `profile`、`error?` |
| `attach_preview` / `attach` / `attach_refresh` | 桌面端 | `profile`、`layout`、`hasReality`、`hasHy2`、`shareCount?`、`error?`（不含 SSH 凭据与节点密钥） |
| `detach_node` | 桌面端 | `profile`、`error?` |
| `shares_list` / `share_create` / `share_toggle` / `share_update` / `share_delete` | 桌面端 | `profile`、`shareId`、`label`、`port`、`quotaBytes`、`expiresAt`、`enabled`（不含分享链接/UUID/密码） |
| `rotate_credentials` | 桌面端 | `profile`、`error?` |

> 事件日志只用于本机诊断，不包含任何凭据；日志随数据目录迁移。自 `v1.6.9` 起，`logs/events.jsonl` 与 `core/core.log` 均启用 **5 MiB** 体积自动轮转（各保留 1 份 `.1` 旧档），`ai logs` 读取事件不足 `n` 条时会自动回溯 `.1` 旧档衔接。

## 给 AI 的建议流程

1. `ladder.exe ai check` —— 退出码非 0 时读 `checks` 找失败项；
2. `ladder.exe ai status` —— 看节点（含 `source`/`attached`/`layout`）、设置与内核状态；
3. `ladder.exe ai logs -n 100` —— 看 `events` 与 `core` 定位原因；
4. 按需使用既有命令：`ladder verify <名称>` / `ladder attach -refresh <名称>` / `ladder export <名称>` / `ladder shares <名称> list` / `ladder uninstall <名称>`。
