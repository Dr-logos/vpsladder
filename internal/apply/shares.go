package apply

import (
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"vpsladder/internal/model"
	"vpsladder/internal/sshx"
)

//go:embed assets/share_guard.sh
var shareGuardScript string

const (
	RemoteSharesPath         = "/etc/vpsladder/shares.json"
	RemoteShareLimitsPath    = "/etc/vpsladder/share-limits.tsv"
	RemoteShareUsagePath     = "/etc/vpsladder/share-usage.tsv"
	RemoteShareGuardPath     = "/usr/local/libexec/vpsladder/share-guard.sh"
	RemoteShareGuardLockPath = "/run/vpsladder-share-guard.lock"
)

// ShareConflictError 表示远端 shares.json 在本地读取后已被其他设备修改（乐观锁冲突）。
type ShareConflictError struct {
	RemoteRevision   int64
	ExpectedRevision int64
}

func (e *ShareConflictError) Error() string {
	return fmt.Sprintf("远端分享配置已被其他设备修改（远端版本 %d，本地基线 %d），已中止写入以避免覆盖，请刷新分享列表后重试", e.RemoteRevision, e.ExpectedRevision)
}

// FormatShareLimitsTSV 将分享列表渲染为远端 share-guard.sh 消费的纯文本制表符表。
func FormatShareLimitsTSV(shares []model.ShareRecord) string {
	var b strings.Builder
	for _, s := range shares {
		hasTCP := 0
		if s.Reality != nil && s.Reality.Port > 0 {
			hasTCP = 1
		}
		hasUDP := 0
		if s.Hy2 != nil && s.Hy2.Port > 0 {
			hasUDP = 1
		}
		port := s.Port
		if port == 0 && s.Reality != nil {
			port = s.Reality.Port
		}
		if port == 0 && s.Hy2 != nil {
			port = s.Hy2.Port
		}
		en := 0
		if s.Enabled {
			en = 1
		}
		if s.ID == "" || port < 1 || port > 65535 {
			continue
		}
		fmt.Fprintf(&b, "%s\t%d\t%d\t%d\t%d\t%d\t%d\n", s.ID, port, hasTCP, hasUDP, en, s.QuotaBytes, s.ExpiresAt)
	}
	return b.String()
}

// ParseShareUsageTSV 解析远端 /etc/vpsladder/share-usage.tsv。
func ParseShareUsageTSV(text string) map[string]model.ShareUsage {
	out := map[string]model.ShareUsage{}
	now := time.Now().Unix()
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 6 {
			continue
		}
		id := strings.TrimSpace(parts[0])
		if id == "" {
			continue
		}
		accUp, _ := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
		accDown, _ := strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64)
		lastUp, _ := strconv.ParseInt(strings.TrimSpace(parts[3]), 10, 64)
		lastDown, _ := strconv.ParseInt(strings.TrimSpace(parts[4]), 10, 64)
		blocked := strings.TrimSpace(parts[5]) == "1"
		reason := ""
		if len(parts) >= 7 {
			reason = strings.TrimSpace(parts[6])
		}
		out[id] = model.ShareUsage{
			ID:         id,
			AccUp:      accUp,
			AccDown:    accDown,
			LastUp:     lastUp,
			LastDown:   lastDown,
			Blocked:    blocked,
			Reason:     reason,
			ObservedAt: now,
		}
	}
	return out
}

// ReadRemoteShares 读取远端 /etc/vpsladder/shares.json；不存在时返回空存储。
func ReadRemoteShares(c *sshx.Client, nodeName string) (model.ShareStore, error) {
	out, err := c.Run("if [ -f "+RemoteSharesPath+" ]; then cat "+RemoteSharesPath+"; fi", 20*time.Second, nil)
	if err != nil {
		return model.ShareStore{}, fmt.Errorf("读取远端 shares.json 失败：%w", err)
	}
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return model.ShareStore{Version: 1, Node: nodeName, NextID: 1}, nil
	}
	var st model.ShareStore
	if err := json.Unmarshal([]byte(trimmed), &st); err != nil {
		return model.ShareStore{}, fmt.Errorf("解析远端 shares.json 失败：%w", err)
	}
	if st.Version == 0 {
		st.Version = 1
	}
	if st.Node == "" {
		st.Node = nodeName
	}
	if st.NextID < 1 {
		st.NextID = len(st.Shares) + 1
	}
	return st, nil
}

// WriteRemoteShares 以随机临时文件 + 远端 flock + revision 乐观锁校验原子写入
// /etc/vpsladder/shares.json 与 /etc/vpsladder/share-limits.tsv（0600 root），返回递增后的 ShareStore。
func WriteRemoteShares(c *sshx.Client, st model.ShareStore, expectedRevision int64) (model.ShareStore, error) {
	if st.Version == 0 {
		st.Version = 1
	}
	if expectedRevision < 0 {
		expectedRevision = 0
	}
	st.Revision = expectedRevision + 1
	body, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return model.ShareStore{}, err
	}
	if _, err := c.Run("mkdir -p /etc/vpsladder && chmod 750 /etc/vpsladder", 15*time.Second, nil); err != nil {
		return model.ShareStore{}, fmt.Errorf("准备 /etc/vpsladder 目录失败：%w", err)
	}
	suffix, err := randomTmpSuffix()
	if err != nil {
		return model.ShareStore{}, fmt.Errorf("生成临时文件名失败：%w", err)
	}
	sharesTmp := RemoteSharesPath + ".tmp." + suffix
	limitsTmp := RemoteShareLimitsPath + ".tmp." + suffix

	if err := c.Upload(sharesTmp, append(body, '\n'), "0600"); err != nil {
		return model.ShareStore{}, fmt.Errorf("上传 shares.json 失败：%w", err)
	}
	limits := FormatShareLimitsTSV(st.Shares)
	if err := c.Upload(limitsTmp, []byte(limits), "0600"); err != nil {
		_, _ = c.Run("rm -f "+sharesTmp, 10*time.Second, nil)
		return model.ShareStore{}, fmt.Errorf("上传 share-limits.tsv 失败：%w", err)
	}
	script := buildWriteRemoteSharesScript(RemoteSharesPath, RemoteShareLimitsPath, RemoteShareGuardLockPath, sharesTmp, limitsTmp, expectedRevision)
	if out, err := c.RunScript(script, 25*time.Second, nil); err != nil {
		return model.ShareStore{}, classifyShareWriteError(out, err, expectedRevision)
	}
	return st, nil
}

func randomTmpSuffix() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func buildWriteRemoteSharesScript(sharesDst, limitsDst, lockPath, sharesTmp, limitsTmp string, expectedRevision int64) string {
	return fmt.Sprintf(`#!/bin/sh
set -u
SHARES_DST='%s'
LIMITS_DST='%s'
LOCK_PATH='%s'
SHARES_TMP='%s'
LIMITS_TMP='%s'
WANT_REV='%d'
trap 'rm -f "$SHARES_TMP" "$LIMITS_TMP"' EXIT

commit_shares() {
  CUR_REV="0"
  if [ -f "$SHARES_DST" ]; then
    CUR_REV="$(awk '{ line = $0; sub(/"shares"[ \t]*:.*/, "", line); if (match(line, /"revision"[ \t]*:[ \t]*[0-9]+/)) { s = substr(line, RSTART, RLENGTH); sub(/.*"revision"[ \t]*:[ \t]*/, "", s); print s; exit } if ($0 ~ /"shares"[ \t]*:/) exit }' "$SHARES_DST" 2>/dev/null)"
    [ -n "$CUR_REV" ] || CUR_REV="0"
  fi
  if [ "$CUR_REV" != "$WANT_REV" ]; then
    printf '__SHARE_CONFLICT__:%%s:%%s\n' "$CUR_REV" "$WANT_REV" >&2
    return 41
  fi
  mv -f "$SHARES_TMP" "$SHARES_DST" && mv -f "$LIMITS_TMP" "$LIMITS_DST"
}

mkdir -p "$(dirname "$LOCK_PATH")"
rc=0
if command -v flock >/dev/null 2>&1; then
  (
    flock -w 15 9 || { echo "share-write: 获取远端写入锁超时" >&2; exit 42; }
    commit_shares
  ) 9>"$LOCK_PATH" || rc=$?
else
  commit_shares || rc=$?
fi
exit "$rc"
`, shellSingleQuoteEscape(sharesDst), shellSingleQuoteEscape(limitsDst), shellSingleQuoteEscape(lockPath), shellSingleQuoteEscape(sharesTmp), shellSingleQuoteEscape(limitsTmp), expectedRevision)
}

func shellSingleQuoteEscape(s string) string {
	return strings.ReplaceAll(s, "'", `'\''`)
}

func classifyShareWriteError(out string, err error, expectedRevision int64) error {
	combined := out + "\n" + err.Error()
	if idx := strings.Index(combined, "__SHARE_CONFLICT__:"); idx >= 0 {
		rest := combined[idx+len("__SHARE_CONFLICT__:"):]
		if nl := strings.IndexAny(rest, "\r\n "); nl >= 0 {
			rest = rest[:nl]
		}
		parts := strings.Split(rest, ":")
		if len(parts) >= 2 {
			curRev, _ := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
			wantRev, _ := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
			return &ShareConflictError{RemoteRevision: curRev, ExpectedRevision: wantRev}
		}
		return &ShareConflictError{ExpectedRevision: expectedRevision}
	}
	return fmt.Errorf("原子替换分享状态文件失败：%w", err)
}

// EnsureAndRunShareGuard 部署/更新远端 share-guard.sh、开机前一次性恢复服务（V1）与按需 systemd timer，
// 立即执行一次采样与规则同步。
// - 单次 SSH 脚本完成脚本校验更新、unit 变更检测（未变更跳过 daemon-reload 提速）、启停与采样；
// - hasShares=true 时启用 vpsladder-share-guard.service（Before=vpsladder-sing-box.service sing-box.service），
//   确保 VPS 重启后在 sing-box 启动前即完成 nft/iptables 计数与 drop 规则重建（零放行窗口）；
// - needTimer=true 时额外启用 2 分钟周期 timer（处理配额、有效期与停用态兜底）。
func EnsureAndRunShareGuard(c *sshx.Client, hasShares, needTimer bool) (backend string, timerActive bool, usage map[string]model.ShareUsage, err error) {
	bootAction := "disable"
	if hasShares {
		bootAction = "enable"
	}
	timerAction := "disable"
	if needTimer {
		timerAction = "enable"
	}
	guardSum := sha256.Sum256([]byte(shareGuardScript))
	guardHex := hex.EncodeToString(guardSum[:])
	guardB64 := base64.StdEncoding.EncodeToString([]byte(shareGuardScript))

	script := `#!/bin/sh
set -u
mkdir -p /usr/local/libexec/vpsladder
GUARD="` + RemoteShareGuardPath + `"
WANT_SUM="` + guardHex + `"
CUR_SUM=""
if [ -f "$GUARD" ] && command -v sha256sum >/dev/null 2>&1; then
  CUR_SUM="$(sha256sum "$GUARD" 2>/dev/null | awk '{print $1}')"
fi
if [ "$CUR_SUM" != "$WANT_SUM" ] || [ ! -x "$GUARD" ]; then
  if command -v base64 >/dev/null 2>&1; then
    printf '%s' '` + guardB64 + `' | base64 -d >"${GUARD}.tmp" && chmod 700 "${GUARD}.tmp" && mv -f "${GUARD}.tmp" "$GUARD"
  else
    exit 19
  fi
fi

NEED_RELOAD=0
SVC_TMP="/run/vpsladder-guard.service.tmp"
TMR_TMP="/run/vpsladder-guard.timer.tmp"
cat >"$SVC_TMP" <<'SVC'
[Unit]
Description=vpsladder controlled share quota & expiry guard
After=network.target
Before=vpsladder-sing-box.service sing-box.service

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/vpsladder/share-guard.sh

[Install]
WantedBy=multi-user.target
SVC
cat >"$TMR_TMP" <<'TMR'
[Unit]
Description=Run vpsladder share guard periodically (only when paused/limited shares exist)

[Timer]
OnBootSec=2min
OnUnitActiveSec=2min
AccuracySec=15s
Unit=vpsladder-share-guard.service

[Install]
WantedBy=timers.target
TMR
if ! cmp -s "$SVC_TMP" /etc/systemd/system/vpsladder-share-guard.service 2>/dev/null; then
  chmod 644 "$SVC_TMP"
  mv -f "$SVC_TMP" /etc/systemd/system/vpsladder-share-guard.service
  NEED_RELOAD=1
else
  rm -f "$SVC_TMP"
fi
if ! cmp -s "$TMR_TMP" /etc/systemd/system/vpsladder-share-guard.timer 2>/dev/null; then
  chmod 644 "$TMR_TMP"
  mv -f "$TMR_TMP" /etc/systemd/system/vpsladder-share-guard.timer
  NEED_RELOAD=1
else
  rm -f "$TMR_TMP"
fi
if [ "$NEED_RELOAD" = "1" ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
if [ "` + bootAction + `" = "enable" ]; then
  systemctl is-enabled --quiet vpsladder-share-guard.service 2>/dev/null || systemctl enable vpsladder-share-guard.service >/dev/null 2>&1 || true
else
  systemctl is-enabled --quiet vpsladder-share-guard.service 2>/dev/null && systemctl disable vpsladder-share-guard.service >/dev/null 2>&1 || true
fi
if [ "` + timerAction + `" = "enable" ]; then
  systemctl is-active --quiet vpsladder-share-guard.timer 2>/dev/null || systemctl enable --now vpsladder-share-guard.timer >/dev/null 2>&1 || true
else
  if systemctl is-active --quiet vpsladder-share-guard.timer 2>/dev/null || systemctl is-enabled --quiet vpsladder-share-guard.timer 2>/dev/null; then
    systemctl disable --now vpsladder-share-guard.timer >/dev/null 2>&1 || true
  fi
fi
/usr/local/libexec/vpsladder/share-guard.sh || exit $?
printf 'TIMER_ACTIVE=%s\n' "$(systemctl is-active vpsladder-share-guard.timer 2>/dev/null || echo inactive)"
printf '__USAGE_BEGIN__\n'
if [ -f ` + RemoteShareUsagePath + ` ]; then cat ` + RemoteShareUsagePath + `; fi
printf '__USAGE_END__\n'
`
	out, err := c.RunScript(script, 45*time.Second, nil)
	if err != nil {
		// 极简环境若无 base64（退出码 19），才回退走普通上传后再执行；规则下发失败（如 31/32/33）直接向上报错
		if strings.Contains(err.Error(), "退出码 19") {
			if _, mErr := c.Run("mkdir -p /usr/local/libexec/vpsladder", 15*time.Second, nil); mErr == nil {
				if uErr := c.Upload(RemoteShareGuardPath, []byte(shareGuardScript), "0700"); uErr == nil {
					out, err = c.RunScript(script, 45*time.Second, nil)
				}
			}
		}
		if err != nil {
			return "none", false, nil, fmt.Errorf("执行远端分享守护脚本失败：%w", err)
		}
	}

	backend = "none"
	inUsage := false
	var usageBuf strings.Builder
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "__USAGE_BEGIN__":
			inUsage = true
		case trimmed == "__USAGE_END__":
			inUsage = false
		case inUsage:
			usageBuf.WriteString(line)
			usageBuf.WriteByte('\n')
		case strings.HasPrefix(trimmed, "BACKEND="):
			backend = strings.TrimPrefix(trimmed, "BACKEND=")
		case strings.HasPrefix(trimmed, "TIMER_ACTIVE="):
			timerActive = strings.TrimPrefix(trimmed, "TIMER_ACTIVE=") == "active"
		}
	}
	return backend, timerActive, ParseShareUsageTSV(usageBuf.String()), nil
}

// SyncServerConfig 将主节点与已启用分享统一渲染成完整 config.json，校验、备份、原子替换并重载 sing-box（失败自动回滚）。
func SyncServerConfig(c *sshx.Client, p model.Plan, shares []model.ShareRecord) error {
	cfg, err := BuildServerConfig(p, shares)
	if err != nil {
		return err
	}
	layout := p.EffectiveLayout()
	cfgPath, newCfgPath, binPath := remotePathsFor(layout)
	unitName := "vpsladder-sing-box"
	// V10: 分享同步备份使用独立前缀，避免在纯 vpsladder legacy 节点上污染 config.json.* 触发误导性的历史接管提示
	bakPrefix := "/etc/vpsladder/backup/vpsladder-sync-config.json"
	if layout == model.LayoutLegacy {
		unitName = "sing-box"
		bakPrefix = "/etc/vpsladder/backup/sync-config.json"
	}
	if err := c.Upload(newCfgPath, cfg, "0600"); err != nil {
		return fmt.Errorf("上传服务端配置失败：%w", err)
	}

	script := fmt.Sprintf(`#!/bin/sh
set -u
TMP_LOG_DIR="$(umask 077 && mktemp -d /tmp/vpsladder-share.XXXXXX)"
trap 'rm -rf "$TMP_LOG_DIR"' EXIT
CHECK_LOG="$TMP_LOG_DIR/check.log"
SVC_LOG="$TMP_LOG_DIR/svc.log"
BIN="%s"
[ -x "$BIN" ] || BIN="$(command -v sing-box 2>/dev/null || true)"
if [ -z "$BIN" ]; then echo "sing-box 二进制不存在"; exit 20; fi
if ! "$BIN" check -c "%s" >"$CHECK_LOG" 2>&1; then
  cat "$CHECK_LOG"
  rm -f "%s"
  exit 21
fi
mkdir -p /etc/vpsladder/backup
chmod 700 /etc/vpsladder/backup
TS="$(date +%%s)"
OLD="%s.$TS"
if [ -f "%s" ]; then
  cp -a "%s" "$OLD" 2>/dev/null || true
fi
chmod 600 "%s"
if id -u sing-box >/dev/null 2>&1; then
  GRP="$(id -gn sing-box 2>/dev/null || true)"
  if [ -n "$GRP" ]; then
    chown "root:$GRP" "%s"
    chmod 640 "%s"
  fi
fi
mv -f "%s" "%s"
# 优先走 SIGHUP reload（需要 unit 含 ExecReload）；无 ExecReload 时自动回退 restart
systemctl reload-or-restart "%s" >"$SVC_LOG" 2>&1 || systemctl restart "%s" >"$SVC_LOG" 2>&1 || true
sleep 1
if ! systemctl is-active --quiet "%s"; then
  if [ -s "$SVC_LOG" ]; then
    tail -n 15 "$SVC_LOG" 2>/dev/null || true
  fi
  if [ -f "$OLD" ]; then
    cp -a "$OLD" "%s" 2>/dev/null || true
    systemctl restart "%s" >/dev/null 2>&1 || true
  fi
  journalctl -u "%s" --no-pager -n 20 2>/dev/null || true
  exit 22
fi
# SEC-07: 仅保留最近 5 份同步时间戳备份，绝不触碰 original.* 原件
ls -1t "%s."* 2>/dev/null | awk 'NR > 5 { print }' | while IFS= read -r f; do
  case "$f" in
    */original.*) continue ;;
  esac
  rm -f "$f"
done
`, binPath, newCfgPath, newCfgPath, bakPrefix, cfgPath, cfgPath, newCfgPath, newCfgPath, newCfgPath, newCfgPath, cfgPath, unitName, unitName, unitName, cfgPath, unitName, unitName, bakPrefix)

	if out, err := c.RunScript(script, 60*time.Second, nil); err != nil {
		return fmt.Errorf("应用服务端分享配置失败（已回滚）：%v %s", err, strings.TrimSpace(out))
	}
	return nil
}

// SyncShareFirewallPorts 在 ufw / firewalld 中放行新增分享端口并回收已删除分享端口。
func SyncShareFirewallPorts(c *sshx.Client, addPorts, removePorts []string) error {
	if len(addPorts) == 0 && len(removePorts) == 0 {
		return nil
	}
	var b strings.Builder
	b.WriteString("#!/bin/sh\nset -u\nRELOAD_FWD=0\n")
	for _, entry := range addPorts {
		if !validPortProto(entry) {
			continue
		}
		fmt.Fprintf(&b, `if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'Status: active'; then ufw allow "%s" >/dev/null 2>&1 || true; fi`+"\n", entry)
		fmt.Fprintf(&b, `if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null | grep -q running; then firewall-cmd --add-port="%s" >/dev/null 2>&1 || true; firewall-cmd --permanent --add-port="%s" >/dev/null 2>&1 || true; RELOAD_FWD=1; fi`+"\n", entry, entry)
	}
	for _, entry := range removePorts {
		if !validPortProto(entry) {
			continue
		}
		fmt.Fprintf(&b, `if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'Status: active'; then ufw delete allow "%s" >/dev/null 2>&1 || true; fi`+"\n", entry)
		fmt.Fprintf(&b, `if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null | grep -q running; then firewall-cmd --remove-port="%s" >/dev/null 2>&1 || true; firewall-cmd --permanent --remove-port="%s" >/dev/null 2>&1 || true; RELOAD_FWD=1; fi`+"\n", entry, entry)
	}
	b.WriteString(`if [ "$RELOAD_FWD" = "1" ]; then firewall-cmd --reload >/dev/null 2>&1 || true; fi` + "\n")
	_, err := c.RunScript(b.String(), 30*time.Second, nil)
	return err
}

func validPortProto(entry string) bool {
	parts := strings.SplitN(entry, "/", 2)
	if len(parts) != 2 || (parts[1] != "tcp" && parts[1] != "udp") {
		return false
	}
	p, err := strconv.Atoi(parts[0])
	return err == nil && p >= 1 && p <= 65535
}

// ListRemoteListeningPorts 读取远端当前监听端口（如 "443/tcp"、"20001/udp"）供端口池分配器避让。
func ListRemoteListeningPorts(c *sshx.Client) ([]string, error) {
	script := `if command -v ss >/dev/null 2>&1; then
  ss -H -lntu 2>/dev/null | awk '{print $1" "$5}' | while read -r pr addr; do
    port="${addr##*:}"
    case "$port" in ''|*[!0-9]*) continue ;; esac
    printf '%s/%s\n' "$port" "$pr"
  done | sort -u
fi`
	out, err := c.RunScript(script, 20*time.Second, nil)
	if err != nil {
		return nil, err
	}
	var ports []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			ports = append(ports, line)
		}
	}
	return ports, nil
}

// RemoteConfigHasShareInbound 检查远端 sing-box config.json 中是否已包含指定分享的入站标签（V7）。
// 仅当入站缺失时，恢复操作才需要重载 sing-box；若入站仍在，直接由 guard 解除 drop 即可零中断恢复。
func RemoteConfigHasShareInbound(c *sshx.Client, layout string, shareID string) (bool, error) {
	cfgPath, _, _ := remotePathsFor(layout)
	cmd := fmt.Sprintf(`if [ -f %q ] && grep -qF '"vpsladder-share-%s-' %q; then echo YES; else echo NO; fi`, cfgPath, shareID, cfgPath)
	out, err := c.Run(cmd, 15*time.Second, nil)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(out) == "YES", nil
}
