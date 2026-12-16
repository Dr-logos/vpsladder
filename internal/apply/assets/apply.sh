#!/bin/sh
# vpsladder 应用：校验并原子替换配置、重启服务、放行端口、可选开启 BBR。
# 默认使用独立共存布局（/etc/vpsladder/config.json + vpsladder-sing-box.service + /usr/local/bin/vpsladder-sing-box），
# 绝不修改远端已有的 /etc/sing-box 与 sing-box.service；旧版托管节点按 legacy 布局平滑兼容。
set -u
emit() { printf '__LADDER__|%s|%s|%s\n' "$1" "$2" "$3"; }
fail() { emit error "$1" "$2"; exit "$3"; }

# SEC-02: 使用 0700 临时目录存放运行期日志并在退出时清理，避免 root 向公共 /tmp 写固定文件名（CWE-377）
TMP_LOG_DIR="$(umask 077 && mktemp -d /tmp/vpsladder-apply.XXXXXX)"
trap 'rm -rf "$TMP_LOG_DIR"' EXIT
CHECK_LOG="$TMP_LOG_DIR/check.log"
SVC_LOG="$TMP_LOG_DIR/service.log"

# SEC-07: 按前缀仅保留最新 N 份时间戳备份，绝不触碰 original.* 原件备份
prune_backups() {
  prefix="$1"
  keep="${2:-5}"
  ls -1t "${prefix}."* 2>/dev/null | awk -v k="$keep" 'NR > k { print }' | while IFS= read -r f; do
    case "$f" in
      */original.*) continue ;;
    esac
    rm -f "$f"
  done
}

LAYOUT="__LAYOUT__"
if [ "$LAYOUT" = "legacy" ]; then
  UNIT_NAME="sing-box"
  UNIT_FILE="/etc/systemd/system/sing-box.service"
  CFG_PATH="/etc/sing-box/config.json"
  CFG_NEW="/etc/sing-box/config.json.new"
  BAK_CFG_PREFIX="/etc/vpsladder/backup/config.json"
  BAK_UNIT_PREFIX="/etc/vpsladder/backup/sing-box.service"
  BIN="$(command -v sing-box 2>/dev/null || true)"
else
  LAYOUT="isolated"
  UNIT_NAME="vpsladder-sing-box"
  UNIT_FILE="/etc/systemd/system/vpsladder-sing-box.service"
  CFG_PATH="/etc/vpsladder/config.json"
  CFG_NEW="/etc/vpsladder/config.json.new"
  BAK_CFG_PREFIX="/etc/vpsladder/backup/vpsladder-config.json"
  BAK_UNIT_PREFIX="/etc/vpsladder/backup/vpsladder-sing-box.service"
  BIN=""
  if [ -x /usr/local/bin/vpsladder-sing-box ]; then
    BIN="/usr/local/bin/vpsladder-sing-box"
  fi
fi
[ -n "$BIN" ] || fail 50 "sing-box 未安装，无法继续" 20

emit progress 50 "准备低权服务账号与 systemd 单元（$UNIT_NAME）"
SVC_USER_LINES=""
SVC_GROUP=""
if ! id -u sing-box >/dev/null 2>&1; then
  NOLOGIN="$(command -v nologin 2>/dev/null || echo /usr/sbin/nologin)"
  useradd --system --user-group --no-create-home --shell "$NOLOGIN" sing-box 2>/dev/null || \
    adduser --system --group --no-create-home --shell "$NOLOGIN" sing-box 2>/dev/null || true
fi
if id -u sing-box >/dev/null 2>&1; then
  SVC_GROUP="$(id -gn sing-box 2>/dev/null || true)"
fi
if [ -n "$SVC_GROUP" ]; then
  SVC_USER_LINES="User=sing-box
Group=$SVC_GROUP"
fi

TS="$(date +%s)"
mkdir -p /etc/vpsladder/backup /etc/vpsladder/cert
chmod 700 /etc/vpsladder/backup

# legacy 接管场景：仅在原有 sing-box 并非由 vpsladder 管理时，一次性留存“原件”（之后重部署绝不覆盖），供卸载精准还原（H1）
TOOK_OVER="false"
if [ "$LAYOUT" = "legacy" ]; then
  WAS_FOREIGN="no"
  if [ -f /etc/systemd/system/sing-box.service ] && ! grep -q 'managed by vpsladder' /etc/systemd/system/sing-box.service 2>/dev/null; then
    WAS_FOREIGN="yes"
  elif [ -f /etc/sing-box/config.json ] && [ ! -f /etc/vpsladder/state.json ] && [ ! -f /etc/systemd/system/sing-box.service ]; then
    WAS_FOREIGN="yes"
  fi
  if [ "$WAS_FOREIGN" = "yes" ]; then
    if [ -f /etc/sing-box/config.json ] && [ ! -f /etc/vpsladder/backup/original.config.json ]; then
      cp -a /etc/sing-box/config.json /etc/vpsladder/backup/original.config.json 2>/dev/null || true
    fi
    if [ -f /etc/systemd/system/sing-box.service ] && [ ! -f /etc/vpsladder/backup/original.sing-box.service ]; then
      cp -a /etc/systemd/system/sing-box.service /etc/vpsladder/backup/original.sing-box.service 2>/dev/null || true
    fi
  fi
  if [ -f /etc/vpsladder/backup/original.config.json ] || [ -f /etc/vpsladder/backup/original.sing-box.service ]; then
    TOOK_OVER="true"
  fi
fi

UNIT_BAK=""
if [ -f "$UNIT_FILE" ]; then
  UNIT_BAK="${BAK_UNIT_PREFIX}.${TS}"
  cp -a "$UNIT_FILE" "$UNIT_BAK" 2>/dev/null || UNIT_BAK=""
fi
cat >"${UNIT_FILE}.new" <<UNIT
[Unit]
Description=sing-box (managed by vpsladder, layout=$LAYOUT)
Documentation=https://sing-box.sagernet.org
After=network-online.target nss-lookup.target vpsladder-share-guard.service
Wants=network-online.target

[Service]
Type=simple
$SVC_USER_LINES
__GOMEMLIMIT_LINE__ExecStart=$BIN run -c $CFG_PATH
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=5s
LimitNOFILE=65535
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT
if [ ! -s "${UNIT_FILE}.new" ] || ! grep -q '^ExecStart=' "${UNIT_FILE}.new" 2>/dev/null; then
  rm -f "${UNIT_FILE}.new"
  fail 52 "生成 systemd 单元文件失败（内容为空或缺少 ExecStart）" 20
fi
chmod 644 "${UNIT_FILE}.new"

emit progress 58 "校验 sing-box 配置"
if ! "$BIN" check -c "$CFG_NEW" >"$CHECK_LOG" 2>&1; then
  tail -n 25 "$CHECK_LOG" | while IFS= read -r l; do emit log 58 "$l"; done
  rm -f "${UNIT_FILE}.new"
  fail 58 "配置未通过 sing-box check，已放弃覆盖" 21
fi
emit log 58 "配置语法检查通过"

emit progress 62 "落地配置与单元"
mv -f "${UNIT_FILE}.new" "$UNIT_FILE"

emit progress 66 "原子替换配置"
OLD="${BAK_CFG_PREFIX}.${TS}"
if [ -f "$CFG_PATH" ]; then
  cp -a "$CFG_PATH" "$OLD" 2>/dev/null || true
fi
chmod 600 "$CFG_NEW"
if [ -n "$SVC_GROUP" ]; then
  chown "root:$SVC_GROUP" "$CFG_NEW"
  chmod 640 "$CFG_NEW"
  mkdir -p /etc/vpsladder/backup /etc/vpsladder/cert
  chmod 700 /etc/vpsladder/backup
  chown "root:$SVC_GROUP" /etc/vpsladder /etc/vpsladder/cert
  chmod 750 /etc/vpsladder /etc/vpsladder/cert
  if [ -f /etc/vpsladder/cert/server.key ]; then
    chown "root:$SVC_GROUP" /etc/vpsladder/cert/server.key
    chmod 640 /etc/vpsladder/cert/server.key
  fi
fi
mv -f "$CFG_NEW" "$CFG_PATH"

emit progress 72 "重启 $UNIT_NAME"
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl enable "$UNIT_NAME" >/dev/null 2>&1 || true
systemctl restart "$UNIT_NAME" >"$SVC_LOG" 2>&1 || true
sleep 2
if ! systemctl is-active --quiet "$UNIT_NAME"; then
  if [ -s "$SVC_LOG" ]; then
    tail -n 20 "$SVC_LOG" | while IFS= read -r l; do emit log 72 "$l"; done
  fi
  systemctl status "$UNIT_NAME" --no-pager -n 10 2>&1 | tail -n 15 | while IFS= read -r l; do emit log 72 "$l"; done
  journalctl -u "$UNIT_NAME" --no-pager -n 25 2>/dev/null | while IFS= read -r l; do emit log 72 "$l"; done
  if [ -f "$OLD" ]; then
    emit log 72 "服务启动失败，正在回滚到上一份配置"
    cp -a "$OLD" "$CFG_PATH"
    if [ -n "$UNIT_BAK" ] && [ -f "$UNIT_BAK" ]; then
      emit log 72 "同时还原 systemd 单元"
      cp -a "$UNIT_BAK" "$UNIT_FILE"
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    systemctl restart "$UNIT_NAME" >/dev/null 2>&1 || true
    sleep 1
  fi
  fail 72 "$UNIT_NAME 未能启动" 22
fi
emit log 72 "$UNIT_NAME 运行中（布局：$LAYOUT）"
prune_backups "$BAK_CFG_PREFIX" 5
prune_backups "$BAK_UNIT_PREFIX" 5

emit progress 80 "放行防火墙端口"
for entry in __PORTS__; do
  port="${entry%%/*}"
  proto="${entry##*/}"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'Status: active'; then
    ufw allow "$port/$proto" >/dev/null 2>&1 || true
    emit log 80 "ufw allow $port/$proto"
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null | grep -q running; then
    firewall-cmd --add-port="$port/$proto" >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port="$port/$proto" >/dev/null 2>&1 || true
    emit log 80 "firewalld add-port $port/$proto"
  fi
done
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null | grep -q running; then
  firewall-cmd --reload >/dev/null 2>&1 || true
fi

if [ "__BBR__" = "yes" ]; then
  emit progress 86 "检查 BBR"
  CUR="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)"
  if [ "$CUR" != "bbr" ]; then
    printf 'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n' >/etc/sysctl.d/99-vpsladder-bbr.conf 2>/dev/null || true
    sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-vpsladder-bbr.conf >/dev/null 2>&1 || true
    emit log 86 "已写入 /etc/sysctl.d/99-vpsladder-bbr.conf 并应用全局 BBR"
  fi
  emit log 86 "拥塞控制算法：$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo unknown)"
else
  emit log 86 "已跳过系统 BBR 修改（保持服务器原拥塞控制设置）"
fi

emit progress 90 "写入本地状态"
cat >/etc/vpsladder/state.json <<STATE
{"name":"__NAME__","layout":"$LAYOUT","unit":"$UNIT_NAME","config":"$CFG_PATH","took_over":$TOOK_OVER,"ports":"__PORTS__","updated":$TS,"singbox":"$("$BIN" version 2>/dev/null | head -n 1)"}
STATE
chmod 600 /etc/vpsladder/state.json

emit progress 94 "复查监听"
for entry in __PORTS__; do
  port="${entry%%/*}"
  proto="${entry##*/}"
  # ss -lntup 第 1 列是协议、第 5 列是本地地址
  ss -lntup 2>/dev/null | awk -v p=":$port" -v pr="$proto" '$1 == pr && $5 ~ p"$" {print}' | while IFS= read -r l; do emit log 94 "$l"; done
done

emit result 100 "部署完成"
