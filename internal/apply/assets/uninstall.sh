#!/bin/sh
# vpsladder 卸载：
# - 同步清理 v1.5.0 受控分享守护（vpsladder-share-guard.timer/.service、nft/iptables 计数与阻断规则、shares.json 等）；
# - 独立共存布局（vpsladder-sing-box.service）：仅清理本工具自身文件与独立内核，绝不动 /etc/sing-box 与 sing-box.service；
# - 旧版布局（sing-box.service）：仅当存在明确标记的接管原件（original.config.json / original.sing-box.service）时
#   自动还原并重启原服务；存在无标记的历史时间戳备份时，--purge 保守保留 /etc/sing-box、备份目录与 sing-box 账号（B2）。
set -u
emit() { printf '__LADDER__|%s|%s|%s\n' "$1" "$2" "$3"; }

has_foreign_singbox() {
  if [ -f /etc/sing-box/config.json ]; then return 0; fi
  for up in /etc/systemd/system/sing-box.service /lib/systemd/system/sing-box.service /usr/lib/systemd/system/sing-box.service; do
    if [ -f "$up" ]; then return 0; fi
  done
  return 1
}

has_original_backup() {
  [ -f /etc/vpsladder/backup/original.config.json ] || [ -f /etc/vpsladder/backup/original.sing-box.service ]
}

has_timestamp_backup() {
  for f in /etc/vpsladder/backup/config.json.* /etc/vpsladder/backup/sing-box.service.*; do
    if [ -f "$f" ]; then return 0; fi
  done
  return 1
}

cleanup_share_guard() {
  # 清理受控分享定时器、开机自启守护服务、内核计数表/链与防火墙分享端口规则
  systemctl stop vpsladder-share-guard.timer vpsladder-share-guard.service >/dev/null 2>&1 || true
  systemctl disable vpsladder-share-guard.timer vpsladder-share-guard.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/vpsladder-share-guard.timer /etc/systemd/system/vpsladder-share-guard.service
  rm -f /usr/local/libexec/vpsladder/share-guard.sh
  rmdir /usr/local/libexec/vpsladder 2>/dev/null || true

  if [ -f /etc/vpsladder/share-limits.tsv ]; then
    MAIN_PORTS=""
    if [ -f /etc/vpsladder/state.json ]; then
      MAIN_PORTS="$(sed -n 's/.*"ports":"\([^"]*\)".*/\1/p' /etc/vpsladder/state.json 2>/dev/null || true)"
    fi
    while IFS="$(printf '\t')" read -r sid sport htcp hudp _rest; do
      case "$sport" in ''|*[!0-9]*) continue ;; esac
      for pair in "tcp:$htcp" "udp:$hudp"; do
        pr="${pair%%:*}"
        on="${pair##*:}"
        [ "$on" = "1" ] || continue
        case " $MAIN_PORTS " in
          *" $sport/$pr "*) continue ;;
        esac
        if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'Status: active'; then
          ufw delete allow "$sport/$pr" >/dev/null 2>&1 || true
        fi
        if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null | grep -q running; then
          firewall-cmd --remove-port="$sport/$pr" >/dev/null 2>&1 || true
          firewall-cmd --permanent --remove-port="$sport/$pr" >/dev/null 2>&1 || true
        fi
      done
    done < /etc/vpsladder/share-limits.tsv
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null | grep -q running; then
      firewall-cmd --reload >/dev/null 2>&1 || true
    fi
  fi

  if command -v nft >/dev/null 2>&1; then
    nft delete table inet vpsladder >/dev/null 2>&1 || true
  fi
  for ipt in iptables ip6tables; do
    if command -v "$ipt" >/dev/null 2>&1; then
      "$ipt" -D INPUT -j VPSLADDER_IN >/dev/null 2>&1 || true
      "$ipt" -D OUTPUT -j VPSLADDER_OUT >/dev/null 2>&1 || true
      "$ipt" -F VPSLADDER_IN >/dev/null 2>&1 || true
      "$ipt" -X VPSLADDER_IN >/dev/null 2>&1 || true
      "$ipt" -F VPSLADDER_OUT >/dev/null 2>&1 || true
      "$ipt" -X VPSLADDER_OUT >/dev/null 2>&1 || true
    fi
  done

  rm -f /etc/vpsladder/shares.json /etc/vpsladder/share-limits.tsv /etc/vpsladder/share-usage.tsv
  rm -rf /run/vpsladder
}

cleanup_share_guard

# 1. 独立共存布局卸载（vpsladder-sing-box）
if [ -f /etc/systemd/system/vpsladder-sing-box.service ] || [ -f /etc/vpsladder/config.json ]; then
  emit progress 15 "停止并移除独立服务 vpsladder-sing-box"
  systemctl stop vpsladder-sing-box >/dev/null 2>&1 || true
  systemctl disable vpsladder-sing-box >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/vpsladder-sing-box.service
  systemctl daemon-reload >/dev/null 2>&1 || true

  emit progress 55 "移除 vpsladder 配置（保留远端原有 sing-box）"
  rm -f /etc/vpsladder/config.json /etc/vpsladder/config.json.new /etc/vpsladder/state.json

  if [ "__PURGE__" = "yes" ]; then
    emit progress 80 "深度清理 vpsladder 独立组件"
    rm -f /usr/local/bin/vpsladder-sing-box
    rm -rf /etc/vpsladder/cert
    if [ -f /etc/sysctl.d/99-vpsladder-bbr.conf ]; then
      rm -f /etc/sysctl.d/99-vpsladder-bbr.conf
    fi
    if has_original_backup || has_timestamp_backup; then
      emit log 85 "检测到历史备份目录 /etc/vpsladder/backup，已保留未删除"
    else
      rm -rf /etc/vpsladder
    fi
    if ! has_foreign_singbox && id -u sing-box >/dev/null 2>&1; then
      userdel sing-box 2>/dev/null || deluser sing-box 2>/dev/null || true
      groupdel sing-box 2>/dev/null || true
    fi
  fi

  emit result 100 "独立服务卸载完成（未影响原有 sing-box）"
  exit 0
fi

# 2. 兼容旧版布局（sing-box.service）：仅当存在明确标记的接管原件时自动还原
emit progress 10 "停止旧版托管服务"
systemctl stop sing-box >/dev/null 2>&1 || true

ORIG_CFG="/etc/vpsladder/backup/original.config.json"
ORIG_UNIT="/etc/vpsladder/backup/original.sing-box.service"

if has_original_backup; then
  emit progress 45 "检测到接管前的原服务原件，正在还原原有 sing-box"
  if [ -f "$ORIG_CFG" ]; then
    cp -a "$ORIG_CFG" /etc/sing-box/config.json 2>/dev/null || true
    emit log 50 "已还原原配置：$ORIG_CFG -> /etc/sing-box/config.json"
  fi
  if [ -f "$ORIG_UNIT" ]; then
    cp -a "$ORIG_UNIT" /etc/systemd/system/sing-box.service 2>/dev/null || true
    emit log 55 "已还原原 unit：$ORIG_UNIT -> /etc/systemd/system/sing-box.service"
  fi
  rm -f /etc/vpsladder/state.json
  if [ "__PURGE__" = "yes" ]; then
    rm -rf /etc/vpsladder/cert
    rm -f /etc/sysctl.d/99-vpsladder-bbr.conf
    emit log 70 "已保留 /etc/vpsladder/backup 与原有 sing-box 二进制/账号，避免影响原服务"
  fi
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl restart sing-box >/dev/null 2>&1 || true
  emit result 100 "已卸载 vpsladder 并还原原有 sing-box 服务（原件保留在 /etc/vpsladder/backup）"
  exit 0
fi

# 3. 常规旧版节点卸载（无接管原件：彻底停止并移除，不误还原历史时间戳备份）
systemctl disable sing-box >/dev/null 2>&1 || true

emit progress 40 "移除 systemd 单元"
rm -f /etc/systemd/system/sing-box.service
systemctl daemon-reload >/dev/null 2>&1 || true

emit progress 60 "移除配置"
rm -f /etc/sing-box/config.json /etc/vpsladder/state.json

if has_timestamp_backup; then
  emit log 65 "发现历史时间戳备份（无原件标记，未自动还原）；如曾接管原有服务，请手工核对 /etc/vpsladder/backup/ 下最早一份"
fi

if [ "__PURGE__" = "yes" ]; then
  emit progress 80 "深度清理"
  if has_timestamp_backup; then
    # B2: 存在历史时间戳备份但无原件标记时保守处理，保留 /etc/sing-box、备份目录与 sing-box 系统账号，避免影响可能存在的手工恢复需求
    rm -rf /etc/vpsladder/cert
    if [ -f /etc/sysctl.d/99-vpsladder-bbr.conf ]; then
      rm -f /etc/sysctl.d/99-vpsladder-bbr.conf
    fi
    emit log 82 "存在历史时间戳备份，已保守保留 /etc/vpsladder/backup、/etc/sing-box 与 sing-box 系统账号"
  else
    rm -rf /etc/vpsladder /etc/sing-box
    if [ -f /usr/local/bin/sing-box ] && [ ! -f /usr/bin/sing-box ]; then
      rm -f /usr/local/bin/sing-box
    fi
    if [ -f /etc/sysctl.d/99-vpsladder-bbr.conf ]; then
      rm -f /etc/sysctl.d/99-vpsladder-bbr.conf
    fi
    if id -u sing-box >/dev/null 2>&1; then
      userdel sing-box 2>/dev/null || deluser sing-box 2>/dev/null || true
      groupdel sing-box 2>/dev/null || true
    fi
  fi
fi

emit result 100 "卸载完成"
