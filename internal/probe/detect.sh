#!/bin/sh
# vpsladder 远端环境探测：只读取事实，不修改任何文件。
LC_ALL=C
export LC_ALL
emit() { printf '%s=%s\n' "$1" "$2"; }

if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
fi
emit OS_ID "${ID:-unknown}"
emit OS_VERSION "${VERSION_ID:-}"
emit OS_NAME "${PRETTY_NAME:-${NAME:-unknown}}"
emit ARCH "$(uname -m 2>/dev/null)"
emit KERNEL "$(uname -r 2>/dev/null)"

if [ -d /run/systemd/system ]; then emit SYSTEMD yes; else emit SYSTEMD no; fi
if [ "$(id -u 2>/dev/null)" = "0" ]; then emit ROOT yes; else emit ROOT no; fi

if [ "${ID:-}" = "alpine" ]; then
  PM=apk
elif command -v apt-get >/dev/null 2>&1; then
  PM=apt
elif command -v dnf >/dev/null 2>&1; then
  PM=dnf
elif command -v yum >/dev/null 2>&1; then
  PM=yum
elif command -v pacman >/dev/null 2>&1; then
  PM=pacman
elif command -v zypper >/dev/null 2>&1; then
  PM=zypper
else
  PM=unknown
fi
emit PM "$PM"

for c in curl openssl ss nginx; do
  if command -v "$c" >/dev/null 2>&1; then emit "HAS_$c" yes; else emit "HAS_$c" no; fi
done

if command -v awk >/dev/null 2>&1 && [ -r /proc/meminfo ]; then
  emit MEM_MB "$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null)"
fi
emit DISK_FREE_MB "$(df -Pk / 2>/dev/null | awk 'NR==2 {printf "%d", $4/1024}')"

VIRT=""
if command -v systemd-detect-virt >/dev/null 2>&1; then
  VIRT="$(systemd-detect-virt 2>/dev/null)"
fi
if [ -z "$VIRT" ] && [ -r /sys/class/dmi/id/product_name ]; then
  VIRT="$(tr -d '\n' < /sys/class/dmi/id/product_name 2>/dev/null)"
fi
emit VIRT "${VIRT:-unknown}"

LOCAL4=""
if command -v ip >/dev/null 2>&1; then
  LOCAL4="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
fi
emit LOCAL_IPV4 "$LOCAL4"

PUB4=""
if command -v curl >/dev/null 2>&1; then
  for u in https://api.ipify.org https://ifconfig.me/ip https://ip.sb; do
    PUB4="$(curl -4 -fsS --connect-timeout 5 --max-time 8 "$u" 2>/dev/null | tr -d '[:space:]')"
    [ -n "$PUB4" ] && break
  done
fi
emit PUBLIC_IPV4 "$PUB4"

PUB6=""
if command -v curl >/dev/null 2>&1; then
  PUB6="$(curl -6 -fsS --connect-timeout 5 --max-time 8 https://api64.ipify.org 2>/dev/null | tr -d '[:space:]')"
fi
emit PUBLIC_IPV6 "$PUB6"

if command -v ip >/dev/null 2>&1 && ip -6 addr show scope global 2>/dev/null | grep -q 'inet6 '; then
  emit IPV6_GLOBAL yes
else
  emit IPV6_GLOBAL no
fi

if [ -n "$PUB4" ] && [ -n "$LOCAL4" ] && [ "$PUB4" != "$LOCAL4" ]; then
  emit NAT_LIKELY yes
else
  emit NAT_LIKELY no
fi

# 443 端口占用（TCP / UDP 分开看，REALITY 与 Hysteria2 各占一半）
BUSY_TCP=no
BUSY_UDP=no
if command -v ss >/dev/null 2>&1; then
  if ss -H -lnt 2>/dev/null | awk '{print $4}' | grep -Eq '[:.]443$'; then BUSY_TCP=yes; fi
  if ss -H -lnu 2>/dev/null | awk '{print $4}' | grep -Eq '[:.]443$'; then BUSY_UDP=yes; fi
elif command -v netstat >/dev/null 2>&1; then
  if netstat -lnt 2>/dev/null | awk '{print $4}' | grep -Eq '[:.]443$'; then BUSY_TCP=yes; fi
  if netstat -lnu 2>/dev/null | awk '{print $4}' | grep -Eq '[:.]443$'; then BUSY_UDP=yes; fi
fi
emit TCP443_BUSY "$BUSY_TCP"
emit UDP443_BUSY "$BUSY_UDP"

SB=""
if command -v sing-box >/dev/null 2>&1; then
  SB="$(command -v sing-box)"
fi
emit SINGBOX_PATH "$SB"
if [ -n "$SB" ]; then
  emit SINGBOX_VERSION "$("$SB" version 2>/dev/null | head -n 1)"
else
  emit SINGBOX_VERSION ""
fi

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'Status: active'; then
  emit UFW_ACTIVE yes
else
  emit UFW_ACTIVE no
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null | grep -q running; then
  emit FIREWALLD_ACTIVE yes
else
  emit FIREWALLD_ACTIVE no
fi

# 已有的 sing-box 配置与 unit（含 /lib 和 /usr/lib 下的发行版默认 unit）
if [ -f /etc/sing-box/config.json ]; then emit EXIST_CONFIG yes; else emit EXIST_CONFIG no; fi
UNIT_PATH=""
for up in /etc/systemd/system/sing-box.service /lib/systemd/system/sing-box.service /usr/lib/systemd/system/sing-box.service; do
  if [ -f "$up" ]; then UNIT_PATH="$up"; break; fi
done
if [ -n "$UNIT_PATH" ]; then emit EXIST_UNIT yes; else emit EXIST_UNIT no; fi
emit EXIST_UNIT_PATH "$UNIT_PATH"

UNIT_OWNED=no
if [ -f /etc/systemd/system/sing-box.service ] && grep -q 'managed by vpsladder' /etc/systemd/system/sing-box.service 2>/dev/null; then
  UNIT_OWNED=yes
fi
emit UNIT_OWNED_BY_VPSLADDER "$UNIT_OWNED"

# 本工具独立共存布局检测（/etc/vpsladder/config.json + vpsladder-sing-box.service + 专用二进制）
# 仅将非空有效文件计为受管产物，并显式输出 VPSLADDER_UNIT_VALID（要求非空 + managed by vpsladder + ExecStart=），防止 0 字节半成品误判（F1）
EXIST_VL_CFG=no
EXIST_VL_UNIT=no
EXIST_VL_STATE=no
VL_UNIT_VALID=no
[ -s /etc/vpsladder/config.json ] && EXIST_VL_CFG=yes
if [ -s /etc/systemd/system/vpsladder-sing-box.service ] && \
   grep -q 'managed by vpsladder' /etc/systemd/system/vpsladder-sing-box.service 2>/dev/null && \
   grep -q '^ExecStart=' /etc/systemd/system/vpsladder-sing-box.service 2>/dev/null; then
  EXIST_VL_UNIT=yes
  VL_UNIT_VALID=yes
fi
[ -s /etc/vpsladder/state.json ] && EXIST_VL_STATE=yes
emit EXIST_VPSLADDER_CONFIG "$EXIST_VL_CFG"
emit EXIST_VPSLADDER_UNIT "$EXIST_VL_UNIT"
emit EXIST_VPSLADDER_STATE "$EXIST_VL_STATE"
emit VPSLADDER_UNIT_VALID "$VL_UNIT_VALID"

EXIST_BAK=no
for f in /etc/vpsladder/backup/original.config.json /etc/vpsladder/backup/original.sing-box.service /etc/vpsladder/backup/config.json.* /etc/vpsladder/backup/sing-box.service.*; do
  if [ -f "$f" ]; then EXIST_BAK=yes; break; fi
done
emit EXIST_BACKUP "$EXIST_BAK"

VL_LAYOUT=none
if [ "$EXIST_VL_UNIT" = "yes" ] || [ "$EXIST_VL_CFG" = "yes" ] || { [ "$EXIST_VL_STATE" = "yes" ] && grep -q '"layout":"isolated"' /etc/vpsladder/state.json 2>/dev/null; }; then
  VL_LAYOUT=isolated
elif [ "$UNIT_OWNED" = "yes" ]; then
  VL_LAYOUT=legacy
fi
emit VPSLADDER_LAYOUT "$VL_LAYOUT"

emit CURRENT_BBR "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)"

# 仅当远端确实处于本工具受管布局时，才把上次占用的端口作为可复用端口；避免他人接管后误复用他人端口
if [ "$VL_LAYOUT" != "none" ] && [ -f /etc/vpsladder/state.json ]; then
  sp="$(sed -n 's/.*"ports":"\([^"]*\)".*/\1/p' /etc/vpsladder/state.json 2>/dev/null)"
  [ -n "$sp" ] && printf 'STATEPORTS=%s\n' "$sp"
fi

for b in sing-box xray v2ray hysteria hysteria2 tuic naive trojan ss-server sslocal mihomo clash; do
  p="$(command -v "$b" 2>/dev/null)"
  [ -n "$p" ] && printf 'PROXYBIN_%s=%s\n' "$b" "$p"
done

if command -v systemctl >/dev/null 2>&1; then
  systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null |
    awk '{print $1}' |
    grep -Ei 'sing-box|xray|v2ray|hysteria|tuic|naive|trojan|shadowsocks|clash|mihomo' |
    while IFS= read -r u; do printf 'RUNUNIT_%s=yes\n' "$u"; done
fi

if command -v ss >/dev/null 2>&1; then
  ss -H -lntu 2>/dev/null | awk '{print $1" "$5}' |
    while read -r proto addr; do
      # 双栈监听（[::]:8443）同样是占用，必须一并识别
      port="${addr##*:}"
      case "$port" in
        ''|*[!0-9]*) continue ;;
      esac
      printf 'LISTEN_%s/%s=yes\n' "$port" "$proto"
    done | sort -u
fi

emit DONE yes
