#!/bin/sh
# vpsladder 受控分享远端守护脚本（纯 POSIX sh + awk，零 jq/python 依赖）：
# - 作为唯一写者管理内核计数表/链、瞬时端口阻断（drop）与累计流量持久化（Delta 累加，重启不归零）；
# - 优先 nftables（table inet vpsladder + @share_tcp_ports/@share_udp_ports 集合，主节点流量 1 次查表直接跳过）；
# - 无 nft 时回退 iptables + ip6tables；两者均无时降级为 BACKEND=none（仅判到期，不计流量）。
set -u

LIMITS="/etc/vpsladder/share-limits.tsv"
USAGE="/etc/vpsladder/share-usage.tsv"
LOCK="/run/vpsladder-share-guard.lock"

mkdir -p /etc/vpsladder /run/vpsladder
chmod 700 /run/vpsladder 2>/dev/null || true

# 使用 flock 防止 systemd timer 与主控端手动触发并发竞争
if [ "${VPSLADDER_GUARD_LOCKED:-}" != "1" ] && command -v flock >/dev/null 2>&1; then
  VPSLADDER_GUARD_LOCKED=1 export VPSLADDER_GUARD_LOCKED
  exec flock -w 15 "$LOCK" "$0" "$@"
fi

BACKEND="none"
if command -v nft >/dev/null 2>&1 && nft list tables >/dev/null 2>&1; then
  BACKEND="nft"
elif command -v iptables >/dev/null 2>&1; then
  BACKEND="iptables"
fi

NOW="$(date +%s)"
TMP_DIR="$(mktemp -d /run/vpsladder/guard.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 没有任何分享时彻底清理表/链与状态文件，保持零开销
if [ ! -s "$LIMITS" ]; then
  if [ "$BACKEND" = "nft" ]; then
    nft delete table inet vpsladder >/dev/null 2>&1 || true
  elif [ "$BACKEND" = "iptables" ]; then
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
  fi
  : >"${USAGE}.tmp"
  chmod 600 "${USAGE}.tmp"
  mv -f "${USAGE}.tmp" "$USAGE"
  printf 'BACKEND=%s\n' "$BACKEND"
  exit 0
fi

# 1. 读取当前内核计数器快照（格式：id<TAB>cur_up<TAB>cur_down）
CUR_FILE="$TMP_DIR/cur.tsv"
: >"$CUR_FILE"

if [ "$BACKEND" = "nft" ]; then
  nft list counters table inet vpsladder 2>/dev/null | awk '
    /counter cnt_/ {
      name = $2
      sub(/^cnt_/, "", name)
      cur = name
    }
    /bytes [0-9]+/ && cur != "" {
      for (i = 1; i <= NF; i++) {
        if ($i == "bytes" && (i + 1) <= NF) {
          val = $(i + 1) + 0
          if (cur ~ /_(tcp|udp)_in$/) {
            id = cur
            sub(/_(tcp|udp)_in$/, "", id)
            gsub(/_/, "-", id)
            up[id] += val
            seen[id] = 1
          } else if (cur ~ /_(tcp|udp)_out$/) {
            id = cur
            sub(/_(tcp|udp)_out$/, "", id)
            gsub(/_/, "-", id)
            dn[id] += val
            seen[id] = 1
          }
          break
        }
      }
      cur = ""
    }
    END {
      for (id in seen) {
        printf "%s\t%.0f\t%.0f\n", id, up[id] + 0, dn[id] + 0
      }
    }
  ' >"$CUR_FILE"
elif [ "$BACKEND" = "iptables" ]; then
  {
    for ipt in iptables ip6tables; do
      if command -v "$ipt" >/dev/null 2>&1; then
        "$ipt" -L VPSLADDER_IN -nvx 2>/dev/null
        "$ipt" -L VPSLADDER_OUT -nvx 2>/dev/null
      fi
    done
  } | awk '
    /vpsladder-share:/ {
      bytes = $2 + 0
      for (i = 1; i <= NF; i++) {
        if ($i ~ /^vpsladder-share:/) {
          tok = $i
          sub(/^vpsladder-share:/, "", tok)
          n = split(tok, p, ":")
          if (n >= 2) {
            id = p[1]
            dir = p[2]
            seen[id] = 1
            if (dir == "in") up[id] += bytes
            else if (dir == "out") dn[id] += bytes
          }
        }
      }
    }
    END {
      for (id in seen) {
        printf "%s\t%.0f\t%.0f\n", id, up[id] + 0, dn[id] + 0
      }
    }
  ' >"$CUR_FILE"
fi

# 2. Delta 累加并判定每条分享的封禁状态（manual / expired / over_quota）
NEW_USAGE="$TMP_DIR/usage.tsv"
PLAN_FILE="$TMP_DIR/plan.tsv"
: >"$PLAN_FILE"
[ -f "$USAGE" ] || : >"$USAGE"

if ! awk -F '\t' -v OFS='\t' -v now="$NOW" -v backend="$BACKEND" -v plan_out="$PLAN_FILE" '
  FILENAME == ARGV[1] {
    # 旧 share-usage.tsv: id acc_up acc_down last_up last_down blocked reason
    if ($1 != "") {
      old_acc_up[$1] = $2 + 0
      old_acc_dn[$1] = $3 + 0
      old_last_up[$1] = $4 + 0
      old_last_dn[$1] = $5 + 0
    }
    next
  }
  FILENAME == ARGV[2] {
    # cur.tsv: id cur_up cur_down
    if ($1 != "") {
      cur_up[$1] = $2 + 0
      cur_dn[$1] = $3 + 0
    }
    next
  }
  {
    # share-limits.tsv: id port has_tcp has_udp enabled quota_bytes expires_at
    id = $1
    port = $2 + 0
    has_tcp = $3 + 0
    has_udp = $4 + 0
    enabled = $5 + 0
    quota = $6 + 0
    expires_at = $7 + 0
    if (id == "" || port < 1 || port > 65535) next

    cu = cur_up[id] + 0
    cd = cur_dn[id] + 0
    lu = old_last_up[id] + 0
    ld = old_last_dn[id] + 0

    du = (cu >= lu) ? (cu - lu) : cu
    dd = (cd >= ld) ? (cd - ld) : cd
    au = old_acc_up[id] + du
    ad = old_acc_dn[id] + dd
    tot = au + ad

    blocked = 0
    reason = ""
    if (enabled == 0) {
      blocked = 1
      reason = "manual"
    } else if (expires_at > 0 && now >= expires_at) {
      blocked = 1
      reason = "expired"
    } else if (backend != "none" && quota > 0 && tot >= quota) {
      blocked = 1
      reason = "over_quota"
    }

    printf "%s\t%.0f\t%.0f\t%.0f\t%.0f\t%d\t%s\n", id, au, ad, cu, cd, blocked, reason
    printf "%s\t%d\t%d\t%d\t%d\n", id, port, has_tcp, has_udp, blocked > plan_out
  }
' "$USAGE" "$CUR_FILE" "$LIMITS" >"$NEW_USAGE"; then
  echo "share-guard: awk 统计与配额判定失败，已中止以避免清空累计用量与封禁规则" >&2
  exit 31
fi

# 3. 下发内核计数与即时阻断规则（不重置既有命名计数器）
if [ "$BACKEND" = "nft" ]; then
  if ! nft list table inet vpsladder >/dev/null 2>&1; then
    if ! nft add table inet vpsladder; then
      echo "share-guard: 创建 nftables 表 inet vpsladder 失败，已中止" >&2
      exit 32
    fi
  fi
  if ! nft list chain inet vpsladder input >/dev/null 2>&1; then
    if ! nft add chain inet vpsladder input '{ type filter hook input priority -5; policy accept; }'; then
      echo "share-guard: 创建 nftables input 链失败，已中止" >&2
      exit 32
    fi
  fi
  if ! nft list chain inet vpsladder output >/dev/null 2>&1; then
    if ! nft add chain inet vpsladder output '{ type filter hook output priority -5; policy accept; }'; then
      echo "share-guard: 创建 nftables output 链失败，已中止" >&2
      exit 32
    fi
  fi

  # 幂等创建所需命名计数器（已存在则保留原计数）
  ACTIVE_KEYS="$TMP_DIR/active_keys.txt"
  : >"$ACTIVE_KEYS"
  TCP_PORTS=""
  UDP_PORTS=""
  while IFS="$(printf '\t')" read -r sid sport htcp hudp sblk; do
    case "$sid" in s-[0-9a-f]*) ;; *) continue ;; esac
    case "$sport" in ''|*[!0-9]*) continue ;; esac
    key="$(printf '%s' "$sid" | tr '-' '_')"
    if [ "$htcp" = "1" ]; then
      nft add counter inet vpsladder "cnt_${key}_tcp_in" 2>/dev/null || true
      nft add counter inet vpsladder "cnt_${key}_tcp_out" 2>/dev/null || true
      printf 'cnt_%s_tcp_in\ncnt_%s_tcp_out\n' "$key" "$key" >>"$ACTIVE_KEYS"
      TCP_PORTS="${TCP_PORTS}${TCP_PORTS:+, }$sport"
    fi
    if [ "$hudp" = "1" ]; then
      nft add counter inet vpsladder "cnt_${key}_udp_in" 2>/dev/null || true
      nft add counter inet vpsladder "cnt_${key}_udp_out" 2>/dev/null || true
      printf 'cnt_%s_udp_in\ncnt_%s_udp_out\n' "$key" "$key" >>"$ACTIVE_KEYS"
      UDP_PORTS="${UDP_PORTS}${UDP_PORTS:+, }$sport"
    fi
  done <"$PLAN_FILE"

  NFT_BATCH="$TMP_DIR/rules.nft"
  {
    printf 'flush chain inet vpsladder input\n'
    printf 'flush chain inet vpsladder output\n'
    # 入口端口集合粗筛：主节点端口与系统其他流量直接跳过，零经过分享规则
    if [ -n "$TCP_PORTS" ]; then
      printf 'add rule inet vpsladder input meta l4proto tcp tcp dport != { %s } return\n' "$TCP_PORTS"
      printf 'add rule inet vpsladder output meta l4proto tcp tcp sport != { %s } return\n' "$TCP_PORTS"
    else
      printf 'add rule inet vpsladder input meta l4proto tcp return\n'
      printf 'add rule inet vpsladder output meta l4proto tcp return\n'
    fi
    if [ -n "$UDP_PORTS" ]; then
      printf 'add rule inet vpsladder input meta l4proto udp udp dport != { %s } return\n' "$UDP_PORTS"
      printf 'add rule inet vpsladder output meta l4proto udp udp sport != { %s } return\n' "$UDP_PORTS"
    else
      printf 'add rule inet vpsladder input meta l4proto udp return\n'
      printf 'add rule inet vpsladder output meta l4proto udp return\n'
    fi
    printf 'add rule inet vpsladder input meta l4proto != { tcp, udp } return\n'
    printf 'add rule inet vpsladder output meta l4proto != { tcp, udp } return\n'

    while IFS="$(printf '\t')" read -r sid sport htcp hudp sblk; do
      case "$sid" in s-[0-9a-f]*) ;; *) continue ;; esac
      case "$sport" in ''|*[!0-9]*) continue ;; esac
      key="$(printf '%s' "$sid" | tr '-' '_')"
      if [ "$sblk" = "1" ]; then
        # V8: 阻断态仅 drop 不计费，避免客户端重试包拉高已暂停/超额分享的累计用量
        if [ "$htcp" = "1" ]; then
          printf 'add rule inet vpsladder input tcp dport %s drop\n' "$sport"
          printf 'add rule inet vpsladder output tcp sport %s drop\n' "$sport"
        fi
        if [ "$hudp" = "1" ]; then
          printf 'add rule inet vpsladder input udp dport %s drop\n' "$sport"
          printf 'add rule inet vpsladder output udp sport %s drop\n' "$sport"
        fi
      else
        if [ "$htcp" = "1" ]; then
          printf 'add rule inet vpsladder input tcp dport %s counter name cnt_%s_tcp_in\n' "$sport" "$key"
          printf 'add rule inet vpsladder output tcp sport %s counter name cnt_%s_tcp_out\n' "$sport" "$key"
        fi
        if [ "$hudp" = "1" ]; then
          printf 'add rule inet vpsladder input udp dport %s counter name cnt_%s_udp_in\n' "$sport" "$key"
          printf 'add rule inet vpsladder output udp sport %s counter name cnt_%s_udp_out\n' "$sport" "$key"
        fi
      fi
    done <"$PLAN_FILE"
  } >"$NFT_BATCH"

  if ! nft -f "$NFT_BATCH"; then
    echo "share-guard: nftables 规则批量下发失败，已中止以避免在未生效状态覆盖 share-usage.tsv" >&2
    exit 33
  fi

  # 清理已删除分享遗留的无引用命名计数器
  nft list counters table inet vpsladder 2>/dev/null | awk '/counter cnt_/ {print $2}' | while IFS= read -r cname; do
    if ! grep -qxF "$cname" "$ACTIVE_KEYS"; then
      nft delete counter inet vpsladder "$cname" 2>/dev/null || true
    fi
  done
elif [ "$BACKEND" = "iptables" ]; then
  IPT_TOOLS="iptables"
  if command -v ip6tables >/dev/null 2>&1 && ip6tables -L -n >/dev/null 2>&1; then
    IPT_TOOLS="iptables ip6tables"
  fi

  for ipt in $IPT_TOOLS; do
    if ! "$ipt" -L VPSLADDER_IN -n >/dev/null 2>&1; then
      if ! "$ipt" -N VPSLADDER_IN; then
        echo "share-guard: $ipt 创建 VPSLADDER_IN 链失败，已中止以避免在未生效状态覆盖 share-usage.tsv" >&2
        exit 34
      fi
    fi
    if ! "$ipt" -L VPSLADDER_OUT -n >/dev/null 2>&1; then
      if ! "$ipt" -N VPSLADDER_OUT; then
        echo "share-guard: $ipt 创建 VPSLADDER_OUT 链失败，已中止以避免在未生效状态覆盖 share-usage.tsv" >&2
        exit 34
      fi
    fi
    if ! "$ipt" -C INPUT -j VPSLADDER_IN >/dev/null 2>&1; then
      if ! "$ipt" -I INPUT 1 -j VPSLADDER_IN; then
        echo "share-guard: $ipt 挂接 INPUT -> VPSLADDER_IN 失败，已中止以避免在未生效状态覆盖 share-usage.tsv" >&2
        exit 34
      fi
    fi
    if ! "$ipt" -C OUTPUT -j VPSLADDER_OUT >/dev/null 2>&1; then
      if ! "$ipt" -I OUTPUT 1 -j VPSLADDER_OUT; then
        echo "share-guard: $ipt 挂接 OUTPUT -> VPSLADDER_OUT 失败，已中止以避免在未生效状态覆盖 share-usage.tsv" >&2
        exit 34
      fi
    fi

    # V2: 用 --line-numbers 按行号从大到小删除已删分享的规则，避免 iptables -S 双引号注释在参数展开时匹配失败
    for chain in VPSLADDER_IN VPSLADDER_OUT; do
      "$ipt" -L "$chain" -n --line-numbers 2>/dev/null | awk -v plan="$PLAN_FILE" '
        BEGIN {
          while ((getline pl < plan) > 0) {
            split(pl, f, "\t")
            if (f[1] != "") keep[f[1]] = 1
          }
          close(plan)
        }
        $1 ~ /^[0-9]+$/ && /vpsladder-(share|block):/ {
          rid = ""
          for (i = 2; i <= NF; i++) {
            if ($i ~ /^vpsladder-(share|block):/) {
              tok = $i
              sub(/^vpsladder-(share|block):/, "", tok)
              split(tok, p, ":")
              rid = p[1]
              break
            }
          }
          if (rid != "" && !(rid in keep)) {
            nums[++n] = $1 + 0
          }
        }
        END {
          for (i = n; i >= 1; i--) {
            print nums[i]
          }
        }
      ' | while IFS= read -r rnum; do
        case "$rnum" in ''|*[!0-9]*) continue ;; esac
        "$ipt" -D "$chain" "$rnum" 2>/dev/null || true
      done
    done

    # 按当前计划确保计数规则存在且不重置，并同步阻断规则
    while IFS="$(printf '\t')" read -r sid sport htcp hudp sblk; do
      case "$sid" in s-[0-9a-f]*) ;; *) continue ;; esac
      case "$sport" in ''|*[!0-9]*) continue ;; esac
      for proto_flag in "tcp:$htcp" "udp:$hudp"; do
        pr="${proto_flag%%:*}"
        on="${proto_flag##*:}"
        [ "$on" = "1" ] || continue
        if ! "$ipt" -C VPSLADDER_IN -p "$pr" --dport "$sport" -m comment --comment "vpsladder-share:${sid}:in:${pr}" -j RETURN >/dev/null 2>&1; then
          if ! "$ipt" -A VPSLADDER_IN -p "$pr" --dport "$sport" -m comment --comment "vpsladder-share:${sid}:in:${pr}" -j RETURN; then
            echo "share-guard: $ipt 添加入站计数规则失败 (${sid}/${pr}/${sport})，已中止" >&2
            exit 35
          fi
        fi
        if ! "$ipt" -C VPSLADDER_OUT -p "$pr" --sport "$sport" -m comment --comment "vpsladder-share:${sid}:out:${pr}" -j RETURN >/dev/null 2>&1; then
          if ! "$ipt" -A VPSLADDER_OUT -p "$pr" --sport "$sport" -m comment --comment "vpsladder-share:${sid}:out:${pr}" -j RETURN; then
            echo "share-guard: $ipt 添加出站计数规则失败 (${sid}/${pr}/${sport})，已中止" >&2
            exit 35
          fi
        fi

        if [ "$sblk" = "1" ]; then
          if ! "$ipt" -C VPSLADDER_IN -p "$pr" --dport "$sport" -m comment --comment "vpsladder-block:${sid}:${pr}" -j DROP >/dev/null 2>&1; then
            if ! "$ipt" -I VPSLADDER_IN 1 -p "$pr" --dport "$sport" -m comment --comment "vpsladder-block:${sid}:${pr}" -j DROP; then
              echo "share-guard: $ipt 添加入站阻断规则失败 (${sid}/${pr}/${sport})，已中止" >&2
              exit 35
            fi
          fi
          if ! "$ipt" -C VPSLADDER_OUT -p "$pr" --sport "$sport" -m comment --comment "vpsladder-block:${sid}:${pr}" -j DROP >/dev/null 2>&1; then
            if ! "$ipt" -I VPSLADDER_OUT 1 -p "$pr" --sport "$sport" -m comment --comment "vpsladder-block:${sid}:${pr}" -j DROP; then
              echo "share-guard: $ipt 添加出站阻断规则失败 (${sid}/${pr}/${sport})，已中止" >&2
              exit 35
            fi
          fi
        else
          if "$ipt" -C VPSLADDER_IN -p "$pr" --dport "$sport" -m comment --comment "vpsladder-block:${sid}:${pr}" -j DROP >/dev/null 2>&1; then
            if ! "$ipt" -D VPSLADDER_IN -p "$pr" --dport "$sport" -m comment --comment "vpsladder-block:${sid}:${pr}" -j DROP; then
              echo "share-guard: $ipt 移除入站阻断规则失败 (${sid}/${pr}/${sport})，已中止" >&2
              exit 35
            fi
          fi
          if "$ipt" -C VPSLADDER_OUT -p "$pr" --sport "$sport" -m comment --comment "vpsladder-block:${sid}:${pr}" -j DROP >/dev/null 2>&1; then
            if ! "$ipt" -D VPSLADDER_OUT -p "$pr" --sport "$sport" -m comment --comment "vpsladder-block:${sid}:${pr}" -j DROP; then
              echo "share-guard: $ipt 移除出站阻断规则失败 (${sid}/${pr}/${sport})，已中止" >&2
              exit 35
            fi
          fi
        fi
      done
    done <"$PLAN_FILE"
  done
fi

# 4. 原子持久化累计用量（确保 VPS 重启后 Delta 不丢失）
chmod 600 "$NEW_USAGE"
mv -f "$NEW_USAGE" "$USAGE"
printf 'BACKEND=%s\n' "$BACKEND"
exit 0
