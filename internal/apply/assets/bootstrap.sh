#!/bin/sh
# vpsladder 引导：安装依赖、建目录、生成自签证书、尽力安装 sing-box。
# 只做幂等操作；失败以非零退出码 + emit error 收尾。
set -u
emit() { printf '__LADDER__|%s|%s|%s\n' "$1" "$2" "$3"; }

# SEC-02: 统一使用 0700 临时目录存放依赖安装日志与下载包，退出自动清理（CWE-377）
TMP_BOOT_DIR="$(umask 077 && mktemp -d /tmp/vpsladder-boot.XXXXXX)"
trap 'rm -rf "$TMP_BOOT_DIR"' EXIT
APT_LOG="$TMP_BOOT_DIR/apt.log"
DEP_LOG="$TMP_BOOT_DIR/dep.log"

LAYOUT="__LAYOUT__"
if [ "$LAYOUT" != "legacy" ]; then
  LAYOUT="isolated"
fi

emit progress 5 "识别包管理器"
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
fi
if command -v apt-get >/dev/null 2>&1; then PM=apt
elif command -v dnf >/dev/null 2>&1; then PM=dnf
elif command -v yum >/dev/null 2>&1; then PM=yum
elif command -v pacman >/dev/null 2>&1; then PM=pacman
elif command -v zypper >/dev/null 2>&1; then PM=zypper
else
  emit error 5 "无法识别的包管理器"
  exit 10
fi
emit log 5 "包管理器：$PM（${PRETTY_NAME:-unknown}）"

emit progress 12 "安装基础依赖"
NEED=""
for bin in curl openssl tar ss; do
  command -v "$bin" >/dev/null 2>&1 || NEED="$NEED $bin"
done
if [ -n "$NEED" ]; then
  case "$PM" in
    apt)
      export DEBIAN_FRONTEND=noninteractive
      # 不自动改写 /etc/apt/sources.list*，避免影响系统已有软件源配置
      if ! apt-get update -y >"$APT_LOG" 2>&1; then
        tail -n 20 "$APT_LOG" | while IFS= read -r l; do emit log 12 "$l"; done
        emit error 12 "apt-get update 失败（未修改系统软件源）"
        exit 11
      fi
      apt-get install -y --no-install-recommends curl ca-certificates openssl tar iproute2 procps >>"$APT_LOG" 2>&1 || {
        tail -n 30 "$APT_LOG" | while IFS= read -r l; do emit log 12 "$l"; done
        emit error 12 "apt 安装依赖失败"
        exit 11
      }
      ;;
    dnf) dnf -y install curl ca-certificates openssl tar iproute procps-ng >>"$DEP_LOG" 2>&1 || { emit error 12 "dnf 安装依赖失败"; exit 11; } ;;
    yum) yum -y install curl ca-certificates openssl tar iproute procps-ng >>"$DEP_LOG" 2>&1 || { emit error 12 "yum 安装依赖失败"; exit 11; } ;;
    pacman) pacman -Sy --needed --noconfirm curl ca-certificates openssl tar iproute2 procps-ng >>"$DEP_LOG" 2>&1 || { emit error 12 "pacman 安装依赖失败"; exit 11; } ;;
    zypper) zypper --non-interactive install -y curl ca-certificates openssl tar iproute2 procps >>"$DEP_LOG" 2>&1 || { emit error 12 "zypper 安装依赖失败"; exit 11; } ;;
  esac
  emit log 12 "已补齐依赖：$NEED"
else
  emit log 12 "基础依赖已齐全"
fi

emit progress 20 "准备目录"
mkdir -p /etc/vpsladder/backup /etc/vpsladder/cert
chmod 700 /etc/vpsladder /etc/vpsladder/backup
if [ "$LAYOUT" = "legacy" ]; then
  mkdir -p /etc/sing-box
  chmod 755 /etc/sing-box
fi

emit progress 28 "准备 TLS 自签证书（Hysteria2 用）"
CERT=/etc/vpsladder/cert/server.crt
KEY=/etc/vpsladder/cert/server.key
if [ ! -s "$CERT" ] || [ ! -s "$KEY" ]; then
  CERT_LOG="$TMP_BOOT_DIR/cert.log"
  if ! openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$KEY" -out "$CERT" -subj "/CN=__CN__" -days 3650 \
    -addext "subjectAltName=__SAN__" >"$CERT_LOG" 2>&1; then
    if ! openssl req -x509 -nodes -newkey rsa:2048 -keyout "$KEY" -out "$CERT" \
      -subj "/CN=__CN__" -days 3650 >>"$CERT_LOG" 2>&1; then
      tail -n 10 "$CERT_LOG" | while IFS= read -r l; do emit log 28 "$l"; done
      emit error 28 "生成自签证书失败（openssl 执行出错）"
      exit 12
    fi
  fi
  if [ ! -s "$CERT" ] || [ ! -s "$KEY" ]; then
    emit error 28 "自签证书生成不完整（证书或私钥文件为空）"
    exit 12
  fi
  chmod 600 "$KEY"
  chmod 644 "$CERT"
  emit log 28 "已生成自签证书"
else
  emit log 28 "复用已有自签证书"
fi

emit progress 36 "检查 sing-box"
if [ "$LAYOUT" = "isolated" ]; then
  TARGET_BIN="/usr/local/bin/vpsladder-sing-box"
  if [ -x "$TARGET_BIN" ]; then
    emit log 36 "已安装独立内核：$("$TARGET_BIN" version 2>/dev/null | head -n 1)"
    printf 'SINGBOX=ok\n'
    emit progress 45 "sing-box 就绪"
    exit 0
  fi
else
  TARGET_BIN="/usr/local/bin/sing-box"
  if command -v sing-box >/dev/null 2>&1; then
    emit log 36 "已安装：$(sing-box version 2>/dev/null | head -n 1)"
    printf 'SINGBOX=ok\n'
    emit progress 45 "sing-box 就绪"
    exit 0
  fi
fi

ARCH="$(uname -m 2>/dev/null)"
SINGBOX_VER="1.14.9"
case "$ARCH" in
  x86_64|amd64) A=amd64; WANT_SHA="24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33" ;;
  aarch64|arm64) A=arm64; WANT_SHA="4b5430e10694163a03abe0781213a4e1d9120394c21b65edcd6337d1b3a0d505" ;;
  armv7l|armv7*) A=armv7; WANT_SHA="10c9e594182f92185281fd7c860d50541ccbff7c2b95bfb141e7c006ab8a3cba" ;;
  armv6l|armv6*) A=armv6; WANT_SHA="3328a6a92a3b9a35f94a39977b688561070958a7666cfb44c9b7be55767f486d" ;;
  i386|i686) A=386; WANT_SHA="b398d04fd8a63041278f01994c86394a2daf5f66cdabfded2887ea25a01e74ad" ;;
  riscv64) A=riscv64; WANT_SHA="57866ecbc89e555e373bed8cdac946c98f5b0cd5662a94a46fa62899535c31a1" ;;
  *) A=""; WANT_SHA="" ;;
esac
if [ -z "$A" ]; then
  emit log 36 "未知架构 $ARCH，跳过远端安装"
  printf 'SINGBOX=missing\n'
  exit 0
fi

calc_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  fi
}

if command -v curl >/dev/null 2>&1; then
  emit log 36 "尝试从 GitHub 直连安装 sing-box v$SINGBOX_VER 到 $TARGET_BIN（linux-$A，带 SHA-256 校验）"
  WORK_DIR="$TMP_BOOT_DIR/sb"
  URL="https://github.com/SagerNet/sing-box/releases/download/v$SINGBOX_VER/sing-box-$SINGBOX_VER-linux-$A.tar.gz"
  TAR_FILE="$WORK_DIR/sing-box.tar.gz"
  EXTRACT_DIR="$WORK_DIR/extract"
  mkdir -p "$EXTRACT_DIR"
  if curl -4 -fL --retry 2 --connect-timeout 8 --max-time 180 -o "$TAR_FILE" "$URL" 2>/dev/null; then
    GOT_SHA="$(calc_sha256 "$TAR_FILE")"
    if [ "$GOT_SHA" != "$WANT_SHA" ]; then
      emit log 36 "远端下载校验失败（期望 $WANT_SHA，实际 ${GOT_SHA:-empty}），已拒绝安装"
    elif tar -xzf "$TAR_FILE" -C "$EXTRACT_DIR" 2>/dev/null; then
      BIN="$(find "$EXTRACT_DIR" -type f -name sing-box | head -n 1)"
      if [ -n "$BIN" ]; then
        install -m 755 "$BIN" "$TARGET_BIN"
        rm -rf "$WORK_DIR"
        emit log 36 "远端安装成功（SHA-256 已校验）：$("$TARGET_BIN" version 2>/dev/null | head -n 1)"
        printf 'SINGBOX=ok\n'
        exit 0
      fi
    fi
  else
    emit log 36 "远端下载失败（v$SINGBOX_VER / $A）"
  fi
fi

printf 'SINGBOX=missing\n'
exit 0
