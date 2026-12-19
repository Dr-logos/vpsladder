# vpsladder

[![Release](https://img.shields.io/github/v/release/Dr-logos/vpsladder?label=release)](https://github.com/Dr-logos/vpsladder/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Dr-logos/vpsladder/total)](https://github.com/Dr-logos/vpsladder/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/Dr-logos/vpsladder/ci.yml?branch=main&label=CI)](https://github.com/Dr-logos/vpsladder/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/Dr-logos/vpsladder)](LICENSE)
[![Platform: Windows 10/11](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6)](https://github.com/Dr-logos/vpsladder/releases/latest)

**English** | [简体中文](README.md)

**Deploy and manage a self-hosted VLESS-REALITY + Hysteria2 (`sing-box`) VPS node from Windows — GUI & CLI, no domain, no certificate, no hand-written JSON.**

Enter four fields (**host, name, SSH key or password, port**) and `vpsladder` provisions a hardened, isolated `sing-box` server over SSH, runs live handshake verification, and lets you connect immediately with its built-in local proxy, TUN mode, zero-proxy multi-node latency probe, and per-friend controlled sharing.

> **Licensing note:** The `vpsladder` source code in this repository is licensed under the **MIT License** ([LICENSE](LICENSE)). Prebuilt Windows release archives embed the unmodified upstream **GPL-3.0-or-later** `sing-box` binary along with Wintun and rule-sets (see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [PROVENANCE.md](internal/core/assets/PROVENANCE.md)).

**[Download Latest Release (Windows x64 Portable)](https://github.com/Dr-logos/vpsladder/releases/latest)** ·
[Quick Start](#quick-start) ·
[Comparison](#comparison) ·
[CLI](#cli) ·
[Security & Provenance](#security--supply-chain-provenance) ·
[FAQ](#faq)

<details>
<summary>Verify download integrity (SHA-256 + SLSA Build Level 2 attestation)</summary>

```powershell
# 1. Verify archive SHA-256 against SHA256SUMS.txt on the Release page
Get-FileHash .\vpsladder-*-windows-amd64.zip -Algorithm SHA256

# 2. Verify GitHub Artifact Attestation (SLSA Build Level 2) with GitHub CLI
gh attestation verify .\vpsladder-*-windows-amd64.zip --repo Dr-logos/vpsladder
```

</details>

![vpsladder main UI](docs/screenshot-main.png)

## Key Capabilities

- **Four-field SSH provisioning**: Automatically detects OS/architecture/NAT/listening ports, installs a SHA-256-verified `sing-box` binary (with local-download-then-upload fallback if the VPS cannot reach GitHub), probes live TLS 1.3 + HTTP/2 targets for REALITY, runs `sing-box check`, backs up existing files, atomically swaps config, and rolls back automatically on failure.
- **Zero-domain, zero-cert dual stack**: Serves **VLESS-REALITY (TCP/443)** and **Hysteria2 (UDP/443)** with automatic port fallback (`8443 / 2053 / ...`) and strict Hysteria2 SPKI/DER certificate pinning (no `insecure: true`).
- **Built-in Windows client**: Embedded `sing-box` core with mixed HTTP/SOCKS5 proxy, optional WinINET system proxy (with original-setting backup & safe restore), Wintun TUN mode with dual-path connectivity watchdog and IPv4-only IPv6-blackhole protection, per-profile protocol persistence with one-shot auto-fallback, and zero-proxy ephemeral all-node latency probing.
- **Controlled sharing without exposing master credentials**: Issue per-friend credentials on dedicated ports (`20000–20099`), enforce `nftables`/`iptables` traffic quotas and expiration dates, pause/resume instantly via firewall rules without restarting the primary node, and rotate master credentials without breaking active controlled shares.
- **Multi-device management (`attach`)**: Read-only attach an existing managed VPS from another PC (`ladder attach`), with automatic drift detection before writes and clean local-only `detach`.
- **Standard client exports**: Generates standard `vless://`, `hysteria2://`, `mihomo.yaml`, `sing-box-client.json`, and QR codes for compatible desktop or mobile clients, plus `vpsladder://` import links for `vpsladder` itself.

![Dry-run config preview](docs/screenshot-preview.png)

## Comparison

| Dimension | Shell One-Click Scripts | Web Panels (`3x-ui` / `s-ui`) | **vpsladder** |
| --- | --- | --- | --- |
| Workflow | SSH into VPS & navigate interactive menus | Persistent remote web UI + exposed/proxied admin port | **Native Windows GUI & CLI** (4 fields, zero remote panel footprint) |
| Client experience | Outputs links only | Outputs links/subscriptions only | **Built-in local proxy, TUN mode, tray, latency probe** + 3-step friend import |
| Controlled sharing | Typically shares master credentials | Requires persistent panel service & DB | **Isolated per-friend credentials/ports**, firewall pause/quotas without restarting main node |
| Safety & rollback | Often overwrites in place | Manual recovery on bad edits | `sing-box check` + backup + atomic swap + automatic rollback; isolated `/etc/vpsladder` coexistence |
| Secrets & host trust | Often ignores host keys or uses weak seeds | Must harden panel auth surface | `crypto/rand` secrets + **SSH TOFU** + **Windows DPAPI** encryption + strict NTFS ACLs |
| Supply chain | Live `curl \| bash` execution | Mixed binary provenance | MIT open source, GitHub Actions build, **SHA-256 + SBOM + GitHub Artifact Attestations (SLSA Build Level 2)**, zero telemetry |

## Requirements

- **Local machine**: Windows 10/11 x64 with Microsoft Edge WebView2 Runtime (pre-installed on Windows 11).
- **Target VPS**: `systemd`-based Linux (Debian 10+, Ubuntu 18.04+, CentOS 7+, Rocky/AlmaLinux, Arch, openSUSE) on `amd64`, `arm64`, or other supported `sing-box` architectures, with `root` (`uid=0`) SSH access (password or SSH key; interactive `sudo` elevation is not used).
- **Not supported as VPS target**: Alpine Linux, OpenWrt, Windows servers, or containers without `systemd`.

## Quick Start

### Option 1: Provision your own VPS (GUI)
1. Download `vpsladder-<version>-windows-amd64.zip` from [GitHub Releases](https://github.com/Dr-logos/vpsladder/releases/latest) and verify its SHA-256 against `SHA256SUMS.txt`.
2. Extract the archive and launch `vpsladder-gui.exe` (portable, no installer).
3. Click **+**, enter **Host**, **Name**, **SSH key/password**, and **SSH Port**, then click **Deploy**.
4. Once complete, click **Start** to connect immediately on Windows, or copy `vless://` / `hysteria2://` / `mihomo.yaml` / QR codes for other devices.

### Option 2: Import a share link from a friend (no VPS required)
1. Extract the release zip and run `vpsladder-gui.exe`.
2. Click **+** → **Import Share Link**, paste the `vpsladder://` or `vless://` link, and import locally (never connects to or modifies the remote server).
3. Select the imported node, click **Start**, and toggle **System Proxy**.

## CLI

GUI (`vpsladder-gui.exe`) and CLI (`ladder.exe`) share the exact same Go core:

```powershell
# Interactive 4-step wizard
.\ladder.exe

# Non-interactive deploy (use $env:VPSLADDER_SECRET to keep secrets out of shell history)
$env:VPSLADDER_SECRET = 'your-ssh-password-or-key'
.\ladder.exe setup -host 203.0.113.10 -name node-1 -port 22

# Dry-run config & script preview without touching the VPS
.\ladder.exe setup -host 203.0.113.10 -name node-1 -dry-run

# Inspect, verify (includes real local TLS 1.3 REALITY handshake), share, attach, uninstall
.\ladder.exe inspect -host 203.0.113.10
.\ladder.exe verify node-1
.\ladder.exe shares node-1 list
.\ladder.exe attach -host 203.0.113.10 -secret ~/.ssh/id_ed25519
.\ladder.exe uninstall node-1 -purge
```

## Security & Supply Chain Provenance

- **Zero telemetry**: `vpsladder` never collects or phones home usage analytics. Functional network endpoints (DNS, latency/connectivity probes, official `sing-box` binary checksum verification) are documented transparently in [docs/SECURITY.md](docs/SECURITY.md).
- **Local secret protection**: SSH credentials, REALITY private keys, and Hysteria2 passwords in `profile.json` are encrypted at rest with **Windows DPAPI** (current-user scope), stored in NTFS ACL-restricted directories, and excluded from client config export zips.
- **Hardened Windows integration**: System DLLs load strictly from `System32` via `golang.org/x/sys/windows.NewLazySystemDLL` (mitigating CWE-427), ephemeral `clash_api` endpoints bind to `127.0.0.1` with random 24-character Bearer tokens, and temporary latency probes run inside Windows Job Objects (`KILL_ON_JOB_CLOSE`) with zero inbounds.
- **Server-side isolation**: Runs as a dedicated unprivileged `sing-box` user under systemd sandboxing, blocks private/link-local/cloud-metadata ranges (`ip_is_private` + `100.64.0.0/10`) after DNS resolution to prevent SSRF, and uses static local 404 masquerading for Hysteria2.
- **Verifiable builds**: Every GitHub Release is built cleanly in GitHub Actions and ships with `SHA256SUMS.txt`, `SBOM.txt`, `docs/PROVENANCE.md`, and **GitHub Artifact Attestations (SLSA Build Level 2)**.

## FAQ

- **Do I need a domain name or TLS certificate?**
  No. VLESS-REALITY selects a verified live TLS 1.3 target from the VPS; Hysteria2 uses a self-signed certificate paired with strict SPKI/DER certificate pinning. Starting from `v1.6.14`, `vpsladder://` share links containing Hysteria2 strictly require an SPKI `pin` (legacy unpinned links are rejected on import—run **Verify** once on the source node and re-export).
- **Will it overwrite an existing `sing-box`, `nginx`, or `xray` installation?**
  No. It installs into isolated paths (`/etc/vpsladder`, `vpsladder-sing-box.service`, `/usr/local/bin/vpsladder-sing-box`) and automatically falls back from occupied ports such as `443`.
- **Why does Windows SmartScreen warn about an unknown publisher?**
  The open-source Windows binaries are not yet signed with a commercial Authenticode certificate. Always download from [GitHub Releases](https://github.com/Dr-logos/vpsladder/releases/latest) and verify `SHA256SUMS.txt` and the GitHub Artifact Attestation (SLSA Build Level 2) before running.
- **How do I cleanly uninstall everything from my VPS?**
  Run `ladder uninstall <name> -purge` (or choose **Uninstall** from the node menu in the GUI). To remove only the local copy on a secondary device, use `ladder detach <name>`.
- **Can I build from source?**
  Yes. Install **Go 1.27.5+** (matching `go.mod` / `desktop/go.mod`) and Wails CLI v2, then run `.\build.ps1` (or `.\build.ps1 -SkipGui` for CLI only).

## Disclaimer & License

`vpsladder` is provided "AS IS" for personal self-hosted networking, learning, and authorized server administration only. Users are solely responsible for complying with applicable laws and server terms of service. See [DISCLAIMER.md](DISCLAIMER.md), [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), and [LICENSE](LICENSE) (**MIT License**).

---

If `vpsladder` saves you time, consider starring the repository or opening a [GitHub Issue](https://github.com/Dr-logos/vpsladder/issues) with sanitized logs and VPS details.
