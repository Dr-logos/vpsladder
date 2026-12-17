# 一键构建：CLI + 桌面版（可选打包发布 zip 与 SHA256SUMS.txt）
# 依赖：Go 1.27.5+（与 go.mod 一致）、Wails CLI（go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.2）
# 版本号唯一来源：仓库根目录 VERSION 文件
param(
    [switch]$SkipGui,
    [switch]$SkipCli,
    [switch]$Package
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

function Need($name) {
    if (-not (Get-Command $name -ErrorAction SilentlyContinue)) {
        throw "找不到 $name，请先加入 PATH（Go: https://go.dev/dl/ ；Wails: go install github.com/wailsapp/wails/v2/cmd/wails@latest）"
    }
}

$ver = (Get-Content (Join-Path $root 'VERSION') -Raw).Trim()
if (-not $ver) { throw 'VERSION 文件为空' }
Write-Host "版本 $ver" -ForegroundColor Cyan

# 统一剔除本机源码路径与调试符号表，避免泄露构建路径，同时保留 VCS 修订号以便审计溯源
$ldflags = "-s -w -X vpsladder/internal/version.Version=$ver"
$prevGoFlags = $env:GOFLAGS
$env:GOFLAGS = '-trimpath'

Need go

try {
    if (-not $SkipCli) {
        Write-Host "== 构建 CLI ==" -ForegroundColor Cyan
        Push-Location $root
        try {
            go build -trimpath -ldflags $ldflags -o ladder.exe .
            Write-Host ("   ladder.exe  " + [math]::Round((Get-Item ladder.exe).Length / 1MB, 2) + " MB") -ForegroundColor Green
        } finally { Pop-Location }
    }

    if (-not $SkipGui) {
        Need wails
        Write-Host "== 构建桌面版 ==" -ForegroundColor Cyan
        Get-Process vpsladder-gui -ErrorAction SilentlyContinue | Stop-Process -Force
        Start-Sleep -Milliseconds 500
        Push-Location (Join-Path $root 'desktop')
        try {
            # 让安装包元信息跟着 VERSION 走（仅版本不一致时才写盘，避免干净发布构建触碰 wails.json）
            $wailsJson = Get-Content 'wails.json' -Raw
            $wailsJsonNew = [regex]::Replace($wailsJson, '"productVersion":\s*"[^"]*"', "`"productVersion`": `"$ver`"")
            if ($wailsJsonNew -ne $wailsJson) {
                Set-Content 'wails.json' -Value $wailsJsonNew -Encoding UTF8 -NoNewline
            }

            wails build -skipbindings -clean -platform windows/amd64 -ldflags $ldflags
            Copy-Item 'build\bin\vpsladder-gui.exe' (Join-Path $root 'vpsladder-gui.exe') -Force
            Write-Host ("   vpsladder-gui.exe  " + [math]::Round((Get-Item (Join-Path $root 'vpsladder-gui.exe')).Length / 1MB, 2) + " MB") -ForegroundColor Green
        } finally { Pop-Location }
    }

    if ($Package) {
        Write-Host "== 打包发布归档 ==" -ForegroundColor Cyan
        $distDir = Join-Path $root 'dist'
        New-Item -ItemType Directory -Path $distDir -Force | Out-Null
        $zipName = "vpsladder-$ver-windows-amd64.zip"
        $zipPath = Join-Path $distDir $zipName
        if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
        $stageDir = Join-Path $env:TEMP ("vpsladder-pkg-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
        New-Item -ItemType Directory -Path (Join-Path $stageDir 'docs') -Force | Out-Null
        try {
            foreach ($f in @('CHANGELOG.md', 'LICENSE', 'README.md', 'DISCLAIMER.md', 'THIRD_PARTY_NOTICES.md', 'ladder.exe', 'vpsladder-gui.exe')) {
                $p = Join-Path $root $f
                if (Test-Path $p) { Copy-Item $p (Join-Path $stageDir $f) -Force }
            }
            foreach ($docName in @('SECURITY.md', 'AI.md')) {
                $docPath = Join-Path $root ("docs\" + $docName)
                if (Test-Path $docPath) { Copy-Item $docPath (Join-Path $stageDir ("docs\" + $docName)) -Force }
            }
            $provPath = Join-Path $root 'internal\core\assets\PROVENANCE.md'
            if (Test-Path $provPath) {
                Copy-Item $provPath (Join-Path $stageDir 'docs\PROVENANCE.md') -Force
            }
            if (Test-Path (Join-Path $root 'LICENSES')) {
                Copy-Item (Join-Path $root 'LICENSES') (Join-Path $stageDir 'LICENSES') -Recurse -Force
            }
            # SEC-08: 生成不含本机路径的完整组件清单（SBOM.txt）：含构建时间、内嵌第三方二进制/规则集哈希与 Go 模块清单
            $sbomLines = New-Object System.Collections.Generic.List[string]
            $sbomLines.Add("# vpsladder $ver SBOM (Embedded Assets + Go buildinfo / module inventory)")
            $sbomLines.Add("# Generated-UTC: " + (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"))
            $sbomLines.Add("# Supplier: vpsladder")
            $sbomLines.Add("")
            $sbomLines.Add("## Embedded Third-Party Assets (embedded in vpsladder-gui.exe)")
            $assetMeta = @(
                @{ File = 'sing-box-windows-amd64.zip'; Name = 'sing-box'; Ver = '1.14.9 (trimmed: sing-box.exe + LICENSE)'; License = 'GPL-3.0-or-later (+sec7)'; Source = 'https://github.com/SagerNet/sing-box/releases/tag/v1.14.9' },
                @{ File = 'wintun-amd64.dll'; Name = 'Wintun'; Ver = '0.14.1 (amd64)'; License = 'Wintun-Prebuilt-Binaries-License'; Source = 'https://www.wintun.net/' },
                @{ File = 'geosite-cn.srs'; Name = 'sing-geosite (geosite-cn)'; Ver = 'rule-set@b3225c897281 (2026-12-16)'; License = 'GPL-3.0-or-later / MIT (v2fly)'; Source = 'https://raw.githubusercontent.com/SagerNet/sing-geosite/b3225c8972815c6cb619d25bee3886332cdeb859/geosite-cn.srs' },
                @{ File = 'geoip-cn.srs'; Name = 'sing-geoip (geoip-cn)'; Ver = 'rule-set@c948ee42f8a0 (2026-12-12)'; License = 'GPL-3.0-or-later / MaxMind-GeoLite2-EULA'; Source = 'https://raw.githubusercontent.com/SagerNet/sing-geoip/c948ee42f8a031c96bda72b172dc97a9906083d5/geoip-cn.srs' }
            )
            foreach ($am in $assetMeta) {
                $ap = Join-Path $root ("internal\core\assets\" + $am.File)
                if (Test-Path $ap) {
                    $fi = Get-Item $ap
                    $ah = (Get-FileHash $ap -Algorithm SHA256).Hash
                    $sbomLines.Add(("{0}`t{1}`t{2}`tsize={3}`tsha256={4}`tlicense={5}`tsource={6}" -f $am.File, $am.Name, $am.Ver, $fi.Length, $ah, $am.License, $am.Source))
                    if ($am.File -eq 'sing-box-windows-amd64.zip') {
                        Add-Type -AssemblyName System.IO.Compression.FileSystem
                        $zf = [System.IO.Compression.ZipFile]::OpenRead($ap)
                        try {
                            foreach ($ze in $zf.Entries) {
                                if ($ze.Length -gt 0) {
                                    $zs = $ze.Open()
                                    try {
                                        $sha = [System.Security.Cryptography.SHA256]::Create()
                                        try {
                                            $zh = ([BitConverter]::ToString($sha.ComputeHash($zs))).Replace('-', '')
                                        } finally { $sha.Dispose() }
                                    } finally { $zs.Dispose() }
                                    $sbomLines.Add(("  |- {0}`tsize={1}`tsha256={2}" -f $ze.FullName, $ze.Length, $zh))
                                }
                            }
                        } finally { $zf.Dispose() }
                    }
                }
            }
            foreach ($binName in @('ladder.exe', 'vpsladder-gui.exe')) {
                $binPath = Join-Path $root $binName
                if (Test-Path $binPath) {
                    $sbomLines.Add("")
                    $sbomLines.Add("## $binName")
                    $modLines = & go version -m $binPath | Select-Object -Skip 1
                    foreach ($ml in $modLines) { $sbomLines.Add($ml) }
                }
            }
            Set-Content -Path (Join-Path $stageDir 'SBOM.txt') -Value $sbomLines -Encoding UTF8
            Compress-Archive -Path (Join-Path $stageDir '*') -DestinationPath $zipPath -Force
        } finally {
            Remove-Item -Recurse -Force $stageDir -ErrorAction SilentlyContinue
        }

        $hash = (Get-FileHash $zipPath -Algorithm SHA256).Hash
        Set-Content -Path (Join-Path $distDir 'SHA256SUMS.txt') -Value ("$hash  $zipName") -Encoding ASCII
        Write-Host ("   dist/$zipName  " + [math]::Round((Get-Item $zipPath).Length / 1MB, 2) + " MB") -ForegroundColor Green
        Write-Host ("   SHA256: $hash") -ForegroundColor Green
    }
} finally {
    if ($null -eq $prevGoFlags) {
        Remove-Item Env:GOFLAGS -ErrorAction SilentlyContinue
    } else {
        $env:GOFLAGS = $prevGoFlags
    }
}

Write-Host "完成。" -ForegroundColor Cyan
