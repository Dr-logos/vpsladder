package core

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"vpsladder/internal/model"
)

// TestEnsureDetectsTamperedSingBoxExe 验证即使磁盘 sing-box.exe 体积 >10MB 且 core.ver 未变，
// 只要内容被篡改 1 字节，Ensure() 仍会通过完整 SHA-256 校验发现并重新解压覆盖（SEC-04）。
func TestEnsureDetectsTamperedSingBoxExe(t *testing.T) {
	dir := t.TempDir()
	mgr, err := New(dir)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	exe, err := mgr.Ensure()
	if err != nil {
		t.Fatalf("首次 Ensure: %v", err)
	}
	origHash, err := fileSHA256(exe)
	if err != nil {
		t.Fatalf("fileSHA256: %v", err)
	}

	// 篡改文件头部 1 字节（保持文件大小与 core.ver 不变）
	f, err := os.OpenFile(exe, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("打开 sing-box.exe 失败: %v", err)
	}
	var b [1]byte
	if _, err := f.ReadAt(b[:], 0); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	b[0] ^= 0xff
	if _, err := f.WriteAt(b[:], 0); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	tamperedHash, err := fileSHA256(exe)
	if err != nil || tamperedHash == origHash {
		t.Fatalf("篡改未生效: hash=%s", tamperedHash)
	}

	// 再次 Ensure 必须识别哈希不匹配并恢复正版二进制
	if _, err := mgr.Ensure(); err != nil {
		t.Fatalf("篡改后 Ensure 失败: %v", err)
	}
	restoredHash, err := fileSHA256(exe)
	if err != nil {
		t.Fatalf("恢复后 fileSHA256: %v", err)
	}
	if restoredHash != origHash {
		t.Fatalf("sing-box.exe 未恢复为内嵌哈希：got=%s want=%s", restoredHash, origHash)
	}
	if _, err := os.Stat(filepath.Join(dir, "wintun.dll")); err != nil {
		t.Fatalf("wintun.dll 应存在: %v", err)
	}
}

// TestBuildConfigHy2CertPinning 验证固定证书指纹时关闭 insecure 并通过真实 sing-box check（SEC-02）。
func TestBuildConfigHy2CertPinning(t *testing.T) {
	const testPin = "ElrdEgEDNpEtDPMtiKP/icigAcPjX9SSrJaOuIkA8Oc="
	plan := model.Plan{
		Host:   "203.0.113.10",
		UseHy2: true,
		Hy2: model.Hy2Config{
			Port:          443,
			Password:      "pw1234567890123456789012",
			CertPinSHA256: testPin,
		},
	}
	body, err := BuildConfig(plan, Options{RouteMode: RouteModeRule})
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(body, &cfg); err != nil {
		t.Fatal(err)
	}
	outbounds := cfg["outbounds"].([]any)
	hy2 := outbounds[0].(map[string]any)
	tlsCfg := hy2["tls"].(map[string]any)
	if tlsCfg["insecure"] != false {
		t.Fatalf("固定证书指纹时 insecure 必须为 false，实际 %v", tlsCfg["insecure"])
	}
	pins, _ := tlsCfg["certificate_public_key_sha256"].([]any)
	if len(pins) != 1 || pins[0] != testPin {
		t.Fatalf("certificate_public_key_sha256 不匹配，实际 %v", pins)
	}
	assertSingBoxCheckPass(t, body)
}

// TestBuildConfigTUNDualStackAndIPv4OnlyDNS 验证 TUN 双栈地址与 IPv4 节点防 IPv6 泄漏策略（SEC-05）。
func TestBuildConfigTUNDualStackAndIPv4OnlyDNS(t *testing.T) {
	for _, listenIPv6 := range []bool{false, true} {
		plan := model.Plan{
			Host:       "203.0.113.10",
			UseHy2:     true,
			ListenIPv6: listenIPv6,
			Hy2:        model.Hy2Config{Port: 443, Password: "pw"},
		}
		body, err := BuildConfig(plan, Options{RouteMode: RouteModeGlobal, EnableTUN: true})
		if err != nil {
			t.Fatalf("BuildConfig: %v", err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(body, &cfg); err != nil {
			t.Fatal(err)
		}
		var tun map[string]any
		for _, in := range cfg["inbounds"].([]any) {
			m := in.(map[string]any)
			if m["type"] == "tun" {
				tun = m
			}
		}
		addrs, _ := tun["address"].([]any)
		if len(addrs) != 2 || addrs[0] != "172.19.0.1/30" || addrs[1] != "fdfe:dcba:9876::1/126" {
			t.Fatalf("TUN address 应包含双栈地址，实际 %v", addrs)
		}
		dns := cfg["dns"].(map[string]any)
		wantStrat := "ipv4_only"
		if listenIPv6 {
			wantStrat = "prefer_ipv4"
		}
		if dns["strategy"] != wantStrat {
			t.Fatalf("listenIPv6=%v 时 dns.strategy 应为 %s，实际 %v", listenIPv6, wantStrat, dns["strategy"])
		}
		assertSingBoxCheckPass(t, body)
	}
}

// TestEmbeddedSingBoxZipExcludesLibcronet 验证内嵌 sing-box zip 采用方案 A 仅含原样 sing-box.exe 与 LICENSE（SEC-03）。
func TestEmbeddedSingBoxZipExcludesLibcronet(t *testing.T) {
	zr, err := zip.NewReader(bytes.NewReader(coreZip), int64(len(coreZip)))
	if err != nil {
		t.Fatalf("打开内嵌 coreZip 失败: %v", err)
	}
	if len(zr.File) != 2 {
		t.Fatalf("SEC-03 内嵌 sing-box zip 应仅包含 2 个条目（sing-box.exe + LICENSE），实际 %d", len(zr.File))
	}
	var hasExe, hasLicense bool
	for _, f := range zr.File {
		base := strings.ToLower(filepath.Base(f.Name))
		if strings.Contains(base, "cronet") || strings.HasSuffix(base, ".dll") {
			t.Fatalf("SEC-03 内嵌 sing-box zip 不应包含未使用的 DLL：%q", f.Name)
		}
		if base == "sing-box.exe" {
			hasExe = true
		}
		if base == "license" {
			hasLicense = true
		}
	}
	if !hasExe || !hasLicense {
		t.Fatalf("内嵌 sing-box zip 缺少必要条目: hasExe=%v hasLicense=%v", hasExe, hasLicense)
	}
}

// TestCoreLogRotatesWhenExceedingLimit 验证 core.log 超过阈值后轮转至 core.log.1（SEC-06）。
func TestCoreLogRotatesWhenExceedingLimit(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "core.log")
	payload := strings.Repeat("x", 512)
	if err := os.WriteFile(logPath, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	rotateFileIfNeeded(logPath, 256)
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("超限轮转后原 core.log 应已移至 .1，stat err=%v", err)
	}
	bak, err := os.ReadFile(logPath + ".1")
	if err != nil || string(bak) != payload {
		t.Fatalf("轮转旧档 core.log.1 内容不符: err=%v len=%d", err, len(bak))
	}
}

// TestEmbeddedAssetsMatchProvenanceSHA256 验证 internal/core/assets 下的全部内嵌资产与 PROVENANCE.md 大小和 SHA-256 完全一致。
func TestEmbeddedAssetsMatchProvenanceSHA256(t *testing.T) {
	provBytes, err := os.ReadFile(filepath.Join("assets", "PROVENANCE.md"))
	if err != nil {
		t.Fatalf("读取 assets/PROVENANCE.md 失败: %v", err)
	}
	prov := string(provBytes)

	tableRe := regexp.MustCompile("(?m)^\\|\\s*`([^`]+)`\\s*\\|[^|]+\\|[^|]+\\|\\s*([0-9,]+)\\s*\\|\\s*`([0-9A-Fa-f]{64})`\\s*\\|")
	rows := tableRe.FindAllStringSubmatch(prov, -1)
	if len(rows) < 4 {
		t.Fatalf("PROVENANCE.md 资产表解析条数不足: got=%d", len(rows))
	}

	seen := map[string]bool{}
	for _, r := range rows {
		name := r[1]
		wantSize, err := strconv.ParseInt(strings.ReplaceAll(r[2], ",", ""), 10, 64)
		if err != nil {
			t.Fatalf("解析大小失败 %q: %v", r[2], err)
		}
		wantHash := strings.ToUpper(r[3])
		p := filepath.Join("assets", name)
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("缺少 PROVENANCE.md 声明的资产 %s: %v", p, err)
		}
		if fi.Size() != wantSize {
			t.Fatalf("资产 %s 大小不一致: PROVENANCE=%d actual=%d", name, wantSize, fi.Size())
		}
		gotHash, err := fileSHA256(p)
		if err != nil {
			t.Fatalf("计算 %s SHA-256 失败: %v", p, err)
		}
		if !strings.EqualFold(gotHash, wantHash) {
			t.Fatalf("资产 %s SHA-256 不一致: PROVENANCE=%s actual=%s", name, wantHash, strings.ToUpper(gotHash))
		}
		seen[name] = true
	}

	entries, err := os.ReadDir("assets")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() || e.Name() == "PROVENANCE.md" {
			continue
		}
		if !seen[e.Name()] {
			t.Fatalf("assets 目录存在未登记于 PROVENANCE.md 的文件: %s", e.Name())
		}
	}

	// 同时核对 sing-box-windows-amd64.zip 内 sing-box.exe 与 LICENSE 的 SHA-256
	innerRe := regexp.MustCompile("(?m)-\\s*`([^`]+)`：([0-9,]+)\\s*字节，SHA-256\\s*`([0-9A-Fa-f]{64})`")
	innerRows := innerRe.FindAllStringSubmatch(prov, -1)
	if len(innerRows) < 2 {
		t.Fatalf("PROVENANCE.md 内嵌 zip 明细解析条数不足: got=%d", len(innerRows))
	}
	zr, err := zip.NewReader(bytes.NewReader(coreZip), int64(len(coreZip)))
	if err != nil {
		t.Fatalf("打开 coreZip 失败: %v", err)
	}
	byName := map[string]*zip.File{}
	for _, f := range zr.File {
		byName[f.Name] = f
	}
	for _, ir := range innerRows {
		entryName := ir[1]
		wantSize, _ := strconv.ParseInt(strings.ReplaceAll(ir[2], ",", ""), 10, 64)
		wantHash := strings.ToUpper(ir[3])
		zf, ok := byName[entryName]
		if !ok {
			t.Fatalf("coreZip 缺少 PROVENANCE.md 声明条目 %q", entryName)
		}
		if int64(zf.UncompressedSize64) != wantSize {
			t.Fatalf("coreZip 条目 %s 大小不一致: PROVENANCE=%d actual=%d", entryName, wantSize, zf.UncompressedSize64)
		}
		rc, err := zf.Open()
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, rc)
		_ = rc.Close()
		if copyErr != nil {
			t.Fatal(copyErr)
		}
		gotHash := strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
		if gotHash != wantHash {
			t.Fatalf("coreZip 条目 %s SHA-256 不一致: PROVENANCE=%s actual=%s", entryName, wantHash, gotHash)
		}
	}
}
