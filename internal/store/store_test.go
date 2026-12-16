package store

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"vpsladder/internal/model"
)

func TestSaveLoadListDelete(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := model.Profile{
		Connection: model.Connection{Name: "rn 1/x", Host: "203.0.113.9", Port: 22, Auth: model.AuthPassword},
		Plan:       model.Plan{Name: "rn 1/x", Host: "203.0.113.9", UseReality: true},
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
		URIs:       []string{"vless://x"},
	}
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	if !st.Exists("rn 1/x") {
		t.Fatal("档案应存在")
	}

	got, err := st.Load("rn 1/x")
	if err != nil {
		t.Fatal(err)
	}
	if got.Connection.Host != "203.0.113.9" || len(got.URIs) != 1 {
		t.Fatalf("读回内容不对: %+v", got)
	}

	all, err := st.List()
	if err != nil || len(all) != 1 {
		t.Fatalf("列表数量不对: %d err=%v", len(all), err)
	}

	if err := st.Delete("rn 1/x"); err != nil {
		t.Fatal(err)
	}
	if st.Exists("rn 1/x") {
		t.Fatal("删除后不应存在")
	}
	if _, err := st.Load("rn 1/x"); err == nil {
		t.Fatal("读取已删除档案应报错")
	}
}

func TestSaveEncryptsSensitiveFieldsAtRest(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	secretPW := "Sup3r-Secret-Root-Pass!"
	secretKey := "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEYBODY\n-----END OPENSSH PRIVATE KEY-----"
	secretPhrase := "my-key-passphrase"
	secretRealityPriv := "REALITY-PRIVATE-KEY-SECRET-VALUE"
	secretHy2PW := "HY2-MAIN-PASSWORD-SECRET"

	p := model.Profile{
		Connection: model.Connection{
			Name:       "sec-node",
			Host:       "203.0.113.10",
			Port:       22,
			Auth:       model.AuthPassword,
			Password:   secretPW,
			KeyInline:  secretKey,
			Passphrase: secretPhrase,
		},
		Plan: model.Plan{
			Name:       "sec-node",
			Host:       "203.0.113.10",
			UseReality: true,
			UseHy2:     true,
			Reality:    model.RealityConfig{PrivateKey: secretRealityPriv},
			Hy2:        model.Hy2Config{Password: secretHy2PW},
		},
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
	if err := st.Save(p); err != nil {
		t.Fatalf("Save: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(st.ProfileDir("sec-node"), "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		body := string(raw)
		for _, plain := range []string{secretPW, "FAKEKEYBODY", secretPhrase, secretRealityPriv, secretHy2PW} {
			if strings.Contains(body, plain) {
				t.Errorf("Windows 下 profile.json 不应包含明文凭据 %q", plain)
			}
		}
		if !strings.Contains(body, "dpapi:v1:") {
			t.Errorf("Windows 下 profile.json 应包含 dpapi:v1: 密文前缀")
		}
	}

	got, err := st.Load("sec-node")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Connection.Password != secretPW || got.Connection.KeyInline != secretKey || got.Connection.Passphrase != secretPhrase ||
		got.Plan.Reality.PrivateKey != secretRealityPriv || got.Plan.Hy2.Password != secretHy2PW {
		t.Fatalf("解密读回不匹配: conn=%+v plan=%+v", got.Connection, got.Plan)
	}
	list, err := st.List()
	if err != nil || len(list) != 1 || list[0].Connection.Password != secretPW {
		t.Fatalf("List 解密失败: len=%d err=%v", len(list), err)
	}
}

func TestLoadSupportsLegacyPlaintextProfile(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := st.ProfileDir("legacy")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyJSON := `{"connection":{"name":"legacy","host":"203.0.113.10","ssh_port":22,"password":"old-plain-password"}}`
	if err := os.WriteFile(filepath.Join(dir, "profile.json"), []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := st.Load("legacy")
	if err != nil {
		t.Fatalf("旧版明文 profile.json 读取失败: %v", err)
	}
	if got.Connection.Password != "old-plain-password" {
		t.Fatalf("期望 old-plain-password，实际 %q", got.Connection.Password)
	}
}

func TestSlugStripsUnsafeChars(t *testing.T) {
	for _, bad := range []string{"../etc/passwd", "..", ".", ""} {
		got := slug(bad)
		if strings.ContainsAny(got, "/\\") {
			t.Fatalf("slug(%q) 含路径分隔符: %q", bad, got)
		}
		if got == ".." || got == "." || got == "" {
			t.Fatalf("slug(%q) 不安全: %q", bad, got)
		}
	}
	if slug("") != "node" || slug("..") != "node" || slug(".") != "node" {
		t.Fatal("空名或点目录应回退为 node")
	}
}

func TestSlugAvoidsCollisions(t *testing.T) {
	if slug("a b") == slug("a-b") {
		t.Errorf("slug 发生碰撞: %q == %q", slug("a b"), slug("a-b"))
	}
	if slug("a/b") == slug("a_b") {
		t.Errorf("slug 发生碰撞: %q == %q", slug("a/b"), slug("a_b"))
	}
	if slug("my-vps") != "my-vps" {
		t.Errorf("干净 ASCII 名称不应附加后缀，实际 %q", slug("my-vps"))
	}
}

func TestSaveHandlesPlaintextStartingWithDPAPIPrefix(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tricky := "dpapi:v1:literal-user-password"
	p := model.Profile{
		Connection: model.Connection{Name: "tricky", Host: "203.0.113.10", Port: 22, Password: tricky},
		Plan:       model.Plan{Name: "tricky", Host: "203.0.113.10", UseHy2: true},
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}
	if err := st.Save(p); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := st.Load("tricky")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Connection.Password != tricky {
		t.Fatalf("读回口令不对: got=%q want=%q", got.Connection.Password, tricky)
	}
}

func TestListKeepsProfileMetadataWhenDPAPIFails(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("仅 Windows 走 DPAPI 解密")
	}
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := st.ProfileDir("other-pc")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	badBlob := `{"connection":{"name":"other-pc","host":"203.0.113.10","ssh_port":22,"password":"dpapi:v1:invalid-base64!!!"},"plan":{"name":"other-pc","host":"203.0.113.10","use_hy2":true}}`
	if err := os.WriteFile(filepath.Join(dir, "profile.json"), []byte(badBlob), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Load("other-pc"); err == nil {
		t.Fatal("Load 遇到不可解密 DPAPI 密文应明确报错")
	}
	all, err := st.List()
	if err != nil || len(all) != 1 {
		t.Fatalf("List 不应静默丢失无法解密的节点: len=%d err=%v", len(all), err)
	}
	if all[0].Connection.Name != "other-pc" || all[0].Connection.Password != "" {
		t.Fatalf("List 应保留元信息并清空不可解密密码: %+v", all[0].Connection)
	}
}

func TestSaveAtomicLeavesNoTempFilesAndPreservesIntegrity(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		p := model.Profile{
			Connection: model.Connection{Name: "atomic-node", Host: "203.0.113.10", Port: 22 + i, Auth: model.AuthPassword, Password: "pw"},
			Plan:       model.Plan{Name: "atomic-node", Host: "203.0.113.10", Layout: model.LayoutIsolated, UseReality: true},
			UpdatedAt:  time.Now(),
		}
		if err := st.Save(p); err != nil {
			t.Fatalf("第 %d 次原子写入失败: %v", i+1, err)
		}
	}
	entries, err := os.ReadDir(st.ProfileDir("atomic-node"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("原子写入不应遗留临时文件: %s", e.Name())
		}
	}
	got, err := st.Load("atomic-node")
	if err != nil {
		t.Fatal(err)
	}
	if got.Connection.Port != 24 || got.Plan.Layout != model.LayoutIsolated {
		t.Fatalf("原子覆写后的最新内容不对: %+v", got)
	}
}

func TestLoadRejectsCorruptOrResidualDPAPICiphertext(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// 1) 跨平台样本：带真实 16 字节 Windows DPAPI 块头的密文在 Windows 与非 Windows 上均应被 Load 拦截，且 List 清空全部 5 个敏感字段（O1/O2）
	fakeBlobPayload := append(append([]byte{}, dpapiBlobHeader...), []byte("cross-platform-dummy-payload")...)
	fakeDPAPIBlob := secretPrefix + base64.StdEncoding.EncodeToString(fakeBlobPayload)
	dirBlob := st.ProfileDir("cross-dpapi")
	if err := os.MkdirAll(dirBlob, 0o700); err != nil {
		t.Fatal(err)
	}
	blobJSON := `{"connection":{"name":"cross-dpapi","host":"203.0.113.10","ssh_port":22,"password":"plain-ssh-secret","key_inline":"plain-key","passphrase":"plain-pass"},"plan":{"name":"cross-dpapi","host":"203.0.113.10","use_reality":true,"use_hy2":true,"reality":{"private_key":"plain-reality-priv"},"hy2":{"password":"` + fakeDPAPIBlob + `"}}}`
	if err := os.WriteFile(filepath.Join(dirBlob, "profile.json"), []byte(blobJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Load("cross-dpapi"); err == nil || !strings.Contains(err.Error(), "DPAPI") || !strings.Contains(err.Error(), "刷新挂接") {
		t.Fatalf("带 DPAPI 块头的残余密文 Load 应报错并提示修复指引，实际 %v", err)
	}
	allBlob, err := st.List()
	if err != nil {
		t.Fatalf("List 不应崩溃: %v", err)
	}
	var foundBlob *model.Profile
	for i := range allBlob {
		if allBlob[i].Connection.Name == "cross-dpapi" {
			foundBlob = &allBlob[i]
			break
		}
	}
	if foundBlob == nil {
		t.Fatal("List 应保留 cross-dpapi 非敏元信息")
	}
	if foundBlob.Connection.Password != "" || foundBlob.Connection.KeyInline != "" || foundBlob.Connection.Passphrase != "" ||
		foundBlob.Plan.Reality.PrivateKey != "" || foundBlob.Plan.Hy2.Password != "" {
		t.Fatalf("O1 List 在解密失败时必须无条件清空全部 5 个敏感字段: conn=%+v plan=%+v", foundBlob.Connection, foundBlob.Plan)
	}

	// 2) Windows 下损坏格式 dpapi:v1:fake 与双层 DPAPI 密文均拦截，且 List 无条件清空同档案中已解密的其它敏感字段（O1）
	if runtime.GOOS == "windows" {
		dirCorrupt := st.ProfileDir("corrupt-hy2")
		if err := os.MkdirAll(dirCorrupt, 0o700); err != nil {
			t.Fatal(err)
		}
		fakeJSON := `{"connection":{"name":"corrupt-hy2","host":"203.0.113.10","ssh_port":22,"password":"dpapi:v1:fake"},"plan":{"name":"corrupt-hy2","host":"203.0.113.10","use_hy2":true,"hy2":{"password":"dpapi:v1:fake"}}}`
		if err := os.WriteFile(filepath.Join(dirCorrupt, "profile.json"), []byte(fakeJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Load("corrupt-hy2"); err == nil || !strings.Contains(err.Error(), "DPAPI") || !strings.Contains(err.Error(), "刷新挂接") {
			t.Fatalf("F3 dpapi:v1:fake 档案 Load 应返回包含 DPAPI 与修复指引的错误，实际 %v", err)
		}

		inner, err := protectSecret("real-hy2-secret-password")
		if err != nil {
			t.Fatalf("protectSecret inner: %v", err)
		}
		p := model.Profile{
			Connection: model.Connection{Name: "double-dpapi", Host: "203.0.113.10", Port: 22, Password: "real-ssh-password"},
			Plan: model.Plan{
				Name: "double-dpapi", Host: "203.0.113.10", UseReality: true, UseHy2: true,
				Reality: model.RealityConfig{PrivateKey: "real-reality-priv"},
				Hy2:     model.Hy2Config{Password: inner},
			},
			UpdatedAt: time.Now(),
		}
		if err := st.Save(p); err != nil {
			t.Fatalf("Save double-dpapi: %v", err)
		}
		if _, err := st.Load("double-dpapi"); err == nil || !strings.Contains(err.Error(), "仍为 DPAPI 密文") {
			t.Fatalf("F3 双层残留 DPAPI 密文应被拦截报错，实际 %v", err)
		}
		all, err := st.List()
		if err != nil {
			t.Fatalf("List 不应因单条异常档案崩溃: %v", err)
		}
		found := false
		for _, item := range all {
			if item.Connection.Name == "double-dpapi" {
				found = true
				if item.Connection.Password != "" || item.Connection.KeyInline != "" || item.Connection.Passphrase != "" ||
					item.Plan.Reality.PrivateKey != "" || item.Plan.Hy2.Password != "" {
					t.Fatalf("O1 List 遇到双层异常密文时必须无条件清空全部 5 个敏感字段（含已解密的 Reality.PrivateKey）: conn=%+v plan=%+v", item.Connection, item.Plan)
				}
			}
		}
		if !found {
			t.Fatal("List 应保留异常档案的非敏元信息")
		}
	}
}
