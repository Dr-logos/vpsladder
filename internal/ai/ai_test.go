package ai

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpsladder/internal/model"
	"vpsladder/internal/store"
)

func TestBuildStatusSummarizesAndRedactsSecrets(t *testing.T) {
	root := t.TempDir()
	st, err := store.New(root)
	if err != nil {
		t.Fatal(err)
	}
	p := model.Profile{
		Attached:   true,
		Connection: model.Connection{Name: "node1", Host: "203.0.113.10", Port: 22, User: "root", Auth: model.AuthPassword, Password: "ssh-secret-xyz"},
		Plan: model.Plan{
			Name: "node1", Host: "203.0.113.10", Layout: model.LayoutIsolated, UseReality: true, UseHy2: true,
			Reality: model.RealityConfig{UUID: "uuid-secret-xyz", PrivateKey: "priv-secret-xyz", PublicKey: "pub", ShortID: "abcd", SNI: "example.com", Port: 8443},
			Hy2:     model.Hy2Config{Password: "hy2-secret-xyz", Port: 443, CertPinSHA256: "pin", CertSHA256: "cert"},
		},
		UpdatedAt: time.Now(),
	}
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("settings.json", `{"closeAction":"quit","routeMode":"global","tunMode":true}`)
	mustWrite("traffic.json", `{"totalUp":12,"totalDown":34}`)
	mustWrite(filepath.Join("core", "client.json"), `{
	  "inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":2080},{"type":"tun","tag":"tun-in"}],
	  "experimental":{"clash_api":{"external_controller":"127.0.0.1:9090","secret":"api-secret-xyz"}},
	  "route":{"rule_set":[{"type":"local","tag":"geosite-cn"}]}
	}`)

	got, err := BuildStatus(root)
	if err != nil {
		t.Fatal(err)
	}
	if got.ProfileCount != 1 || len(got.Profiles) != 1 {
		t.Fatalf("profile count = %d / %d", got.ProfileCount, len(got.Profiles))
	}
	if got.Profiles[0].Name != "node1" || !got.Profiles[0].Attached || got.Profiles[0].Layout != model.LayoutIsolated || !got.Profiles[0].Reality || !got.Profiles[0].Hy2 || !got.Profiles[0].Hy2Pinned {
		t.Fatalf("profile summary wrong: %+v", got.Profiles[0])
	}
	if got.Settings.RouteMode != "global" || !got.Settings.TunMode || got.Settings.CloseAction != "quit" {
		t.Fatalf("settings wrong: %+v", got.Settings)
	}
	if got.Traffic.TotalUp != 12 || got.Traffic.TotalDown != 34 {
		t.Fatalf("traffic wrong: %+v", got.Traffic)
	}
	rt := got.Runtime
	if rt.MixedPort != 2080 || rt.APIPort != 9090 || !rt.TunInbound || rt.ConfigRouteMode != "rule" {
		t.Fatalf("runtime wrong: %+v", rt)
	}
	if rt.CoreRunning {
		t.Fatalf("core 不应被视为运行中（没有有效 pid）")
	}

	// 输出里不能出现任何口令/密钥。
	raw, _ := json.Marshal(got)
	for _, secret := range []string{"ssh-secret-xyz", "hy2-secret-xyz", "uuid-secret-xyz", "priv-secret-xyz", "api-secret-xyz"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("status JSON 泄漏了敏感值 %q", secret)
		}
	}
}

func TestRunChecksNoProfilesWarnsAndSkipsRuntime(t *testing.T) {
	rep := RunChecks(t.TempDir())
	if !rep.OK {
		t.Fatalf("没有 fail 时应 OK，实际 summary=%s", rep.Summary)
	}
	var profilesWarn, coreSkip bool
	for _, c := range rep.Checks {
		switch c.Name {
		case "profiles":
			profilesWarn = c.Status == "warn"
		case "core_process":
			coreSkip = c.Status == "skip"
		}
	}
	if !profilesWarn || !coreSkip {
		t.Fatalf("checks 不符合预期: %+v", rep.Checks)
	}
}

func TestLogEventAndReadEvents(t *testing.T) {
	root := t.TempDir()
	if err := LogEventTo(root, "info", "cli", "command", map[string]any{"command": "ai", "exitCode": 0}); err != nil {
		t.Fatal(err)
	}
	if err := LogEventTo(root, "error", "desktop", "proxy_start_failed", map[string]any{"error": strings.Repeat("x", 1000)}); err != nil {
		t.Fatal(err)
	}
	ev := ReadEvents(root, 10)
	if len(ev) != 2 {
		t.Fatalf("events = %d, want 2", len(ev))
	}
	if ev[0]["event"] != "command" || ev[0]["component"] != "cli" {
		t.Fatalf("first event wrong: %v", ev[0])
	}
	fields, _ := ev[1]["fields"].(map[string]any)
	errMsg, _ := fields["error"].(string)
	if len(errMsg) > 420 || !strings.HasSuffix(errMsg, "…") {
		t.Fatalf("长错误信息应被截断: len=%d", len(errMsg))
	}
}

func TestReadTail(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.log")
	if err := os.WriteFile(p, []byte("a\r\nb\nc\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, err := ReadTail(p, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 || lines[0] != "b" || lines[1] != "c" {
		t.Fatalf("tail = %v", lines)
	}
}

func TestLogEventRotatesWhenExceedingLimit(t *testing.T) {
	prev := maxEventsLogBytes
	maxEventsLogBytes = 256
	t.Cleanup(func() { maxEventsLogBytes = prev })

	root := t.TempDir()
	for i := 0; i < 6; i++ {
		if err := LogEventTo(root, "info", "cli", "rot_test", map[string]any{"seq": i, "pad": strings.Repeat("a", 80)}); err != nil {
			t.Fatalf("LogEventTo #%d: %v", i, err)
		}
	}
	evPath := EventsPath(root)
	if _, err := os.Stat(evPath + ".1"); err != nil {
		t.Fatalf("超过阈值后应生成轮转旧档 events.jsonl.1: %v", err)
	}
	fi, err := os.Stat(evPath)
	if err != nil {
		t.Fatalf("主事件日志应存在: %v", err)
	}
	if fi.Size() > maxEventsLogBytes {
		t.Fatalf("轮转后主文件大小 %d 不应超过阈值 %d", fi.Size(), maxEventsLogBytes)
	}
	evs := ReadEvents(root, 4)
	if len(evs) < 2 {
		t.Fatalf("轮转后 ReadEvents 仍应可读最近事件，实际 %d 条", len(evs))
	}
}
