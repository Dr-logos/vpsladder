package cli

import (
	"testing"
	"time"

	"vpsladder/internal/model"
	"vpsladder/internal/store"
)

// TestCmdSetupBlocksLocalDuplicateWithoutYes 验证非交互模式下本地同名节点未传 -yes 时被拦截且原档案不被覆盖。
func TestCmdSetupBlocksLocalDuplicateWithoutYes(t *testing.T) {
	home := t.TempDir()
	st, err := store.New(home)
	if err != nil {
		t.Fatal(err)
	}
	orig := model.Profile{
		Connection: model.Connection{
			Name:     "my-node",
			Host:     "203.0.113.10",
			Port:     22,
			User:     "root",
			Auth:     model.AuthPassword,
			Password: "orig-password",
		},
		Plan:      model.Plan{Name: "my-node", Host: "203.0.113.10", UseHy2: true, Hy2: model.Hy2Config{Port: 443, Password: "orig-hy2"}},
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
	if err := st.Save(orig); err != nil {
		t.Fatal(err)
	}

	code := cmdSetup([]string{
		"-home", home,
		"-name", "my-node",
		"-host", "198.51.100.20",
		"-secret", "friend-password",
	})
	if code == 0 {
		t.Fatal("未带 -yes 时本地同名节点应拒绝静默覆盖")
	}

	got, err := st.Load("my-node")
	if err != nil {
		t.Fatalf("原档案应仍可读: %v", err)
	}
	if got.Connection.Host != "203.0.113.10" || got.Plan.Hy2.Password != "orig-hy2" {
		t.Fatalf("原档案被意外篡改: host=%s hy2=%s", got.Connection.Host, got.Plan.Hy2.Password)
	}
}
