package main

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"vpsladder/internal/model"
	"vpsladder/internal/store"
)

// ChooseFolder 让用户选一个目录，取消时返回空串。
func (a *App) ChooseFolder(title string) (string, error) {
	ctx := a.getContext()
	if ctx == nil {
		return "", fmt.Errorf("窗口尚未就绪")
	}
	if title == "" {
		title = "选择目录"
	}
	return runtime.OpenDirectoryDialog(ctx, runtime.OpenDialogOptions{
		Title: title,
	})
}

// MigrateDataDir 把当前数据目录整份复制到 newDir，并把默认目录指向它。
// 返回旧目录与新目录；需要重启后生效。
func (a *App) MigrateDataDir(newDir string) (map[string]string, error) {
	if newDir == "" {
		return nil, fmt.Errorf("目录为空")
	}
	current, err := store.ResolveRoot()
	if err != nil {
		return nil, err
	}
	same, _ := filepath.Abs(current)
	target, _ := filepath.Abs(newDir)
	if same == target {
		return nil, fmt.Errorf("新目录和当前目录相同")
	}
	if err := os.MkdirAll(target, 0o700); err != nil {
		return nil, fmt.Errorf("创建目录失败：%w", err)
	}
	// Windows 下收紧迁移目录的 NTFS ACL，避免迁至用户目录外时继承 Users 只读权限（SEC-08）
	_ = store.RestrictDirToOwner(target)
	// 目标里已有内容时先确认不是覆盖别人的目录
	if entries, err := os.ReadDir(target); err == nil && len(entries) > 0 {
		if _, err := os.Stat(filepath.Join(target, "profiles")); err != nil {
			return nil, fmt.Errorf("目标目录非空且不是 vpsladder 数据目录")
		}
	}

	// 先断开代理（若系统代理由本程序接管则先还原再停内核），避免复制到一半内核还在写文件或留残指（UX-05）
	_ = a.Disconnect()

	if err := copyTree(current, target); err != nil {
		return nil, err
	}
	if err := store.PointTo(target); err != nil {
		return nil, fmt.Errorf("写入位置指针失败：%w", err)
	}
	return map[string]string{"from": current, "to": target}, nil
}

// copyTree 递归复制目录内容（跳过内存中的内核二进制与运行期文件）。
func copyTree(src, dst string) error {
	skipDir := map[string]bool{"core": true} // 内核二进制很大，重新解压即可
	skipFile := map[string]bool{"core.pid": true, "core.log": true, "location.txt": true}
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil || rel == "." {
			return nil
		}
		if info.IsDir() {
			if skipDir[info.Name()] {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o700)
		}
		if skipFile[info.Name()] {
			return nil
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(filepath.Join(dst, rel), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, in)
		return err
	})
}

// ExportBundle 把各节点的客户端产物打成一个 zip，返回保存路径（取消时为空）。
func (a *App) ExportBundle() (string, error) {
	svc, err := a.ensure()
	if err != nil {
		return "", err
	}
	profs, err := svc.List()
	if err != nil {
		return "", err
	}
	if len(profs) == 0 {
		return "", fmt.Errorf("还没有节点可导出")
	}
	ctx := a.getContext()
	if ctx == nil {
		return "", fmt.Errorf("窗口尚未就绪")
	}
	dst, err := runtime.SaveFileDialog(ctx, runtime.SaveDialogOptions{
		Title:           "导出客户端配置",
		DefaultFilename: fmt.Sprintf("vpsladder-configs-%s.zip", time.Now().Format("20060102")),
		Filters:         []runtime.FileFilter{{DisplayName: "Zip 压缩包", Pattern: "*.zip"}},
	})
	if err != nil || dst == "" {
		return "", err
	}

	return a.exportTo(dst, profs)
}

// exportTo 把给定节点打包到 dst，供 UI 与测试共用。
func (a *App) exportTo(dst string, profs []model.Profile) (string, error) {
	svc, err := a.ensure()
	if err != nil {
		return "", err
	}
	f, err := os.Create(dst)
	if err != nil {
		return "", err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	defer zw.Close()

	for _, p := range profs {
		dir := svc.ProfileDir(p.Connection.Name)
		safeName := filepath.Base(dir)
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || e.Name() == "profile.json" { // profile.json 里有 SSH 凭据，不打包
				continue
			}
			src := filepath.Join(dir, e.Name())
			in, err := os.Open(src)
			if err != nil {
				continue
			}
			w, err := zw.Create(filepath.ToSlash(filepath.Join("vpsladder", safeName, e.Name())))
			if err != nil {
				in.Close()
				continue
			}
			_, _ = io.Copy(w, in)
			in.Close()
		}
	}

	readme, err := zw.Create("vpsladder/README.txt")
	if err == nil {
		_, _ = readme.Write([]byte(exportReadme(profs)))
	}
	a.setLastExportDir(filepath.Dir(dst))
	return dst, nil
}

func exportReadme(profs []model.Profile) string {
	out := "vpsladder 导出包\n\n"
	out += "每个节点目录里包含：\n"
	out += "  links.txt            vless:// 与 hysteria2:// 链接，可直接导入客户端\n"
	out += "  mihomo.yaml          Clash/Mihomo 配置\n"
	out += "  sing-box-client.json sing-box 客户端配置\n"
	out += "  qr-*.png             二维码图片\n\n"
	out += "出于安全考虑，profile.json（含 SSH 凭据）没有打包。\n\n"
	out += "节点列表：\n"
	for _, p := range profs {
		out += fmt.Sprintf("  %-16s %s\n", p.Connection.Name, p.Connection.Host)
	}
	return out
}

// Restart 重启自身（迁移数据目录后使用）。
func (a *App) Restart() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	// 先以 --handoff 启动新进程，确认启动成功后再释放本实例锁并退出（C10 / C11）
	cmd := exec.Command(exe, filterRelaunchArgs(os.Args[1:], true)...)
	hideWindow(cmd)
	if err := cmd.Start(); err != nil {
		return
	}
	releaseSingleInstance()
	a.quitting.Store(true)
	if ctx := a.getContext(); ctx != nil {
		runtime.Quit(ctx)
	}
}
