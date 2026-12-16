package apply

import (
	_ "embed"
	"fmt"
	"strings"
	"time"

	"vpsladder/internal/model"
	"vpsladder/internal/sshx"
)

//go:embed assets/uninstall.sh
var uninstallScript string

// Uninstall 卸载远端服务；purge=true 时连二进制和证书一起删除。
func Uninstall(c *sshx.Client, purge bool, h Hooks) error {
	script := strings.NewReplacer("__PURGE__", boolWord(purge)).Replace(uninstallScript)
	_, err := c.RunScript(script, 3*time.Minute, h.emit)
	return err
}

// RenderBootstrap 供 --dry-run 打印引导脚本。
func RenderBootstrap(p model.Plan) string {
	cn, san := certNames(p.Host)
	return strings.NewReplacer(
		"__CN__", cn,
		"__SAN__", san,
		"__LAYOUT__", p.EffectiveLayout(),
	).Replace(bootstrapScript)
}

// RenderApply 供 --dry-run 打印应用脚本。
func RenderApply(p model.Plan) string {
	return strings.NewReplacer(
		"__PORTS__", strings.Join(p.Ports(), " "),
		"__NAME__", sanitizeName(p.Name),
		"__BBR__", boolWord(p.EnableBBR),
		"__LAYOUT__", p.EffectiveLayout(),
		"__GOMEMLIMIT_LINE__", "",
	).Replace(applyScript)
}

// Describe 返回一句人类可读的方案描述。
func Describe(p model.Plan) string {
	var parts []string
	if p.UseReality {
		parts = append(parts, fmt.Sprintf("VLESS-REALITY TCP/%d（伪装 %s）", p.Reality.Port, p.Reality.SNI))
	}
	if p.UseHy2 {
		parts = append(parts, fmt.Sprintf("Hysteria2 UDP/%d", p.Hy2.Port))
	}
	return strings.Join(parts, " + ")
}
