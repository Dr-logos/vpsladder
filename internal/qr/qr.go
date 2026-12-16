// Package qr 把节点链接渲染成二维码：PNG（给 GUI / 文件）与 ASCII（给终端）。
package qr

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

// Level 是纠错等级，手机扫屏幕用 Medium 足够。
const Level = qrcode.Medium

// PNG 生成二维码 PNG 字节。
func PNG(content string, size int) ([]byte, error) {
	if strings.TrimSpace(content) == "" {
		return nil, fmt.Errorf("内容为空")
	}
	if size <= 0 {
		size = 512
	}
	return qrcode.Encode(content, Level, size)
}

// DataURL 生成可直接塞进 <img src> 的 data URL。
func DataURL(content string, size int) (string, error) {
	raw, err := PNG(content, size)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(raw), nil
}

// ASCII 在终端里画二维码，用半块字符省高度。
func ASCII(content string) (string, error) {
	if strings.TrimSpace(content) == "" {
		return "", fmt.Errorf("内容为空")
	}
	q, err := qrcode.New(content, Level)
	if err != nil {
		return "", err
	}
	m := q.Bitmap()
	if len(m) == 0 {
		return "", fmt.Errorf("二维码生成失败")
	}
	const border = 2
	w := len(m) + border*2
	at := func(x, y int) bool {
		if x < border || y < border || x >= border+len(m) || y >= border+len(m[0]) {
			return false
		}
		return m[y-border][x-border]
	}
	var b strings.Builder
	for y := 0; y < w; y += 2 {
		for x := 0; x < w; x++ {
			top := at(x, y)
			bottom := false
			if y+1 < w {
				bottom = at(x, y+1)
			}
			switch {
			case top && bottom:
				b.WriteString("█")
			case top && !bottom:
				b.WriteString("▀")
			case !top && bottom:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteString("\n")
	}
	return b.String(), nil
}

// WriteFiles 为每个标签写一张 PNG，返回标签到路径的映射。
func WriteFiles(dir string, links map[string]string) (map[string]string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for label, link := range links {
		raw, err := PNG(link, 512)
		if err != nil {
			return out, fmt.Errorf("%s 二维码生成失败：%w", label, err)
		}
		path := filepath.Join(dir, "qr-"+label+".png")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			return out, err
		}
		out[label] = path
	}
	return out, nil
}

// Split 把链接按协议拆成 标签→链接。
func Split(uris []string) map[string]string {
	out := map[string]string{}
	for _, u := range uris {
		switch {
		case strings.HasPrefix(u, "vless://"):
			out["reality"] = u
		case strings.HasPrefix(u, "hysteria2://"):
			out["hy2"] = u
		}
	}
	return out
}
