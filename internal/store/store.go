// Package store 负责本机档案持久化：节点配置、已知主机指纹、客户端产物。
package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"vpsladder/internal/model"
)

// Store 是档案根目录。
type Store struct {
	Root string
}

// DefaultRoot 返回平台默认目录。
func DefaultRoot() (string, error) {
	if dir := strings.TrimSpace(os.Getenv("VPSLADDER_HOME")); dir != "" {
		return dir, nil
	}
	if base := os.Getenv("LOCALAPPDATA"); base != "" {
		return filepath.Join(base, "vpsladder"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".vpsladder"), nil
}

// locationFile 记录迁移后的实际数据目录（放在默认目录里当指针）。
const locationFile = "location.txt"

// ResolveRoot 返回实际使用的数据目录：
// 优先读默认目录下的 location.txt（迁移过的话），否则用默认目录。
func ResolveRoot() (string, error) {
	base, err := DefaultRoot()
	if err != nil {
		return "", err
	}
	body, err := os.ReadFile(filepath.Join(base, locationFile))
	if err != nil {
		return base, nil
	}
	target := strings.TrimSpace(string(body))
	if target == "" || target == base {
		return base, nil
	}
	if st, err := os.Stat(target); err != nil || !st.IsDir() {
		return base, nil
	}
	return target, nil
}

// PointTo 把默认目录指向新位置，下次启动生效。
func PointTo(target string) error {
	base, err := DefaultRoot()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return err
	}
	_ = RestrictDirToOwner(base)
	return writeFileAtomic(filepath.Join(base, locationFile), []byte(target+"\n"), 0o600)
}

// New 构造 Store 并确保目录存在。
func New(root string) (*Store, error) {
	if root == "" {
		r, err := ResolveRoot()
		if err != nil {
			return nil, err
		}
		root = r
	}
	s := &Store{Root: root}
	if err := os.MkdirAll(filepath.Join(root, "profiles"), 0o700); err != nil {
		return nil, err
	}
	// SEC-05: 无论默认 %LOCALAPPDATA%\vpsladder 还是自定义 -home/VPSLADDER_HOME，初始化时均收紧 Windows NTFS ACL
	_ = RestrictDirToOwner(root)
	return s, nil
}

// KnownHostsPath 返回指纹库路径。
func (s *Store) KnownHostsPath() string {
	return filepath.Join(s.Root, "known_hosts.json")
}

// ProfileDir 返回某个节点的产物目录。
func (s *Store) ProfileDir(name string) string {
	return filepath.Join(s.Root, "profiles", slug(name))
}

func (s *Store) profilePath(name string) string {
	return filepath.Join(s.ProfileDir(name), "profile.json")
}

// Save 写入档案（0600），敏感 SSH 凭据与节点密钥（REALITY PrivateKey / HY2 Password）在 Windows 下经 DPAPI 加密后落盘。
func (s *Store) Save(p model.Profile) error {
	dir := s.ProfileDir(p.Connection.Name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	toSave := p
	var err error
	if toSave.Connection.Password, err = protectSecret(p.Connection.Password); err != nil {
		return err
	}
	if toSave.Connection.KeyInline, err = protectSecret(p.Connection.KeyInline); err != nil {
		return err
	}
	if toSave.Connection.Passphrase, err = protectSecret(p.Connection.Passphrase); err != nil {
		return err
	}
	if toSave.Plan.Reality.PrivateKey, err = protectSecret(p.Plan.Reality.PrivateKey); err != nil {
		return err
	}
	if toSave.Plan.Hy2.Password, err = protectSecret(p.Plan.Hy2.Password); err != nil {
		return err
	}
	body, err := json.MarshalIndent(toSave, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, "profile.json"), body, 0o600)
}

// writeFileAtomic 通过同目录临时文件 + 0600 权限 + Sync + Rename 实现原子写盘，
// 防止断电或意外中止导致敏感档案（profile.json / location.txt）被截断损坏。
func writeFileAtomic(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return err
	}
	keep = true
	return nil
}

func decryptProfile(p *model.Profile) error {
	cp := *p
	var err error
	if cp.Connection.Password, err = unprotectSecret(cp.Connection.Password); err != nil {
		return err
	}
	if cp.Connection.KeyInline, err = unprotectSecret(cp.Connection.KeyInline); err != nil {
		return err
	}
	if cp.Connection.Passphrase, err = unprotectSecret(cp.Connection.Passphrase); err != nil {
		return err
	}
	if cp.Plan.Reality.PrivateKey, err = unprotectSecret(cp.Plan.Reality.PrivateKey); err != nil {
		return err
	}
	if cp.Plan.Hy2.Password, err = unprotectSecret(cp.Plan.Hy2.Password); err != nil {
		return err
	}
	// F3: 防御性校验——若解密后字段仍包含完整 Windows DPAPI 密文块（如旧版 v1.5.x 与 v1.6.x 混用同一数据目录导致的二次封装），
	// 明确报错而非把密文当作明文代理口令发往远端导致静默 404 或 TUN 反复回滚。
	for _, item := range []struct {
		field string
		val   string
	}{
		{"connection.password", cp.Connection.Password},
		{"connection.key_inline", cp.Connection.KeyInline},
		{"connection.passphrase", cp.Connection.Passphrase},
		{"plan.reality.private_key", cp.Plan.Reality.PrivateKey},
		{"plan.hy2.password", cp.Plan.Hy2.Password},
	} {
		if looksLikeResidualDPAPICiphertext(item.val) {
			return fmt.Errorf("节点凭据（%s）仍为 DPAPI 密文，可能被旧版本混用写入；请在当前版本重新部署或刷新挂接", item.field)
		}
	}
	*p = cp
	return nil
}

// dpapiBlobHeader 是 Windows CryptProtectData 密文块的固定版本与 Provider GUID 前缀（16 字节）。
var dpapiBlobHeader = []byte{0x01, 0x00, 0x00, 0x00, 0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0}

func looksLikeResidualDPAPICiphertext(val string) bool {
	if !strings.HasPrefix(val, secretPrefix) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(val, secretPrefix))
	if err != nil || len(raw) < len(dpapiBlobHeader) {
		return false
	}
	return bytes.HasPrefix(raw, dpapiBlobHeader)
}

// Load 读取档案并透明解密敏感 SSH 凭据。
func (s *Store) Load(name string) (model.Profile, error) {
	var p model.Profile
	body, err := os.ReadFile(s.profilePath(name))
	if err != nil {
		if os.IsNotExist(err) {
			return p, fmt.Errorf("找不到名为 %q 的档案（先运行 ladder list 看看）", name)
		}
		return p, err
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return p, err
	}
	if err := decryptProfile(&p); err != nil {
		return p, err
	}
	return p, nil
}

// Exists 判断档案是否存在。
func (s *Store) Exists(name string) bool {
	_, err := os.Stat(s.profilePath(name))
	return err == nil
}

// List 返回全部档案，按更新时间倒序。
func (s *Store) List() ([]model.Profile, error) {
	entries, err := os.ReadDir(filepath.Join(s.Root, "profiles"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []model.Profile
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		body, err := os.ReadFile(filepath.Join(s.Root, "profiles", e.Name(), "profile.json"))
		if err != nil {
			continue
		}
		var p model.Profile
		if json.Unmarshal(body, &p) == nil {
			if decryptProfile(&p) != nil {
				// O1: 跨机器/跨 Windows 账户或损坏/残密档案解密失败时，无条件清空全部 5 个敏感字段
				// （不依赖是否带 dpapi: 前缀），仅保留非敏节点元信息展示，避免从列表中静默消失或泄漏已解密字段。
				p.Connection.Password = ""
				p.Connection.KeyInline = ""
				p.Connection.Passphrase = ""
				p.Plan.Reality.PrivateKey = ""
				p.Plan.Hy2.Password = ""
			}
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	return out, nil
}

// Delete 删除档案目录。
func (s *Store) Delete(name string) error {
	return os.RemoveAll(s.ProfileDir(name))
}

func slug(name string) string {
	trimmed := strings.TrimSpace(name)
	var b strings.Builder
	mutated := false
	for _, r := range trimmed {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
			mutated = true
		default:
			b.WriteByte('_')
			mutated = true
		}
	}
	out := b.String()
	if out == "" || out == "." || out == ".." {
		return "node"
	}
	// 当原始名称包含被替换的字符（如空格、斜杠、中文）时附加短哈希，避免 "a b" 与 "a-b" 碰撞覆盖
	if mutated {
		sum := sha256.Sum256([]byte(trimmed))
		return out + "-" + hex.EncodeToString(sum[:3])
	}
	return out
}
