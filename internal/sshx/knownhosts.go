package sshx

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"
)

// KnownHostEntry 记录一个主机的指纹首次出现时间，用于首次信任（TOFU）。
type KnownHostEntry struct {
	Algo        string    `json:"algo"`
	Fingerprint string    `json:"fingerprint"`
	FirstSeen   time.Time `json:"first_seen"`
}

// KnownHosts 是本地指纹库。
type KnownHosts struct {
	path    string
	Entries map[string]KnownHostEntry `json:"entries"`
}

// LoadKnownHosts 读取指纹库；文件不存在时返回空库。
func LoadKnownHosts(path string) (*KnownHosts, error) {
	k := &KnownHosts{path: path, Entries: map[string]KnownHostEntry{}}
	if path == "" {
		return k, nil
	}
	body, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return k, nil
		}
		return nil, fmt.Errorf("读取已知主机文件失败：%w", err)
	}
	var onDisk KnownHosts
	if err := json.Unmarshal(body, &onDisk); err != nil {
		return nil, fmt.Errorf("已知主机文件已损坏：%w", err)
	}
	if onDisk.Entries != nil {
		k.Entries = onDisk.Entries
	}
	return k, nil
}

// Check 校验主机公钥。首次见到的指纹会被记录并返回 isNew=true。
func (k *KnownHosts) Check(host string, key ssh.PublicKey, insecure bool) (isNew bool, err error) {
	fp := ssh.FingerprintSHA256(key)
	keyID := normalizeHostKeyID(host)
	entry, ok := k.Entries[keyID]
	if !ok {
		k.Entries[keyID] = KnownHostEntry{
			Algo:        key.Type(),
			Fingerprint: fp,
			FirstSeen:   time.Now(),
		}
		_ = k.save()
		return true, nil
	}
	if entry.Fingerprint != fp {
		if insecure {
			return false, nil
		}
		return false, fmt.Errorf(
			"主机指纹与上次不同，已中止（防中间人）\n  主机: %s\n  已记录: %s\n  本次: %s\n如确认是重装系统，删除该条目后重试：%s",
			keyID, entry.Fingerprint, fp, k.path)
	}
	return false, nil
}

func normalizeHostKeyID(host string) string {
	if h, p, err := splitHostPort(host); err == nil {
		return fmt.Sprintf("%s:%s", h, p)
	}
	return host
}

func splitHostPort(s string) (string, string, error) {
	// 避免再引入 net.SplitHostPort 的 IPv6 复杂分支，这里只处理 host 或 host:port
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == ':' {
			if i == len(s)-1 {
				return "", "", fmt.Errorf("bad")
			}
			return s[:i], s[i+1:], nil
		}
	}
	return "", "", fmt.Errorf("no port")
}

func (k *KnownHosts) save() error {
	if k.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(k.path), 0o700); err != nil {
		return err
	}
	body, err := json.MarshalIndent(k, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(k.path, body, 0o600)
}
