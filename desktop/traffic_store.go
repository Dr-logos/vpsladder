package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"vpsladder/internal/store"
)

type trafficStats struct {
	TotalUp   int64 `json:"totalUp"`
	TotalDown int64 `json:"totalDown"`
}

var trafficSaveMu sync.Mutex

func trafficStatsPath() (string, error) {
	root, err := store.ResolveRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "traffic.json"), nil
}

func loadTrafficStats(path string) (int64, int64) {
	body, err := os.ReadFile(path)
	if err != nil {
		return 0, 0
	}
	var st trafficStats
	if err := json.Unmarshal(body, &st); err != nil {
		return 0, 0
	}
	if st.TotalUp < 0 {
		st.TotalUp = 0
	}
	if st.TotalDown < 0 {
		st.TotalDown = 0
	}
	return st.TotalUp, st.TotalDown
}

func saveTrafficStats(path string, up, down int64) error {
	if up < 0 {
		up = 0
	}
	if down < 0 {
		down = 0
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	body, err := json.MarshalIndent(trafficStats{TotalUp: up, TotalDown: down}, "", "  ")
	if err != nil {
		return err
	}

	trafficSaveMu.Lock()
	defer trafficSaveMu.Unlock()

	tmp, err := os.CreateTemp(dir, "traffic-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	_ = os.Chmod(tmpPath, 0o600)
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func loadSavedTraffic() {
	path, err := trafficStatsPath()
	if err != nil {
		return
	}
	up, down := loadTrafficStats(path)
	proxyMu.Lock()
	totalUp, totalDown = up, down
	proxyMu.Unlock()
}

func flushTraffic() {
	path, err := trafficStatsPath()
	if err != nil {
		return
	}
	proxyMu.Lock()
	up, down := totalUp, totalDown
	proxyMu.Unlock()
	_ = saveTrafficStats(path, up, down)
}
