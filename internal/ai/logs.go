package ai

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"vpsladder/internal/store"
)

// Event 是 events.jsonl 的一行：给 AI / 自动化读的结构化事件。
type Event struct {
	Time      string         `json:"time"`
	Level     string         `json:"level"`
	Component string         `json:"component"`
	Event     string         `json:"event"`
	Fields    map[string]any `json:"fields,omitempty"`
}

// EventsPath 返回事件日志路径：<数据目录>/logs/events.jsonl。
func EventsPath(root string) string {
	return filepath.Join(root, "logs", "events.jsonl")
}

var (
	eventsMu          sync.Mutex
	maxEventsLogBytes int64 = 5 * 1024 * 1024 // SEC-06: 单文件上限 5 MiB，超过后轮转至 events.jsonl.1（最多保留 1 份旧档）
)

// LogEvent 以默认数据目录记录一条事件；失败时静默忽略（日志不能影响主流程）。
func LogEvent(level, component, event string, fields map[string]any) {
	root, err := store.ResolveRoot()
	if err != nil {
		return
	}
	_ = LogEventTo(root, level, component, event, fields)
}

// LogEventTo 向 <root>/logs/events.jsonl 追加一行 JSON。
// 事件里的字符串字段会被截断到 400 字符，避免异常长的错误信息污染日志。
func LogEventTo(root, level, component, event string, fields map[string]any) error {
	ev := Event{
		Time:      time.Now().Format("2006-01-02T15:04:05.000Z07:00"),
		Level:     level,
		Component: component,
		Event:     event,
		Fields:    sanitizeFields(fields),
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	if err := os.MkdirAll(filepath.Join(root, "logs"), 0o700); err != nil {
		return err
	}
	eventsMu.Lock()
	defer eventsMu.Unlock()
	evPath := EventsPath(root)
	if maxEventsLogBytes > 0 {
		if fi, statErr := os.Stat(evPath); statErr == nil && fi.Size()+int64(len(line)) > maxEventsLogBytes {
			backup := evPath + ".1"
			_ = os.Remove(backup)
			_ = os.Rename(evPath, backup)
		}
	}
	f, err := os.OpenFile(evPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(line)
	return err
}

func sanitizeFields(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if s, ok := v.(string); ok {
			out[k] = truncate(s, 400)
			continue
		}
		out[k] = v
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ReadTail 返回文本文件最后 n 条非空行；文件较大时只读取末尾 64 KiB。
func ReadTail(path string, n int) ([]string, error) {
	if n <= 0 {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	const maxRead = 64 * 1024
	size := fi.Size()
	readSize := int64(maxRead)
	if size < readSize {
		readSize = size
	}
	if readSize <= 0 {
		return nil, nil
	}
	buf := make([]byte, readSize)
	if _, err := f.ReadAt(buf, size-readSize); err != nil && err != io.EOF {
		return nil, err
	}
	lines := strings.Split(string(buf), "\n")
	if size > readSize && len(lines) > 0 {
		lines = lines[1:] // 丢掉可能被截断的首行
	}
	out := make([]string, 0, n)
	for i := len(lines) - 1; i >= 0 && len(out) < n; i-- {
		l := strings.TrimRight(lines[i], "\r")
		if strings.TrimSpace(l) == "" {
			continue
		}
		out = append(out, l)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// ReadEvents 返回事件日志最后 n 条（跳过无法解析的行；刚轮转时不足 n 条则向前补读 events.jsonl.1）。
func ReadEvents(root string, n int) []map[string]any {
	if n <= 0 {
		return nil
	}
	evPath := EventsPath(root)
	lines, err := ReadTail(evPath, n)
	if err != nil {
		lines = nil
	}
	if len(lines) < n {
		if prev, pErr := ReadTail(evPath+".1", n-len(lines)); pErr == nil && len(prev) > 0 {
			lines = append(prev, lines...)
		}
	}
	var out []map[string]any
	for _, l := range lines {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

// LogDump 是 `ladder ai logs` 的输出。
type LogDump struct {
	DataDir   string           `json:"dataDir"`
	CoreLog   string           `json:"coreLog"`
	EventsLog string           `json:"eventsLog"`
	Core      []string         `json:"core"`
	Events    []map[string]any `json:"events"`
}

// DumpLogs 读取内核日志与事件日志的最后 n 条。
func DumpLogs(root string, n int) (*LogDump, error) {
	r, err := resolveRoot(root)
	if err != nil {
		return nil, err
	}
	d := &LogDump{
		DataDir:   r,
		CoreLog:   filepath.Join(r, "core", "core.log"),
		EventsLog: EventsPath(r),
	}
	if lines, err := ReadTail(d.CoreLog, n); err == nil {
		d.Core = lines
	}
	d.Events = ReadEvents(r, n)
	return d, nil
}
