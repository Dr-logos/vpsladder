package main

import "vpsladder/internal/ai"

// aiEvent 记录一条桌面端事件到 <数据目录>/logs/events.jsonl，供 AI 读取。
func aiEvent(level, event string, fields map[string]any) {
	ai.LogEvent(level, "desktop", event, fields)
}
