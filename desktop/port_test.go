//go:build windows

package main

import (
	"net"
	"strconv"
	"testing"
)

// TestFreePortSkipsOccupied 端口被占用时必须换一个可用的。
func TestFreePortSkipsOccupied(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("占位监听失败: %v", err)
	}
	defer l.Close()
	busy := l.Addr().(*net.TCPAddr).Port

	got := freePort(busy)
	if got == busy {
		t.Fatalf("%d 已被占用，却仍返回它", busy)
	}
	// 返回的端口应能立刻绑定
	l2, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(got))
	if err != nil {
		t.Fatalf("返回的端口 %d 不可用: %v", got, err)
	}
	l2.Close()
}
