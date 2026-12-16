package apply

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"testing"
)

func buildTarGz(t *testing.T, entries map[string]string) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range entries {
		hdr := &tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func TestExtractFromTarGz(t *testing.T) {
	archive := buildTarGz(t, map[string]string{
		"sing-box-1.14.9-linux-amd64/sing-box": "FAKEBINARY",
		"sing-box-1.14.9-linux-amd64/LICENSE":  "MIT",
	})
	body, err := extractFromTarGz(archive)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "FAKEBINARY" {
		t.Fatalf("取出的不是 sing-box 可执行文件: %q", string(body))
	}
}

func TestExtractFromTarGzMissing(t *testing.T) {
	archive := buildTarGz(t, map[string]string{"x/LICENSE": "MIT"})
	if _, err := extractFromTarGz(archive); err == nil {
		t.Fatal("没有 sing-box 时应报错")
	}
}

func TestExtractFromTarGzNotGzip(t *testing.T) {
	if _, err := extractFromTarGz(bytes.NewReader([]byte("not gzip"))); err == nil {
		t.Fatal("非 gzip 数据应报错")
	}
}
