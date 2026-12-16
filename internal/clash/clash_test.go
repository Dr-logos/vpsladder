package clash

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestClientSendsBearerSecret 验证所有 clash_api 请求均携带 Bearer 鉴权令牌，
// 且服务端返回 401 时客户端正确报错。
func TestClientSendsBearerSecret(t *testing.T) {
	const wantSecret = "unit-test-secret-token"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/proxies/proxy":
			if r.Method == "PUT" {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			_, _ = w.Write([]byte(`{"now":"hy2","all":["hy2","reality"]}`))
		case "/proxies/hy2/delay":
			if r.URL.Query().Get("url") != "http://cp.cloudflare.com/generate_204?a=1&b=2" {
				http.Error(w, "bad url query", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"delay":123}`))
		case "/connections":
			_, _ = w.Write([]byte(`{"connections":[{"metadata":{"host":"example.com","destinationPort":"443","network":"tcp"},"upload":10,"download":20,"chains":["hy2"]}]}`))
		case "/traffic":
			_, _ = w.Write([]byte("{\"up\":12,\"down\":34}\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 空 secret 必须在客户端侧直接拒绝
	empty := &Client{Base: srv.URL, Secret: "", HTTP: srv.Client()}
	if _, err := empty.Current("proxy"); err == nil {
		t.Fatal("空 secret 不应允许发起 clash_api 请求")
	}

	// 未携带正确 secret 必须被拒绝
	bad := &Client{Base: srv.URL, Secret: "wrong", HTTP: srv.Client()}
	if _, err := bad.Current("proxy"); err == nil {
		t.Fatal("错误 secret 不应通过鉴权")
	}

	cli := &Client{Base: srv.URL, Secret: wantSecret, HTTP: srv.Client()}
	if now, err := cli.Current("proxy"); err != nil || now != "hy2" {
		t.Fatalf("Current = %q err=%v", now, err)
	}
	if names, err := cli.NodeNames(); err != nil || len(names) != 2 {
		t.Fatalf("NodeNames = %v err=%v", names, err)
	}
	if err := cli.Select("proxy", "reality"); err != nil {
		t.Fatalf("Select: %v", err)
	}
	if ms, err := cli.Delay("hy2", "http://cp.cloudflare.com/generate_204?a=1&b=2"); err != nil || ms != 123 {
		t.Fatalf("Delay = %d err=%v", ms, err)
	}
	if conns, err := cli.Connections(); err != nil || len(conns) != 1 || conns[0].Host != "example.com" {
		t.Fatalf("Connections = %+v err=%v", conns, err)
	}
	var got Sample
	if err := cli.Stream(context.Background(), func(s Sample) { got = s }); err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if got.Up != 12 || got.Down != 34 {
		t.Fatalf("Stream sample = %+v", got)
	}
}
