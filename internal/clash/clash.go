// Package clash 是 sing-box clash_api 的最小客户端：实时速率、连接列表、节点切换。
package clash

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client 指向本地 clash_api。
type Client struct {
	Base       string
	Secret     string
	HTTP       *http.Client
	StreamHTTP *http.Client
}

// NewWithSecret 创建带 Bearer Secret 鉴权的客户端，防止本机未授权访问 clash_api。
func NewWithSecret(apiPort int, secret string) *Client {
	streamTr := http.DefaultTransport.(*http.Transport).Clone()
	streamTr.ResponseHeaderTimeout = 6 * time.Second
	return &Client{
		Base:       fmt.Sprintf("http://127.0.0.1:%d", apiPort),
		Secret:     secret,
		HTTP:       &http.Client{Timeout: 6 * time.Second},
		StreamHTTP: &http.Client{Transport: streamTr},
	}
}

func (c *Client) newRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	if strings.TrimSpace(c.Secret) == "" {
		return nil, fmt.Errorf("clash_api 缺少鉴权 secret")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Secret)
	return req, nil
}

// Sample 是一秒的上下行字节数。
type Sample struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

// Stream 持续读取 /traffic（SSE），每来一条调用一次 fn，直到 ctx 结束或出错。
func (c *Client) Stream(ctx context.Context, fn func(Sample)) error {
	req, err := c.newRequest(ctx, "GET", "/traffic", nil)
	if err != nil {
		return err
	}
	cli := c.StreamHTTP
	if cli == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.ResponseHeaderTimeout = 6 * time.Second
		cli = &http.Client{Transport: tr}
	}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("流量接口返回 HTTP %d", resp.StatusCode)
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 8*1024), 256*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var s Sample
		if err := json.Unmarshal([]byte(line), &s); err == nil {
			fn(s)
		}
	}
	return sc.Err()
}

// Connection 是一条活动连接。
type Connection struct {
	Host     string `json:"host"`
	DestPort string `json:"destPort"`
	Network  string `json:"network"`
	Chain    string `json:"chain"`
	Up       int64  `json:"upload"`
	Down     int64  `json:"download"`
}

// Connections 拉当前连接列表。
func (c *Client) Connections() ([]Connection, error) {
	req, err := c.newRequest(context.Background(), "GET", "/connections", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("连接列表返回 HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Connections []struct {
			Metadata struct {
				Host          string `json:"host"`
				DestinationIP string `json:"destinationIP"`
				DestPort      string `json:"destinationPort"`
				Network       string `json:"network"`
			} `json:"metadata"`
			Upload   int64    `json:"upload"`
			Download int64    `json:"download"`
			Chains   []string `json:"chains"`
		} `json:"connections"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	out := make([]Connection, 0, len(payload.Connections))
	for _, conn := range payload.Connections {
		host := conn.Metadata.Host
		if host == "" {
			host = conn.Metadata.DestinationIP
		}
		chain := ""
		if len(conn.Chains) > 0 {
			chain = strings.Join(conn.Chains, " → ")
		}
		out = append(out, Connection{
			Host:     host,
			DestPort: conn.Metadata.DestPort,
			Network:  conn.Metadata.Network,
			Chain:    chain,
			Up:       conn.Upload,
			Down:     conn.Download,
		})
	}
	return out, nil
}

// Version 读取 clash_api /version，用于无 selector 的临时测速内核就绪检查。
func (c *Client) Version(ctx context.Context) (string, error) {
	req, err := c.newRequest(ctx, "GET", "/version", nil)
	if err != nil {
		return "", err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("版本接口返回 HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return "", err
	}
	return payload.Version, nil
}

// Delay 触发一次节点延迟测试，返回毫秒。
func (c *Client) Delay(node, targetURL string) (int, error) {
	return c.DelayContext(context.Background(), node, targetURL)
}

// DelayContext 带上下文控制地触发一次节点延迟测试，返回毫秒。
func (c *Client) DelayContext(ctx context.Context, node, targetURL string) (int, error) {
	if targetURL == "" {
		targetURL = "http://cp.cloudflare.com/generate_204"
	}
	path := fmt.Sprintf("/proxies/%s/delay?timeout=5000&url=%s", url.PathEscape(node), url.QueryEscape(targetURL))
	req, err := c.newRequest(ctx, "GET", path, nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return 0, fmt.Errorf("测速失败：HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Delay int `json:"delay"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return 0, err
	}
	if payload.Delay <= 0 {
		return 0, fmt.Errorf("节点不通")
	}
	return payload.Delay, nil
}

// Select 切换 selector 当前节点。
func (c *Client) Select(group, node string) error {
	body := strings.NewReader(fmt.Sprintf(`{"name":%q}`, node))
	req, err := c.newRequest(context.Background(), "PUT", "/proxies/"+url.PathEscape(group), body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("切换失败：HTTP %d", resp.StatusCode)
	}
	return nil
}

// Current 返回 selector 当前选中的节点。
func (c *Client) Current(group string) (string, error) {
	req, err := c.newRequest(context.Background(), "GET", "/proxies/"+url.PathEscape(group), nil)
	if err != nil {
		return "", err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("读取当前节点失败：HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Now string `json:"now"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return "", err
	}
	return payload.Now, nil
}

// NodeNames 返回选择器里可选的所有节点 tag。
func (c *Client) NodeNames() ([]string, error) {
	req, err := c.newRequest(context.Background(), "GET", "/proxies/proxy", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("读取节点列表失败：HTTP %d", resp.StatusCode)
	}
	var body struct {
		All []string `json:"all"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	return body.All, nil
}
