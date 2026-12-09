# ctls

纯 Go 1.27 实现的声明式多版本 TLS 与 HTTP/2 协议栈，零 CGo、零 uTLS 依赖。

## 目录结构

| 包 | 职责 |
| --- | --- |
| `profile` | 跨层多版本行为画像定义与并发安全注册表（`Register` / `Get` / `List` / `Clone`）。 |
| `profile/chrome` | Chromium / BoringSSL / `net/spdy` 家族客户端画像（共享基线 + 按版本增量，如 `chrome/133`）。 |
| `profile/nginx` | Nginx / OpenSSL 家族服务端画像（共享基线 + 按版本增量，如 `nginx/1.31-openssl3.5`）。 |
| `tls` | 基于 Go 1.27 `crypto/tls` 独立化的 TLS 1.2/1.3 协议引擎，完全由 `profile` 驱动，并提供无 `unsafe` 的握手 Hook。 |
| `h2` | 由 `H2ClientProfile` 驱动的纯 Go HTTP/2 客户端引擎（有序头、流控补窗与异常状态机）。 |

## 使用示例

```go
package main

import (
	"context"
	"net"

	"ctls/h2"
	"ctls/profile"
	_ "ctls/profile/chrome"
	ctls "ctls/tls"
)

func example(raw net.Conn) (*h2.Response, error) {
	p, _ := profile.Get("chrome/133")
	tlsConn := ctls.Client(raw, &ctls.Config{
		ServerName:         "example.com",
		ClientProfile:      p.Client,
		ClientSessionCache: ctls.NewLRUClientSessionCache(32),
	})
	if err := tlsConn.Handshake(); err != nil {
		return nil, err
	}
	h2Conn, err := h2.NewClientConn(tlsConn, p.H2Client)
	if err != nil {
		return nil, err
	}
	defer h2Conn.Close()
	return h2Conn.Do(context.Background(), &h2.Request{
		Method:    "GET",
		Scheme:    "https",
		Authority: "example.com",
		Path:      "/",
	})
}
```

## 测试

```sh
go test -race ./...
go vet ./...
```
