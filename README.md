# ctls

ctls 是纯 Go 的 TLS 与 HTTP/2 协议栈。`import "ctls"` 会注册客户端画像 `chrome/133` 和服务端画像 `nginx/1.31-openssl3.5`。用 `ctls.Profiles()` 查看画像，用 `profile.Register(...)` 注册自定义画像。

## TLS 建连

`DialContext` 默认用地址中的主机名校验证书，并在返回前完成握手。代理已有底层连接时，可以用 `ctls.Client(raw, ...)` 或 `ctls.Server(raw, ...)` 包装，再显式调用 `HandshakeContext`。

```go
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"ctls"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, err := ctls.DialContext(ctx, "tcp", "example.com:443",
		ctls.WithProfile("chrome/133"),
		ctls.WithALPN("http/1.1"),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	fmt.Printf("ALPN %q\n", conn.ConnectionState().NegotiatedProtocol)
}
```

## 标准 `net/http.Client`

`Transport` 按目标复用 HTTP/2 连接。服务端协商 HTTP/1.1 或省略 ALPN 时，标准 `net/http.Transport` 接管已握手的连接。HTTP/2 发送前会缓冲请求体，响应体可流式读取并保留服务端的内容编码。需要指定 HTTP/2 请求头顺序时，用 `h2.WithOrderedHeaders(req.Context(), headers)` 构造请求上下文。

```go
package main

import (
	"fmt"
	"log"
	"net/http"
	"time"

	"ctls"
)

func main() {
	tr, err := ctls.NewTransport(ctls.WithProfile("chrome/133"), ctls.WithDefaultSessionCache(32))
	if err != nil {
		log.Fatal(err)
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr, Timeout: 15 * time.Second}
	resp, err := client.Get("https://example.com/")
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	fmt.Println(resp.Proto, resp.Status)
}
```

## REALITY 风格的握手 Hook

`WithBeforeClientHello` 在发送 ClientHello 前提供可写的 `SessionID` 和 `Random`，以及供读取的握手字节和临时密钥。下面演示如何写入自定义 SessionID。收到 HelloRetryRequest 后，重发的 ClientHello 必须保留第一次的值。

```go
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"ctls"
	"ctls/tls"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sessionID := [32]byte{0x63, 0x74, 0x6c, 0x73}
	conn, err := ctls.DialContext(ctx, "tcp", "example.com:443",
		ctls.WithProfile("chrome/133"),
		ctls.WithBeforeClientHello(func(hello *tls.ClientHelloHookContext) error {
			if hello.Retry {
				return nil
			}
			if len(hello.SessionID) != len(sessionID) {
				return fmt.Errorf("unexpected SessionID length %d", len(hello.SessionID))
			}
			copy(hello.SessionID, sessionID[:])
			return nil
		}),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	fmt.Printf("sent %d bytes of ClientHello\n", len(conn.HandshakeRaw().ClientHello))
}
```

## 测试

```sh
go test -count=1 -race ./...
go vet ./...
```
