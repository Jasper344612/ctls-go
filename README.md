# ctls

ctls 是纯 Go 的 TLS 1.2/1.3、HTTP/2 和 HTTP/1.1 协议栈，零 uTLS、零 CGo。声明式版本画像定义握手、帧和报文头等线上行为，由通用协议引擎执行。

- **Chrome 客户端**复现 TLS 握手、TLS 1.3 PSK 会话恢复和 BoringSSL 的 Alert 与关闭行为，关闭策略支持 TCP FIN/RST。支持使用 `ech_outer_extensions` 的真实 ECH，以及 HTTP/2 和 HTTP/1.1 的线上请求头匹配。
- **Nginx + OpenSSL 服务端**模拟 TLS 握手、会话票据、HTTP/2 帧和 HTTP/1.1 响应行为。

## 内置画像

| ID | 模拟目标 |
| --- | --- |
| `chrome/133` | Chrome for Testing 133.0.6943.141 客户端 |
| `chrome/158` | Google Chrome 158.0.8127.108 客户端 |
| `nginx/1.30-openssl3.5` | Nginx 1.30.9 + OpenSSL 3.5.10 服务端 |
| `nginx/1.31-openssl3.5` | Nginx 1.31.10 + OpenSSL 3.5 服务端 |

导入 `ctls` 即注册内置画像。用 `ctls.Profiles()` 列出已注册的 ID，用 `profile.Register(...)` 注册自定义画像，再用 `ctls.WithProfile(id)` 选用。

## 包结构

| 包 | 职责 |
| --- | --- |
| `ctls` | TLS 建连、HTTP 客户端传输和 HTTPS 服务端入口 |
| `profile/` | 声明式画像类型与注册表 |
| `profile/chrome` | Chrome 客户端版本画像 |
| `profile/nginx` | Nginx + OpenSSL 服务端版本画像 |
| `tls/` | TLS 握手与记录层 |
| `h2/` | HTTP/2 客户端与服务端 |
| `http1/` | HTTP/1.1 服务端。客户端回退由根包处理 |

## 用法

### TLS 建连

`DialContext` 默认用地址中的主机名校验证书，并在返回前完成握手。已有 TCP 连接时，用 `ctls.Client` 或 `ctls.TLSServer` 包装，再调用 `HandshakeContext`。

```go
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"time"

	"ctls"
	"ctls/tls"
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

func wrapClient(ctx context.Context, raw net.Conn, host string) (*tls.Conn, error) {
	conn, err := ctls.Client(raw, ctls.WithServerName(host), ctls.WithProfile("chrome/133"))
	if err != nil {
		return nil, err
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func wrapServer(ctx context.Context, raw net.Conn, cert tls.Certificate) (*tls.Conn, error) {
	conn, err := ctls.TLSServer(raw,
		ctls.WithProfile("nginx/1.30-openssl3.5"),
		ctls.WithCertificates(cert),
	)
	if err != nil {
		return nil, err
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}
```

### 标准 `net/http.Client`

`ctls.NewTransport` 按 ALPN 选择 HTTP/2 或回退到 HTTP/1.1。使用 Chrome 画像时，两条路径都按画像发送线上请求头，默认使用画像的 `Accept-Encoding`，返回的 `Response.Body` 保留原始内容编码，无自动解压。HTTP/2 可用 `req.WithContext(h2.WithOrderedHeaders(req.Context(), headers))` 指定请求头顺序。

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

### Nginx HTTPS 服务端

`ctls.NewServer` 接受标准 `http.Handler`，通过 ALPN 协商 HTTP/2 或 HTTP/1.1，客户端省略 ALPN 时使用 HTTP/1.1。`nginx/1.30-openssl3.5` 模拟 Nginx 1.30.9 + OpenSSL 3.5.10 的线上行为。HTTPS 端口收到有效的明文 HTTP 请求时返回 HTTP 400 和 497 专用页面。HTTP/2 会忽略发往未知非零流的 `RST_STREAM`。

```go
package main

import (
	"errors"
	"io"
	"log"
	"net"
	"net/http"

	"ctls"
	"ctls/tls"
)

func main() {
	cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
	if err != nil {
		log.Fatal(err)
	}
	handler := http.NewServeMux()
	handler.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "hello\n")
	})
	srv, err := ctls.NewServer(handler,
		ctls.WithProfile("nginx/1.30-openssl3.5"),
		ctls.WithCertificates(cert),
	)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", ":8443")
	if err != nil {
		log.Fatal(err)
	}
	if err := srv.Serve(ln); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Fatal(err)
	}
}
```

已有 TCP 连接时，可用 `srv.ServeConn(raw)` 处理单条连接。

### REALITY 风格的握手回调

`WithBeforeClientHello` 在发送 ClientHello 前提供可写的 `SessionID` 和 `Random`，以及供读取的握手字节和临时密钥。下面演示如何写入自定义 SessionID。收到 HelloRetryRequest 后，重发的 ClientHello 必须保留第一次的值。

Chrome 画像支持通过 `tls.Config.EncryptedClientHelloConfigList` 启用真实 ECH。先用 `ctls.WithTLSConfig` 传入配置，再选画像。启用真实 ECH 时须省略此回调。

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

## 当前范围与测试

- 目前提供基于 TCP 的协议栈，暂无 QUIC 传输和 HTTP/3。
- HTTP/2 客户端发送前会缓冲请求体。服务端先缓冲请求体再交给处理器，每个 HTTP/2 请求体上限为 16 MiB。
- 画像 HTTPS 请求的 `Response.Body` 可流式读取，保留原始内容编码。

```sh
go test -count=1 -race ./...
go vet ./...
```
