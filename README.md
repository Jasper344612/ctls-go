# ctls · tls-analysis

> 项目整体目标、架构设计、可测指标矩阵、ADR 与分阶段路线图见 [PROJECT.md](./PROJECT.md)。

`tls-analysis` 在客户端和 TLS 服务端之间代理 TCP 连接，按连接保留两边实际传输的字节。没有 key log 时可以查看 TLS Record、明文握手和 Alert。有 TLS 1.3 key log 时，还可以还原加密后的握手、Alert 和应用明文，并按线上顺序解出 HTTP/2 帧和头字段。也可以离线读取 UDP Trace，解析 QUIC Initial 和另行提供的 HTTP/3 应用流。

| 目录 | 职责 |
| --- | --- |
| `tls-analysis/wiretap` | 透明转发 TCP，记录每次读取的方向、字节和相对纳秒时间。保存 EOF、FIN 转发、RST 和其他错误。 |
| `tls-analysis/tlsinspect` | 记录 Record 和握手的字节范围，生成 JA3、JA4、JA4S，使用 key log 解密 TLS 1.3。 |
| `tls-analysis/timing` | 索引双向读块和事件，统计分片、里程碑、关闭间隔和流量形态，支持聚合多条 Trace。 |
| `tls-analysis/h2inspect` | 解析 preface、帧、HPACK 和多流交错，生成 Akamai 指纹并配对 SETTINGS 和 PING ACK。 |
| `tls-analysis/h3inspect` | 解析 QUIC v1/v2 Initial、Transport Parameters 和 HTTP/3 明文流。 |
| `tls-analysis/probe` | 双向主动探针，覆盖 TLS 1.2 / 1.3 握手、静默、密文认证失败以及 HTTP/1.1 与 HTTP/2 行为。 |
| `tls-analysis/diff` | 把 Trace 转成 Profile，聚合多份样本并生成 JSON 或 Markdown 差分。 |
| `tls-analysis/cmd/tls-analysis` | 提供命令行入口和本地基线演示。 |
| `tls-analysis/ext` | 定义包级遥测、H3/QUIC 解析和流量整形的接入接口。 |

TLS 1.3 使用 ClientHello Random 匹配双向密钥，支持 AES-128-GCM、AES-256-GCM 和 ChaCha20-Poly1305。TLS 1.2 可用 key log 的 `CLIENT_RANDOM` 主密钥解密 AES-GCM 和 ChaCha20-Poly1305 记录，提取 Finished、Alert 和应用明文。Profile 标明会话和各方向的解密状态。`full` 表示抓包中可识别的加密 Record 全部通过认证，`partial` 表示抓包截断或有 Record 无法解密，`no_keylog` 表示缺少匹配的密钥记录。`tls12_unsupported` 表示缺少 TLS 1.2 主密钥、套件未覆盖或版本更早，此时只解析明文字段，`cipher_unsupported` 表示套件不在解密范围内，`unknown` 表示协商信息不足。TLS 1.3 的 0-RTT 应用负载保留外层 Record 信息。握手中可以分别查看客户端的 `early_data` 提议和服务端在 EncryptedExtensions 中确认的接收状态。

`inspect` 和 `capture` 生成的 Profile 包含以下信息。

- `tls` 包含两方向的 Record 和握手字节区间、指纹、EncryptedExtensions、证书链长度、证书压缩算法、Ticket lifetime 和 KeyUpdate。压缩证书支持 zlib、Brotli 和 Zstandard。CCS 用 Record 下标定位。加密 Record 的最大长度按 Record 头声明的负载计算，padding 统计基于通过认证的 Record。
- `tls` 还记录 ClientHello 的 PSK 扩展位置、identity 与 binder 的数量和长度，以及 ServerHello 的 `selected_identity`。被动分析中的 `resumed` 表示选中了 PSK。主动探针用连接状态确认票据恢复。HRR 记录选组、Cookie 和两次 ClientHello 的扩展、KeyShare、Padding 与长度变化。
- `timing` 按 Trace 起点记录相对纳秒时间。事件索引保存方向、类型、时间和错误，原始负载保存在 Trace 中。每个方向的读块区间是左闭右开。Record 与读块的分片统计同时提供相交数和完整落入同一读块的 Record 数。Ticket 与同方向 Finished 有读块重叠时计为同批。Alert 间隔按方向和关闭类型关联到该 Alert 之后的首条 EOF、FIN 或 RST。
- `timing.traffic_shape` 提供双向读块长度和 Chunk、Record、HTTP/2 帧间隔的分布。首包突发是首次换向前连续读到的字节数与读块数。Go 调用方可用 `timing.Aggregate` 按样本计算均值、P50、P90 和范围。双向 `encrypted_record_lengths` 保留密文 Record 长度序列。`encrypted_record_curve` 统计前 16 条的增减次数、最长递增段和重复出现的近 16 KiB 密文分片上限。长度包括 TLS 密文开销，曲线也受应用写入大小影响。Go 可启用自适应 Record 大小，或通过 `DynamicRecordSizingDisabled` 观察固定上限。
- `h2` 包含帧的明文字节区间、HPACK 动态表大小更新及字段的 Huffman 和 NeverIndexed 编码。Akamai 指纹使用初始 SETTINGS、连接级 WINDOW_UPDATE、首个请求前的 PRIORITY 以及首个请求的伪头顺序。帧的 `first_seen_ns` 来自首个对应密文字节所在的读块，`complete_ns` 来自最后一个相关 Record 的认证标签到达时所在的读块。ACK 延迟按两个帧的完成时间计算。流统计包括 `unique_stream_count`、`max_concurrent_streams_observed`、DATA/HEADERS 的 `stream_interleave_runs` 和 `priority_updates`。有双向捕获时间时按帧完成顺序计算并发峰值，并用双方 END_STREAM 或 RST_STREAM 结束流。只有分方向的明文字节流时，报告分方向的交错和连接并发下界。

- `timing.directions.*.handshake_flight_coalescing` 列出 CCS、Finished、首个应用 Record 各自覆盖的 TCP 读块，以及去重后的总数。TLS 1.2 无密钥时用 CCS 后的外层握手 Record 推断 Finished，并设置 `finished_inferred`。
- `timing.traffic_shape.directions.*.dynamic_record_sizing` 只分析应用 Record。TLS 1.3 使用认证后的内层类型，TLS 1.2 使用 CCS 后的外层类型。以密文长度 ≤2048 B 为小包起步，报告 `ramp-up`、`fixed-limit`、`small-then-fixed` 或 `undetermined`。对照时用相同应用写入和足够大的负载，避免用单一 TCP 或 TLS 分片特征判断实现。
- `h2` 为每个请求保存 `regular_header_order`，从普通 SETTINGS 中分离 Chromium 形式的 GREASE ID，保留原 ID、值和零基槽位。相邻同流 HEADERS（含 CONTINUATION）和 DATA 可映射时记录 `headers_data_same_record`。双向时序可用时，`window_refill_events` 记录每次补窗间隔内观察到的 DATA 流控字节（含 padding）、增量和占通告窗口的比例，连接级和流级独立计数。协商 `h2` 且客户端明文与 Preface 不匹配时，Profile 标记 `alpn_h2_without_preface`。

差分保留协议字段中的顺序，规范化客户端 GREASE 槽位，过滤 TLS Random、Session ID、公钥、加密握手原文和 PING 负载。探针按被测端的 `role + case_id` 对齐。单独标记解密可见性带来的差异。

## 构建和演示

```sh
go test ./...
go vet ./...
go test -race ./...
go build -o /tmp/ctls-tls-analysis ./tls-analysis/cmd/tls-analysis
BIN=/tmp/ctls-tls-analysis
"$BIN" demo-baseline -out baseline.md
```

演示只使用本机。它启动一个 TLS 1.3 + HTTP/2 服务端，让 Go 标准 TLS 和 uTLS 的 Chrome 指纹经各自的代理发同一个请求，再用 key log 解密。两边都用 `x/net/http2`，因此演示主要展示 TLS 指纹差异。真实 Chrome 的 HTTP/2 行为可用下面的录包流程观察。

## 录制本机 Chrome

先在一个终端启动代理。以 `example.com` 为例，替换成有受信任证书的测试服务域名也可以。

```sh
BIN=/tmp/ctls-tls-analysis
"$BIN" capture -listen 127.0.0.1:8443 -target example.com:443 \
  -max-conns 0 -out-dir chrome-capture -keylog "$PWD/chrome.keys"
```

再在另一个终端启动独立的 Chrome 实例。macOS 示例在下方，Linux 可将可执行文件换成 `google-chrome`。

```sh
SSLKEYLOGFILE="$PWD/chrome.keys" \
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  --user-data-dir="$(mktemp -d)" --disable-quic \
  --host-resolver-rules="MAP example.com 127.0.0.1" \
  "https://example.com:8443/"
```

URL 里的域名仍用于 SNI 和证书校验，Chrome 同时打开的多条 TCP 连接都会经代理转发。用 `-max-conns 0` 时，请求结束后在代理终端按 Ctrl+C 收尾。设为正数 N 时，代理累计接收 N 条连接后停止监听，等待已接收的连接结束。`-timeout` 可给整次采集设定时限。

目录模式按接入顺序编号，生成 `conn-001.trace.json`、`conn-001.profile.json` 等文件。连接结束时保存 Trace，退出时使用 key log 生成 Profile 和 `sessions.json`。索引记录每条连接的开始和结束时间、完整解密状态、协商 ALPN、双向 HTTP/2 帧数及是否识别到 HTTP 请求。用 `has_http_request` 筛出从解密数据中识别到请求的 Profile。

```sh
jq -r '.[] | select(.has_http_request) | .profile' chrome-capture/sessions.json
```

省略 `-out-dir` 时，默认 `-max-conns 1`，可继续用 `-trace` 和 `-profile` 指定单连接的输出路径。

```sh
"$BIN" capture -listen 127.0.0.1:8443 -target example.com:443 \
  -trace chrome.trace.json -profile chrome.profile.json -keylog "$PWD/chrome.keys"
"$BIN" inspect -trace chrome.trace.json -keylog chrome.keys -out chrome.profile.json
"$BIN" diff -format md -timing-tolerance-ms 5 -out comparisons.md chrome.profile.json other.profile.json
"$BIN" diff -format json -out comparisons.json chrome.profile.json other.profile.json
```

CLI 默认开启结构化时序比较，时间容差为 5 ms。字节数和计数按实际值比较。`-timing=false` 可关闭结构化时序比较，`-probe-timing` 可额外纳入探针耗时。Go 调用方的 `diff.Options{}` 默认启用结构化时序并精确比较时间，设置 `TimingToleranceMS` 即可指定容差。

Key log 可用于解密录下的会话，Profile 可能含明文头字段和应用数据。请将这些文件保存在本机受限目录。

## 四种差分模式

| `-mode` | 对比范围 |
| --- | --- |
| `full`（默认） | TLS 明文和密文解密结果、H2/H3、QUIC、完整的时序和流量形态、探针结果。探针首字节与总耗时由 `-probe-timing` 加入。 |
| `shallow` | JA3/JA4/JA4S、Akamai H2、QUIC 版本和参数摘要、协商 TLS 版本和 ALPN、解密可见性、探针 applied/alert/close 摘要。 |
| `handshake` | ClientHello/ServerHello、GREASE、HRR、PSK、EncryptedExtensions、证书、票据、握手时间点，以及 QUIC Initial 和 Transport Parameters。 |
| `external` | 从抓包本身可读到的 Hello、指纹、明文 Alert、Record 外层及分片曲线、CCS、TCP 读块与 IAT、首包突发和 FIN/RST 时间线，以及可公开解密的 QUIC Initial 和 UDP 包长、IAT。已使用 key log 生成的 Profile 也按这个范围输出。 |

```sh
"$BIN" diff -mode full -format json a.profile.json b.profile.json
"$BIN" diff -mode shallow a.profile.json b.profile.json
"$BIN" diff -mode handshake a.profile.json b.profile.json
"$BIN" diff -mode external -out external.md a.profile.json b.profile.json
```

聚合基线使用相同的模式。可用字段取决于基线保存的出现率和数值分布，单条连接的帧序列和时间线保存在原始 Profile 中。

## 离线检查 QUIC / HTTP/3

UDP Trace 沿用版本 `1` 的 JSON 格式，顶层设置 `"network": "udp"`。每条 `kind: "data"` 事件对应一个 UDP 数据报，`direction` 为 `c2s` 或 `s2c`，`time_ns` 为从采集起点算起的纳秒时间，`data` 为整个数据报的 Base64。一个数据报可以包含多个 QUIC 包。每份 Trace 对应一条连接。已有输入缺少 `network` 时，可以传 `-network udp`。

```sh
"$BIN" inspect -trace a.udp.trace.json -out a.quic.profile.json
"$BIN" diff -mode external a.udp.trace.json b.udp.trace.json
"$BIN" inspect -trace a.udp.trace.json -h3-streams a.h3.streams.json -out a.h3.profile.json
"$BIN" diff -mode full a.h3.profile.json b.h3.profile.json
```

QUIC v1/v2 的 Initial 密钥由公开版本盐和客户端首个 Initial 的 DCID 派生。可以查看双向 Initial 包长、Token 长度、解密后尾部 Padding、ClientHello/ServerHello，以及 ClientHello 中 Transport Parameters 的 ID 顺序、原始值、已知整数值和 GREASE。可复用仓库的 [RFC 测试向量](./tls-analysis/h3inspect/testdata) 检查内置解析。参考 [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html)、[RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html) 和 [RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html)。

`-h3-streams` 读取 JSON 数组，每项给出方向、QUIC stream ID 和从偏移 0 开始的已解密、已重组字节。下面的单向控制流包含一条 SETTINGS，其中参数 1 的值为 8。

```json
[{"direction":"c2s","id":2,"data":"AAQCAQg="}]
```

HTTP/3 摘要包括 SETTINGS 顺序、DATA 长度、HEADERS 的 QPACK 前缀、GOAWAY、MAX_PUSH_ID 和 QPACK 编解码器流指令。QUIC Handshake 和 1-RTT 数据报保留线上可见的包长与时间。参考 [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114.html) 和 [RFC 9204](https://www.rfc-editor.org/rfc/rfc9204.html)。


## 对比 Docker Nginx 与其他 TLS 服务端

在一个临时目录生成测试证书和单独的 Nginx 配置。以下配置使用支持 `http2 on` 的 Nginx 版本。

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout key.pem -out cert.pem
cat > nginx.conf <<'NGINX'
server {
    listen 443 ssl;
    http2 on;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_certificate /ctls-cert.pem;
    ssl_certificate_key /ctls-key.pem;
    location / { return 200 "ctls nginx\n"; }
}
NGINX
docker run --rm -p 127.0.0.1:9443:443 \
  -v "$PWD/nginx.conf:/etc/nginx/conf.d/default.conf:ro" \
  -v "$PWD/cert.pem:/ctls-cert.pem:ro" -v "$PWD/key.pem:/ctls-key.pem:ro" nginx:alpine
```

在另一个终端运行服务端探针。常规单连接用例独立拨号。会话恢复用例使用两次拨号。将第二个地址换成 Go `crypto/tls` 服务端或另一套 Nginx 配置。

```sh
BIN=/tmp/ctls-tls-analysis
"$BIN" probe-server -target 127.0.0.1:9443 -server-name localhost -parallel 4 -timeout 2s -out nginx.probes.json
"$BIN" probe-server -target 127.0.0.1:9444 -timeout 2s -out other.probes.json
"$BIN" diff -format md nginx.probes.json other.probes.json
```

如需对比正常 TLS / HTTP/2 请求，把 `capture -target` 指到 `127.0.0.1:9443`。使用信任测试证书的浏览器，或用支持 HTTP/2 和 `SSLKEYLOGFILE` 的 curl 请求代理。

## 主动探针

`probe-server` 测目标服务端，`probe-client` 模拟测试服务端来测客户端。两个命令都输出可直接交给 `diff` 的 Profile JSON。用 `-cases` 传逗号分隔的用例名，省略时运行默认用例，服务端 33 条、客户端 16 条。双向长空闲用例可单独启用。结果按用例顺序输出。默认顺序运行，可用 `-parallel N` 并发执行。`-timeout` 默认每条 2 秒，`-idle-timeout` 默认在到达目标阶段后再观察最多 250 ms，仍受总时限约束。

| 被测端 | 阶段 | 用例 |
| --- | --- | --- |
| 服务端 | 对照 | `valid_tls13_h2` |
| 服务端 | TLS | `invalid_record_version`, `invalid_record_type`, `oversized_record`, `truncated_client_hello`, `plaintext_http`, `unsupported_cipher`, `duplicate_extension`, `missing_sni`, `unknown_sni`, `alpn_mismatch`, `corrupted_ciphertext_after_handshake` |
| 服务端 | TLS 1.3 深度 | `session_resumption`, `key_update_request` |
| 服务端 | TLS 1.2 回退 | `tls12_valid_handshake`, `tls12_unsupported_curve`, `tls12_renegotiation_attempt` |
| 服务端 | HTTP/1.1 回落 | `h1_valid_get`, `h1_missing_host`, `h1_malformed_request_line`, `h1_http10_close` |
| 服务端 | 静默 | `idle_after_connect`, `idle_mid_client_hello`, `idle_after_tls_before_h2` |
| 服务端 | HTTP/2 | `h2_invalid_preface`, `h2_missing_initial_settings`, `h2_invalid_settings_value`, `h2_zero_window_update`, `h2_window_overflow`, `h2_invalid_pseudo_header`, `h2_unsolicited_ping_ack`, `h2_frame_on_idle_stream`, `h2_oversized_frame` |
| 客户端 | 对照 | `valid_server_tls13_h2` |
| 客户端 | TLS | `bad_record_mac_alert`, `corrupted_server_ciphertext`, `invalid_server_hello`, `server_alpn_unsolicited`, `cert_unknown_ca`, `cert_wrong_san`, `cert_expired`, `server_silent_after_ch` |
| 客户端 | TLS 1.3 深度 | `server_hello_retry_request`, `key_update_request` |
| 双向 | 长空闲 | `long_idle_after_h2`（`-long-idle-timeout` 大于 0 时启用） |
| 客户端 | HTTP/2 | `h2_server_invalid_settings`, `h2_server_unsolicited_ping_ack`, `h2_server_goaway_no_error`, `h2_server_rst_stream_protocol_error`, `h2_server_zero_window_update` |

服务端的基线握手使用 `-server-name` 作为 SNI，默认取目标域名，目标是 IP 时默认使用 `localhost`。握手成功后验证 HTTP/2 SETTINGS 和 PING 的应答。该方向接受测试服务端的自签证书。客户端方向使用临时测试 CA，各证书用例单独改变签发者、SAN 或有效期。两个密文损坏用例均在完成真实 TLS 1.3 握手后翻转应用 Record 的认证标签。

`probes[].role` 指被测端。`phase` 表示用例目标阶段，`applied` 表示触发数据已经发出或已经进入指定静默阶段。`first_byte_ns` 从探针开始计时，客户端方向会把收到的 ClientHello 算作首字节。未收到任何字节时为 `null`。服务端方向的 `elapsed_ns` 包含拨号。客户端方向的已连接结果从接收连接后计时。`observation_timeout` 表示本地观测窗口耗尽的情况。`tcp_end` 记录实际观察到的 FIN 或 RST，其余情况为 `unobserved`。TLS `close_notify` 可与 TCP 终态同时记录。`alerts` 来自对端实际发出的 Record，包括解密后读到的 Alert。`h2` 在协商到 HTTP/2 时记录对端帧摘要，以及双方 GOAWAY / RST_STREAM 的错误码、流 ID 和可用的调试数据。

### 会话恢复、HRR、KeyUpdate 和长空闲

```sh
"$BIN" probe-server -target 127.0.0.1:9443 -cases session_resumption,key_update_request -out tls13-server.json
"$BIN" probe-client -driver go-std -cases server_hello_retry_request,key_update_request -out tls13-client.json
"$BIN" probe-server -target 127.0.0.1:9443 -cases long_idle_after_h2 -long-idle-timeout 2m -out idle.json
"$BIN" probe-client -driver external -cases long_idle_after_h2 -long-idle-timeout 2m -out client-idle.json
```

- `session_resumption` 先建立冷连接，让 TLS 客户端读取 Ticket，再复用其缓存拨号。结果记录票据是否收到、复连是否发送 PSK、PSK 是否末尾、选中 identity 与实际恢复状态。
- `server_hello_retry_request` 使用只接受 P-256 的本地 TLS 服务端。对端支持 P-256 且首个 ClientHello 未提供该组 KeyShare 时会发送 HRR。结果含第二次 ClientHello 和握手完成状态。首个 ClientHello 已提供 P-256 时，正常握手的 `applied` 为 false。
- `key_update_request` 在 TLS 1.3 Finished 后发送 `request_update=1`。记录对端是否回发 `request_update=0`、Alert 与关闭结果。
- `long_idle_after_h2` 在 HTTP/2 SETTINGS 与 ACK 交换后开始计时，回复对端 PING，并记录 PING 间隔、GOAWAY、`close_notify`、FIN 或 RST。默认窗口为 0。开启后 `-timeout` 控制准备阶段，`-long-idle-timeout` 控制空闲阶段。时间按读到字节的相对纳秒数记录。同一次 TCP 读中完成的事件可共享时间戳。

### TLS 1.2 与 HTTP/1.1 回落

```sh
"$BIN" probe-server -target 127.0.0.1:9443 \
  -cases tls12_valid_handshake,tls12_unsupported_curve,tls12_renegotiation_attempt,h1_valid_get,h1_missing_host,h1_malformed_request_line,h1_http10_close \
  -out fallback.json
```

- TLS 1.2 基线记录线上实际提议的 ECDHE 套件顺序、服务端选中的套件及其零基位置，以及 ServerKeyExchange 选中的组。未知曲线用例只提议保留组 `0xffff`。重协商用例完成首次握手后，发送用现有流量密钥保护、绑定首次 Finished 的 ClientHello。对端拒绝时可观察加密 Alert、FIN、RST 或超时。
- HTTP 用例仅提议 `http/1.1`。HTTP/1.0 用例省略 ALPN 和 Connection 请求头。结果保留响应状态行、响应头的原始顺序与大小写、Server 值和 Connection 语义。完整读取响应后，观察期内连接仍可保持打开时记为 `keep_alive`。实际观察到 FIN 或 RST 时还记录响应完成到 TCP 结束的间隔。

### 测试客户端

```sh
BIN=/tmp/ctls-tls-analysis
"$BIN" probe-client -driver go-std -parallel 4 -out go.probes.json
"$BIN" probe-client -driver utls-chrome -parallel 4 -out utls.probes.json
"$BIN" diff -out clients.md go.probes.json utls.probes.json
```

两个内建 driver 共用 `x/net/http2`。要测真实 Chrome 的 HTTP/2 行为，使用 `external` 并按终端提示打开每条用例的 URL。

```sh
"$BIN" probe-client -driver external -listen 127.0.0.1:8443 \
  -cases valid_server_tls13_h2,h2_server_unsolicited_ping_ack,cert_wrong_san \
  -accept-timeout 3m -out chrome.probes.json
```

先把终端打印的 `ca.pem` 导入供测试的浏览器信任环境，再打开第一条 URL。保留 Chrome 自身的证书校验，才能看到不信任的 CA、错误 SAN 和过期证书的反应。每条用例使用一个端口，第一条使用 `-listen` 的端口，后续用例在同一地址上分配临时端口。等待客户端连接的时间由 `-accept-timeout` 单独控制，默认 45 秒。等待结束仍无连接时，Profile 会记录 `accept_timeout`。

### 聚合多次采样

```sh
"$BIN" aggregate -out nginx.baseline.json run-1.json run-2.json run-3.json
"$BIN" diff -probe-timing -timing-tolerance-ms 5 -out changes.md \
  nginx.baseline.json run-new.json
```

`aggregate` 读取原始 Profile。它用 `timing.Aggregate` 汇总 Trace 时序，并为每条探针输出首字节和总耗时分布。用例覆盖率以全部 Profile 为分母，Alert、FIN、RST、H2 错误帧等出现率以含该用例的 Profile 为分母。同一 Profile 中重复出现的结果只计一次出现率，每次实际测量都进入耗时分布。未收到任何对端字节的测量只计入总耗时分布。

与单次结果比较时，`diff` 标出基线未见过的行为、每次都出现但本次缺失的行为，以及超出基线范围与时间容差的数值。比较两份聚合基线时，`diff` 比较出现率和分位数等统计量。`-probe-timing` 打开探针耗时比较，`-timing=false` 关闭 Trace 时序比较。


### 分布检验与负控

```sh
"$BIN" aggregate -out reference.json ref-*.profile.json
"$BIN" aggregate -out mimic.json mimic-*.profile.json
"$BIN" diff -distribution -format json -out distributions.json reference.json mimic.json
"$BIN" self-check -out negative-control.json ref-*.profile.json
```

`self-check` 按参数传入顺序拆成第 1、3、5 次与第 2、4、6 次。文件名带零填充编号时可用通配符保持采集顺序。四种差异判定计数均为 0 时 `passed` 为 true。发现差异时先写 JSON，再以非零状态退出。两组都应来自同一实现、配置和请求场景。组内只有少量样本时，偶然只观察到一种值也会触发固定字段判定。

`aggregate` 的 `value_counts` 按字段保存 JSON 编码的离散值和次数，每份 Profile 对每个字段最多贡献一次。字段包括普通头顺序、扩展顺序、GREASE 槽位、ECH 长度、Record 长度序列、补窗、分片和探针响应。报告给出各字段两侧的实际观测数，并列出只有一侧可观测的字段。两个输入需要由带 `value_counts` 支持的 `aggregate` 生成。已有原始 Profile 可重新聚合，既有聚合文件仍可用于常规 `diff`。

| Verdict | 含义 |
| --- | --- |
| `same` | 两边恒定且取相同值。 |
| `differs` | 两边恒定且取不同值。 |
| `ref-fixed` | 参考端恒定，模仿端观测到多个值。 |
| `mimic-fixed` | 参考端观测到多个值，模仿端恒定。 |
| `dist-differs` | 两边都变化，且置换检验检出分布差异。 |
| `undetected` | 两边都变化，当前样本量下未检出显著差异。 |

双侧变化的字段报告总变差距离 `tvd` 和双组置换检验的 `p_value`。分组方式不超过 50,000 种时精确枚举。更大的样本使用固定种子的 Monte Carlo，至少 50,000 次抽样并采用加一估计。Bonferroni 阈值为 `0.01 / 双侧变化字段数`。常规差异仍反映逐字段与统计摘要的观测变化，分布判定用于评估这些变化的证据。Go 调用方也可直接传入两组原始 Profile 调用 `diff.CompareSampleDistributions`。

## Changelog

### 2026-12-09

- 增加六态分布检验、Bonferroni 校正及奇偶负控 `self-check`。
- 增加 H2 普通头顺序、GREASE SETTINGS、补窗与 HEADERS/DATA 同 Record 观察，以及 ALPN/Preface 一致性诊断。
- 增加 TLS 1.2 AEAD 解密、握手末尾打包和应用 Record 动态分片检测，服务端新增 3 条 TLS 1.2 与 4 条 HTTP/1.1 探针。
- 增加 TLS 1.3 PSK、0-RTT 握手信号与 HRR 摘要，以及会话恢复、双向 KeyUpdate 和可选长空闲探针。
- 增加双向 Record 分片曲线、HTTP/2 并发流和优先级观察、QUIC v1/v2 Initial 与 HTTP/3 明文流解析。
- 增加 `full`、`shallow`、`handshake`、`external` 对比模式，沿用版本 1 Profile 和原有默认用法。
