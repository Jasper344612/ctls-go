package ctls_test

import (
	"bufio"
	"bytes"
	stdtls "crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"ctls"
	"ctls/profile/nginx"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func m3Listener(t *testing.T) (net.Listener, *stdtls.Config) {
	t.Helper()
	return m3ListenerWithHandler(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			t.Error("handler did not receive TLS state")
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "hello")
	}))
}

func m3ListenerWithHandler(t *testing.T, handler http.Handler) (net.Listener, *stdtls.Config) {
	t.Helper()
	cfg, roots := certificate(t)
	srv, err := ctls.NewServer(handler, ctls.WithProfile(nginx.V130OpenSSL35ID), ctls.WithCertificates(cfg.Certificates...))
	check(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Logf("TCP loopback unavailable (%v); using kernel pipes with half-close", err)
		ln = &m3PipeListener{accepted: make(chan net.Conn), closed: make(chan struct{})}
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = ln.Close()
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Errorf("Serve returned %v", err)
		}
	})
	return ln, &stdtls.Config{RootCAs: roots, ServerName: testHost}
}

func m3Dial(t *testing.T, ln net.Listener) net.Conn {
	t.Helper()
	var raw net.Conn
	if pipes, ok := ln.(*m3PipeListener); ok {
		raw = pipes.dial(t)
	} else {
		var err error
		raw, err = net.DialTimeout("tcp", ln.Addr().String(), 4*time.Second)
		check(t, err)
	}
	check(t, raw.SetDeadline(time.Now().Add(4*time.Second)))
	t.Cleanup(func() { _ = raw.Close() })
	return raw
}

// Keep wire assertions runnable when the environment disallows listening on TCP.
type m3PipeListener struct {
	accepted chan net.Conn
	closed   chan struct{}
	once     sync.Once
}

func (l *m3PipeListener) Addr() net.Addr { return m3PipeAddr{} }
func (l *m3PipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}
func (l *m3PipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.accepted:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *m3PipeListener) dial(t *testing.T) net.Conn {
	t.Helper()
	clientIn, serverOut, err := os.Pipe()
	check(t, err)
	serverIn, clientOut, err := os.Pipe()
	check(t, err)
	server := &m3PipeConn{serverIn, serverOut}
	t.Cleanup(func() { _ = server.Close() })
	l.accepted <- server
	return &m3PipeConn{clientIn, clientOut}
}

type m3PipeAddr struct{}

func (m3PipeAddr) Network() string { return "pipe" }
func (m3PipeAddr) String() string  { return "pipe" }

type m3PipeConn struct {
	read, write *os.File
}

func (c *m3PipeConn) Read(p []byte) (int, error)         { return c.read.Read(p) }
func (c *m3PipeConn) Write(p []byte) (int, error)        { return c.write.Write(p) }
func (c *m3PipeConn) LocalAddr() net.Addr                { return m3PipeAddr{} }
func (c *m3PipeConn) RemoteAddr() net.Addr               { return m3PipeAddr{} }
func (c *m3PipeConn) CloseWrite() error                  { return c.write.Close() }
func (c *m3PipeConn) Close() error                       { return errors.Join(c.read.Close(), c.write.Close()) }
func (c *m3PipeConn) SetReadDeadline(t time.Time) error  { return c.read.SetReadDeadline(t) }
func (c *m3PipeConn) SetWriteDeadline(t time.Time) error { return c.write.SetWriteDeadline(t) }
func (c *m3PipeConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func TestM3PlainHTTPOnTLSPort(t *testing.T) {
	ln, _ := m3Listener(t)
	for _, test := range []struct {
		name, request, pageTitle string
	}{
		{"valid plaintext", "GET / HTTP/1.1\r\nHost: ctls.test\r\n\r\n", "400 The plain HTTP request was sent to HTTPS port"},
		{"invalid record", "\x19\x03\x03\x00\x01x", "400 Bad Request"},
		{"missing host", "GET / HTTP/1.1\r\n\r\n", "400 Bad Request"},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := m3Dial(t, ln)
			_, err := io.WriteString(raw, test.request)
			check(t, err)
			response, err := io.ReadAll(raw)
			check(t, err)
			if !bytes.HasPrefix(response, []byte("HTTP/1.1 400 Bad Request\r\n")) ||
				!bytes.Contains(response, []byte("<title>"+test.pageTitle+"</title></head>\r\n")) {
				t.Fatalf("unexpected plaintext response %q", response)
			}
		})
	}
}

func TestM3HTTP1(t *testing.T) {
	ln, cfg := m3Listener(t)
	for _, test := range []struct {
		name, request string
		alpn          []string
		status        int
		body          string
	}{
		{"fixed order", "GET / HTTP/1.1\r\nHost: ctls.test\r\nConnection: close\r\n\r\n", []string{"http/1.1"}, 200, "hello"},
		{"HTTP 1.0 closes without ALPN", "GET / HTTP/1.0\r\n\r\n", nil, 200, "hello"},
		{"missing host", "GET / HTTP/1.1\r\n\r\n", nil, 400, "400 Bad Request"},
		{"absolute URI missing host", "GET https://ctls.test/ HTTP/1.1\r\n\r\n", nil, 400, "400 Bad Request"},
		{"malformed line", "GET /HTTP1.1\r\n", nil, 400, "400 Bad Request"},
		{"nginx 404", "GET /missing HTTP/1.1\r\nHost: ctls.test\r\nConnection: close\r\n\r\n", nil, 404, "404 Not Found"},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := m3Dial(t, ln)
			conf := cfg.Clone()
			conf.NextProtos = test.alpn
			conn := stdtls.Client(raw, conf)
			_, err := io.WriteString(conn, test.request)
			check(t, err)
			response, err := io.ReadAll(conn)
			check(t, err)
			header, body, ok := strings.Cut(string(response), "\r\n\r\n")
			if !ok || !strings.HasPrefix(header, fmt.Sprintf("HTTP/1.1 %d ", test.status)) || !strings.Contains(body, test.body) {
				t.Fatalf("unexpected HTTP response %q", response)
			}
			lines := strings.Split(header, "\r\n")
			var order []string
			for _, line := range lines[1:] {
				name, _, _ := strings.Cut(line, ":")
				order = append(order, name)
			}
			want := []string{"Server", "Date", "Content-Type", "Content-Length", "Connection"}
			if test.status == 404 {
				// Preserve the handler's additional response header.
				want = append(want, "X-Content-Type-Options")
			}
			if !reflect.DeepEqual(order, want) || lines[1] != "Server: nginx/1.30.9" || !strings.Contains(header, "Connection: close") {
				t.Fatalf("unexpected headers %q", header)
			}
			if test.status != 200 {
				title := test.body
				wantBody := "<html>\r\n<head><title>" + title + "</title></head>\r\n<body>\r\n<center><h1>" + title +
					"</h1></center>\r\n<hr><center>nginx/1.30.9</center>\r\n</body>\r\n</html>\r\n"
				if body != wantBody {
					t.Fatalf("unexpected error page %q", body)
				}
			}
			assertM3FIN(t, raw)
		})
	}
	t.Run("HTTP 1.0 explicit keep-alive", func(t *testing.T) {
		conn := stdtls.Client(m3Dial(t, ln), cfg)
		reader := bufio.NewReader(conn)
		_, err := io.WriteString(conn, "GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\nGET / HTTP/1.0\r\n\r\n")
		check(t, err)
		for _, connection := range []string{"keep-alive", "close"} {
			response, err := http.ReadResponse(reader, nil)
			check(t, err)
			body, err := io.ReadAll(response.Body)
			check(t, err)
			if string(body) != "hello" || response.Close != (connection == "close") {
				t.Fatalf("unexpected response: headers=%v body=%q", response.Header, body)
			}
		}
	})
}

type m3ReadLog struct {
	net.Conn
	wire bytes.Buffer
}

func (c *m3ReadLog) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.wire.Write(p[:n])
	return n, err
}

func (c *m3ReadLog) lastRecordType(t *testing.T) byte {
	t.Helper()
	var typ byte
	for data := c.wire.Bytes(); len(data) != 0; {
		if len(data) < 5 {
			t.Fatal("truncated TLS record header")
		}
		typ = data[0]
		n := 5 + int(binary.BigEndian.Uint16(data[3:5]))
		if n > len(data) {
			t.Fatal("truncated TLS record")
		}
		data = data[n:]
	}
	return typ
}

func assertM3FIN(t *testing.T, raw net.Conn) {
	t.Helper()
	if n, err := raw.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected transport EOF after write-side shutdown, got n=%d err=%v", n, err)
	}
}

func m3H2(t *testing.T, ln net.Listener, cfg *stdtls.Config) (*stdtls.Conn, *m3ReadLog, *http2.Framer) {
	t.Helper()
	raw := &m3ReadLog{Conn: m3Dial(t, ln)}
	conf := cfg.Clone()
	conf.NextProtos = []string{"h2", "http/1.1"}
	// TLS 1.2 exposes the encrypted close_notify's outer record type.
	conf.MinVersion, conf.MaxVersion = stdtls.VersionTLS12, stdtls.VersionTLS12
	conn := stdtls.Client(raw, conf)
	check(t, conn.Handshake())
	if conn.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatal("server did not negotiate h2")
	}
	fr := http2.NewFramer(conn, conn)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	frame, err := fr.ReadFrame()
	check(t, err)
	settings, ok := frame.(*http2.SettingsFrame)
	if !ok {
		t.Fatalf("expected SETTINGS, got %T", frame)
	}
	var got []http2.Setting
	check(t, settings.ForeachSetting(func(setting http2.Setting) error {
		got = append(got, setting)
		return nil
	}))
	if want := []http2.Setting{{ID: 3, Val: 128}, {ID: 4, Val: 65536}, {ID: 5, Val: 16777215}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("settings = %v, want %v", got, want)
	}
	frame, err = fr.ReadFrame()
	check(t, err)
	if window, ok := frame.(*http2.WindowUpdateFrame); !ok || window.StreamID != 0 || window.Increment != 2147418112 {
		t.Fatalf("unexpected window update %v", frame)
	}
	_, err = io.WriteString(conn, http2.ClientPreface)
	check(t, err)
	return conn, raw, fr
}

func TestM3H2Requests(t *testing.T) {
	ln, cfg := m3Listener(t)
	_, _, fr := m3H2(t, ln, cfg)
	ping := [8]byte{1}
	check(t, fr.WritePing(false, ping))
	frame, err := fr.ReadFrame()
	check(t, err)
	if ack, ok := frame.(*http2.PingFrame); !ok || !ack.IsAck() || ack.Data != ping {
		t.Fatalf("expected PING ACK before SETTINGS, got %v", frame)
	}
	check(t, fr.WriteSettings())
	frame, err = fr.ReadFrame()
	check(t, err)
	if ack, ok := frame.(*http2.SettingsFrame); !ok || !ack.IsAck() {
		t.Fatalf("expected SETTINGS ACK, got %v", frame)
	}
	check(t, fr.WritePing(true, ping))
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, field := range []hpack.HeaderField{
		{Name: ":scheme", Value: "https"}, {Name: ":path", Value: "/"}, {Name: ":authority", Value: testHost},
	} {
		check(t, enc.WriteField(field))
	}
	check(t, fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: true}))
	frame, err = fr.ReadFrame()
	check(t, err)
	if head, ok := frame.(*http2.MetaHeadersFrame); !ok || head.StreamID != 1 || head.PseudoValue("status") != "400" {
		t.Fatalf("expected HTTP 400 HEADERS after ignored PING ACK, got %v", frame)
	}
	frame, err = fr.ReadFrame()
	check(t, err)
	if data, ok := frame.(*http2.DataFrame); !ok || !data.StreamEnded() || !bytes.Contains(data.Data(), []byte("400 Bad Request")) {
		t.Fatalf("expected Nginx HTTP 400 body, got %v", frame)
	}

	block.Reset()
	check(t, enc.WriteField(hpack.HeaderField{Name: ":method", Value: "GET"}))
	check(t, enc.WriteField(hpack.HeaderField{Name: ":scheme", Value: "https"}))
	check(t, enc.WriteField(hpack.HeaderField{Name: ":path", Value: "/"}))
	check(t, enc.WriteField(hpack.HeaderField{Name: ":authority", Value: testHost}))
	check(t, fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: true}))
	frame, err = fr.ReadFrame()
	check(t, err)
	if head, ok := frame.(*http2.MetaHeadersFrame); !ok || head.PseudoValue("status") != "200" {
		t.Fatalf("expected handler response, got %v", frame)
	}
	frame, err = fr.ReadFrame()
	check(t, err)
	if data, ok := frame.(*http2.DataFrame); !ok || string(data.Data()) != "hello" || !data.StreamEnded() {
		t.Fatalf("expected handler payload, got %v", frame)
	}
}

func TestNginxH2ResponseRecordsAndHPACK(t *testing.T) {
	const date = "Thu, 10 Dec 2026 06:47:32 GMT"
	const body = "0123456789abcdef"
	ln, cfg := m3ListenerWithHandler(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", date)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, body)
	}))
	_, wire, fr := m3H2(t, ln, cfg)
	fr.ReadMetaHeaders = nil // Inspect the HPACK representation before decoding.
	setTableSize := func(settings ...http2.Setting) {
		t.Helper()
		check(t, fr.WriteSettings(settings...))
		frame, err := fr.ReadFrame()
		check(t, err)
		if ack, ok := frame.(*http2.SettingsFrame); !ok || !ack.IsAck() {
			t.Fatalf("expected SETTINGS ACK, got %v", frame)
		}
	}
	var request bytes.Buffer
	enc := hpack.NewEncoder(&request)
	for _, field := range []hpack.HeaderField{
		{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
		{Name: ":path", Value: "/"}, {Name: ":authority", Value: testHost},
	} {
		check(t, enc.WriteField(field))
	}
	decoder := hpack.NewDecoder(4096, nil)
	for _, round := range []struct {
		id         uint32
		tableSize  *http2.Setting
		wantPrefix []byte
		wantSize   uint32
	}{
		// Chrome's SETTINGS_HEADER_TABLE_SIZE in diff-full.json triggers
		// a zero size update before :status 200 and the static server name.
		{1, &http2.Setting{ID: http2.SettingHeaderTableSize, Val: 65536}, []byte{0x20, 0x88, 0x76}, 50},
		// Repeated fields still use static names. The update is one-shot.
		{3, nil, []byte{0x88, 0x76}, 49},
		{5, &http2.Setting{ID: http2.SettingHeaderTableSize, Val: 0}, []byte{0x20, 0x88, 0x76}, 50},
		{7, &http2.Setting{ID: http2.SettingHeaderTableSize, Val: 128}, []byte{0x20, 0x88, 0x76}, 50},
	} {
		if round.tableSize != nil {
			setTableSize(*round.tableSize)
			decoder.SetAllowedMaxDynamicTableSize(round.tableSize.Val)
		}
		wire.wire.Reset()
		check(t, fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID: round.id, BlockFragment: request.Bytes(), EndHeaders: true, EndStream: true,
		}))
		frame, err := fr.ReadFrame()
		check(t, err)
		head, ok := frame.(*http2.HeadersFrame)
		if !ok || head.StreamID != round.id || !head.HeadersEnded() || head.StreamEnded() {
			t.Fatalf("stream %d: expected HEADERS before DATA, got %v", round.id, frame)
		}
		block := head.HeaderBlockFragment()
		if !bytes.HasPrefix(block, round.wantPrefix) {
			t.Fatalf("stream %d: unexpected HPACK block %x", round.id, block)
		}
		fields, err := decoder.DecodeFull(block)
		check(t, err)
		wantFields := []hpack.HeaderField{
			{Name: ":status", Value: "200"}, {Name: "server", Value: "nginx/1.30.9"},
			{Name: "date", Value: date}, {Name: "content-type", Value: "text/plain"},
			{Name: "content-length", Value: "16"},
		}
		if !reflect.DeepEqual(fields, wantFields) {
			t.Fatalf("stream %d: decoded %v, want %v", round.id, fields, wantFields)
		}
		if head.Header().Length != round.wantSize {
			t.Fatalf("stream %d: HEADERS payload = %d bytes, want %d (HPACK %x)", round.id, head.Header().Length, round.wantSize, block)
		}
		frame, err = fr.ReadFrame()
		check(t, err)
		data, ok := frame.(*http2.DataFrame)
		if !ok || data.StreamID != round.id || !data.StreamEnded() || string(data.Data()) != body {
			t.Fatalf("stream %d: unexpected DATA %v", round.id, frame)
		}
		raw := wire.wire.Bytes()
		for i := range 2 {
			if len(raw) < 5 || raw[0] != 23 {
				t.Fatalf("stream %d: missing application TLS record %d", round.id, i+1)
			}
			n := 5 + int(binary.BigEndian.Uint16(raw[3:5]))
			if n > len(raw) {
				t.Fatalf("stream %d: truncated TLS record %d", round.id, i+1)
			}
			raw = raw[n:]
		}
		if len(raw) != 0 {
			t.Fatalf("stream %d: unexpected TLS bytes after HEADERS and DATA", round.id)
		}
	}
}

func TestNginxH2InitialFlight(t *testing.T) {
	ln, cfg := m3Listener(t)
	cfg.MinVersion, cfg.MaxVersion = stdtls.VersionTLS13, stdtls.VersionTLS13
	cfg.NextProtos = []string{"h2"}
	dial := func(t *testing.T) (*stdtls.Conn, *m3ReadLog) {
		t.Helper()
		wire := &m3ReadLog{Conn: m3Dial(t, ln)}
		conn := stdtls.Client(wire, cfg)
		check(t, conn.Handshake())
		wire.wire.Reset()
		return conn, wire
	}
	for _, test := range []struct {
		name        string
		write       func(*bytes.Buffer, *http2.Framer) error
		settingsAck bool
		goAway      http2.ErrCode
		recordSize  int
	}{
		{name: "idle client", recordSize: 57},
		{
			name: "preface and settings", settingsAck: true, recordSize: 66,
			write: func(_ *bytes.Buffer, f *http2.Framer) error { return f.WriteSettings() },
		},
		{
			name: "bad preface", goAway: http2.ErrCodeProtocol, recordSize: 74,
			write: func(b *bytes.Buffer, _ *http2.Framer) error {
				b.Reset()
				b.WriteString("invalid HTTP/2 preface")
				return nil
			},
		},
		{
			name: "settings then window overflow", settingsAck: true,
			goAway: http2.ErrCodeFlowControl, recordSize: 83,
			write: func(_ *bytes.Buffer, f *http2.Framer) error {
				if err := f.WriteSettings(); err != nil {
					return err
				}
				return f.WriteWindowUpdate(0, 1<<31-1)
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			conn, wire := dial(t)
			if test.write != nil {
				var request bytes.Buffer
				request.WriteString(http2.ClientPreface)
				check(t, test.write(&request, http2.NewFramer(&request, nil)))
				_, err := conn.Write(request.Bytes())
				check(t, err)
			}
			// One TLS Read yields the plaintext from one application record.
			var data [512]byte
			n, err := conn.Read(data[:])
			check(t, err)
			assertFirstH2TLSRecord(t, wire.wire.Bytes(), test.recordSize)
			fr := http2.NewFramer(nil, bytes.NewReader(data[:n]))
			frame, err := fr.ReadFrame()
			check(t, err)
			if settings, ok := frame.(*http2.SettingsFrame); !ok || settings.IsAck() || settings.NumSettings() != 3 {
				t.Fatalf("expected initial SETTINGS, got %v", frame)
			}
			frame, err = fr.ReadFrame()
			check(t, err)
			if window, ok := frame.(*http2.WindowUpdateFrame); !ok || window.StreamID != 0 || window.Increment != 2147418112 {
				t.Fatalf("expected initial WINDOW_UPDATE, got %v", frame)
			}
			if test.settingsAck {
				frame, err = fr.ReadFrame()
				check(t, err)
				if settings, ok := frame.(*http2.SettingsFrame); !ok || !settings.IsAck() {
					t.Fatalf("expected SETTINGS ACK, got %v", frame)
				}
			}
			if test.goAway != http2.ErrCodeNo {
				frame, err = fr.ReadFrame()
				check(t, err)
				if goAway, ok := frame.(*http2.GoAwayFrame); !ok || goAway.ErrCode != test.goAway || goAway.LastStreamID != 0 {
					t.Fatalf("expected GOAWAY %v, got %v", test.goAway, frame)
				}
			}
			if _, err := fr.ReadFrame(); !errors.Is(err, io.EOF) {
				t.Fatalf("unexpected data after initial flight: %v", err)
			}
		})
	}

	t.Run("partial settings then wait for server", func(t *testing.T) {
		conn, wire := dial(t)
		var request bytes.Buffer
		request.WriteString(http2.ClientPreface)
		check(t, http2.NewFramer(&request, nil).WriteSettings())
		_, err := conn.Write(request.Next(len(http2.ClientPreface) + 1))
		check(t, err)
		fr := http2.NewFramer(nil, conn)
		for range 2 {
			_, err := fr.ReadFrame()
			check(t, err)
		}
		assertFirstH2TLSRecord(t, wire.wire.Bytes(), 57)
		_, err = conn.Write(request.Bytes())
		check(t, err)
		frame, err := fr.ReadFrame()
		check(t, err)
		if ack, ok := frame.(*http2.SettingsFrame); !ok || !ack.IsAck() {
			t.Fatalf("expected SETTINGS ACK after completing the frame, got %v", frame)
		}
	})

	t.Run("immediate corrupt ciphertext", func(t *testing.T) {
		conn, wire := dial(t)
		// Hand the server a full TLSCiphertext with an invalid authentication tag.
		bad := [5 + 17]byte{23, 3, 3, 0, 17}
		_, err := wire.Write(bad[:])
		check(t, err)
		var data [512]byte
		n, err := conn.Read(data[:])
		if n != 0 || err == nil || !strings.Contains(err.Error(), "bad record MAC") {
			t.Fatalf("expected bad_record_mac before H2 data, got %d plaintext bytes and %v", n, err)
		}
		assertFirstH2TLSRecord(t, wire.wire.Bytes(), 19)
		assertM3FIN(t, conn.NetConn())
	})
}

func assertFirstH2TLSRecord(t *testing.T, wire []byte, want int) {
	t.Helper()
	// The two 266-byte NewSessionTicket records precede HTTP/2 output.
	for range 2 {
		if len(wire) < 271 || wire[0] != 23 || binary.BigEndian.Uint16(wire[3:5]) != 266 {
			t.Fatal("missing post-handshake ticket record")
		}
		wire = wire[271:]
	}
	if len(wire) < 5 || wire[0] != 23 {
		t.Fatal("missing encrypted TLS record after the tickets")
	}
	if got := int(binary.BigEndian.Uint16(wire[3:5])); got != want || len(wire) < 5+got {
		t.Fatalf("first post-ticket TLS record payload = %d bytes (captured %d), want %d", got, len(wire)-5, want)
	}
}

func TestM3H2FastClose(t *testing.T) {
	ln, cfg := m3Listener(t)
	for _, test := range []struct {
		name  string
		code  http2.ErrCode
		write func(*http2.Framer) error
	}{
		{"invalid settings", http2.ErrCodeProtocol, func(f *http2.Framer) error {
			return f.WriteSettings(http2.Setting{ID: http2.SettingMaxFrameSize, Val: 16383})
		}},
		{"zero window", http2.ErrCodeProtocol, func(f *http2.Framer) error {
			return f.WriteRawFrame(http2.FrameWindowUpdate, 0, 0, make([]byte, 4))
		}},
		{"connection overflow", http2.ErrCodeFlowControl, func(f *http2.Framer) error {
			return f.WriteWindowUpdate(0, 1<<31-1)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			conn, wire, fr := m3H2(t, ln, cfg)
			check(t, fr.WriteSettings())
			frame, err := fr.ReadFrame()
			check(t, err)
			if ack, ok := frame.(*http2.SettingsFrame); !ok || !ack.IsAck() {
				t.Fatalf("expected SETTINGS ACK, got %v", frame)
			}
			check(t, test.write(fr))
			frame, err = fr.ReadFrame()
			check(t, err)
			if goAway, ok := frame.(*http2.GoAwayFrame); !ok || goAway.ErrCode != test.code || goAway.LastStreamID != 0 {
				t.Fatalf("expected GOAWAY %v, got %v", test.code, frame)
			}
			if _, err := fr.ReadFrame(); !errors.Is(err, io.EOF) {
				t.Fatalf("expected EOF after GOAWAY, got %v", err)
			}
			if recordType := wire.lastRecordType(t); recordType != 21 {
				t.Fatalf("final TLS record type = %d, want close_notify alert", recordType)
			}
			assertM3FIN(t, conn.NetConn())
		})
	}

	t.Run("idle stream rst ignored", func(t *testing.T) {
		_, _, fr := m3H2(t, ln, cfg)
		check(t, fr.WriteSettings())
		frame, err := fr.ReadFrame()
		check(t, err)
		if ack, ok := frame.(*http2.SettingsFrame); !ok || !ack.IsAck() {
			t.Fatalf("expected SETTINGS ACK, got %v", frame)
		}
		check(t, fr.WriteRSTStream(1, http2.ErrCodeCancel))
		ping := [8]byte{9, 8, 7, 6, 5, 4, 3, 2}
		check(t, fr.WritePing(false, ping))
		frame, err = fr.ReadFrame()
		check(t, err)
		if pong, ok := frame.(*http2.PingFrame); !ok || !pong.IsAck() || pong.Data != ping {
			t.Fatalf("expected PING ACK after ignored idle RST_STREAM, got %v", frame)
		}
	})
}
