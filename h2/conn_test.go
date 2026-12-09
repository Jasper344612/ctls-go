package h2_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ctls/h2"
	"ctls/profile"
	"ctls/profile/chrome"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type observedConn struct {
	net.Conn
	mu     sync.Mutex
	writes []int
}

func (c *observedConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, len(p))
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *observedConn) writeSizes() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.writes)
}

type peer struct {
	wire net.Conn
	f    *http2.Framer
}

func pipe(t *testing.T, p *profile.H2ClientProfile) (*h2.ClientConn, peer, *observedConn) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { server.Close() })
	check(t, server.SetDeadline(time.Now().Add(10*time.Second)))
	wire := &observedConn{Conn: client}
	c, err := h2.NewClientConn(wire, p)
	check(t, err)
	t.Cleanup(func() { c.Close() })
	return c, peer{wire: server, f: http2.NewFramer(server, server)}, wire
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func readFrame[T http2.Frame](t *testing.T, p peer) T {
	t.Helper()
	f, err := p.f.ReadFrame()
	check(t, err)
	result, ok := f.(T)
	if !ok {
		t.Fatalf("read %T (%+v), want %T", f, f, result)
	}
	return result
}

func (p peer) flight(t *testing.T, window uint32) []http2.Setting {
	t.Helper()
	buf := make([]byte, len(http2.ClientPreface))
	_, err := io.ReadFull(p.wire, buf)
	check(t, err)
	if string(buf) != http2.ClientPreface {
		t.Fatalf("preface = %q", buf)
	}
	f := readFrame[*http2.SettingsFrame](t, p)
	var settings []http2.Setting
	check(t, f.ForeachSetting(func(s http2.Setting) error {
		settings = append(settings, s)
		return nil
	}))
	if window != 0 {
		w := readFrame[*http2.WindowUpdateFrame](t, p)
		if w.StreamID != 0 || w.Increment != window {
			t.Fatalf("initial WINDOW_UPDATE = %+v; want stream 0, increment %d", w, window)
		}
	}
	return settings
}

func (p peer) settings(t *testing.T, settings ...http2.Setting) {
	t.Helper()
	check(t, p.f.WriteSettings(settings...))
	if f := readFrame[*http2.SettingsFrame](t, p); !f.IsAck() {
		t.Fatal("expected SETTINGS ACK")
	}
}

func (p peer) ping(t *testing.T) {
	t.Helper()
	data := [8]byte{1, 2, 3}
	check(t, p.f.WritePing(false, data))
	if f := readFrame[*http2.PingFrame](t, p); !f.IsAck() || f.Data != data {
		t.Fatalf("invalid PING ACK: %+v", f)
	}
}

func (p peer) ok(t *testing.T, id uint32, end bool) {
	t.Helper()
	check(t, p.f.WriteHeaders(http2.HeadersFrameParam{
		StreamID: id, BlockFragment: []byte{0x88}, EndHeaders: true, EndStream: end,
	}))
}

func (p peer) eof(t *testing.T) {
	t.Helper()
	f, err := p.f.ReadFrame()
	if !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF; read %T (%+v), err %v", f, f, err)
	}
}

type result struct {
	resp *h2.Response
	err  error
}

func request(c *h2.ClientConn, ctx context.Context, req *h2.Request) <-chan result {
	ch := make(chan result, 1)
	go func() {
		resp, err := (h2.Transport{Conn: c}).Do(ctx, req)
		ch <- result{resp: resp, err: err}
	}()
	return ch
}

func getResult(t *testing.T, ch <-chan result) result {
	t.Helper()
	select {
	case got := <-ch:
		return got
	case <-time.After(10 * time.Second):
		t.Fatal("request did not finish")
		return result{}
	}
}

func response(t *testing.T, ch <-chan result) *h2.Response {
	t.Helper()
	r := getResult(t, ch)
	check(t, r.err)
	t.Cleanup(func() { r.resp.Body.Close() })
	return r.resp
}

func navigation() *h2.Request {
	return &h2.Request{Authority: "ctls.test:61012", Path: "/baseline"}
}

func TestChromeFlightAndRequestFingerprint(t *testing.T) {
	p, ok := profile.Get(chrome.V133ID)
	if !ok || p.H2Client == nil {
		t.Fatal("missing HTTP/2 profile")
	}
	c, server, wire := pipe(t, p.H2Client)
	settings := server.flight(t, 15663105)
	if sizes := wire.writeSizes(); !slices.Equal(sizes, []int{76}) {
		t.Fatalf("first flight write sizes = %v", sizes)
	}
	if len(settings) != 5 || uint16(settings[4].ID)&0x0f0f != 0x0a0a {
		t.Fatalf("expected final GREASE setting, got %v", settings)
	}
	var settingParts []string
	for _, s := range settings[:4] {
		settingParts = append(settingParts, fmt.Sprintf("%d:%d", s.ID, s.Val))
	}
	server.settings(t,
		http2.Setting{ID: http2.SettingHeaderTableSize, Val: 4096},
		http2.Setting{ID: http2.SettingMaxFrameSize, Val: 1 << 20},
		http2.Setting{ID: http2.SettingNoRFC7540Priorities, Val: 1})
	check(t, server.f.WriteSettingsAck())

	decoder := hpack.NewDecoder(4096, nil)
	var wantFields []hpack.HeaderField
	for i := range 32 {
		ch := request(c, context.Background(), navigation())
		f := readFrame[*http2.HeadersFrame](t, server)
		id := f.StreamID
		if id != 2*uint32(i)+1 || f.Flags != 0x25 || f.Priority != (http2.PriorityParam{Exclusive: true, Weight: 255}) {
			t.Fatalf("request HEADERS = %+v", f)
		}
		block := f.HeaderBlockFragment()
		fields, err := decoder.DecodeFull(block)
		check(t, err)
		if i == 0 {
			// The pinned first Chrome navigation has a 451-byte HEADERS
			// payload. The path uses an indexed static name (4 or 5),
			// without indexing the value.
			authorityPrefix := 3 + int(block[2]&0x7f)
			if f.Length != 451 || len(block) <= authorityPrefix+2 || block[authorityPrefix] != 0x87 {
				t.Fatalf("header size = %d, HPACK prefix = %x", f.Length, block[:min(32, len(block))])
			}
			if name := block[authorityPrefix+1]; (name != 0x04 && name != 0x05) || block[authorityPrefix+2]&0x80 == 0 {
				t.Fatalf("path is not a Huffman literal without indexing: %x", block[authorityPrefix+1:authorityPrefix+3])
			}
			var pseudo []string
			var names []string
			for _, field := range fields {
				if field.IsPseudo() {
					pseudo = append(pseudo, field.Name[1:2])
				} else {
					names = append(names, field.Name)
				}
			}
			fingerprint := strings.Join(settingParts, ";") + "|15663105|0|" + strings.Join(pseudo, ",")
			if fingerprint != "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p" {
				t.Fatal(fingerprint)
			}
			wantNames := []string{
				"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "accept-language",
				"upgrade-insecure-requests", "user-agent", "accept", "sec-fetch-site",
				"sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest", "accept-encoding", "priority",
			}
			if !slices.Equal(names, wantNames) || fields[3].Value != "/baseline" {
				t.Fatalf("unexpected header fields: %v", fields)
			}
			wantFields = fields
		} else if !slices.Equal(fields, wantFields) {
			t.Fatalf("header order or values changed on request %d: %v", i, fields)
		}
		server.ok(t, id, true)
		got := response(t, ch)
		if got.StatusCode != 200 {
			t.Fatal(got.StatusCode)
		}
	}
}

func TestInitialFlightGREASEPolicies(t *testing.T) {
	t.Run("disabled and separate writes", func(t *testing.T) {
		p := chrome.H2V133()
		p.GREASESetting.Enabled = false
		p.CoalesceInitialFlight = false
		_, server, wire := pipe(t, p)
		s := server.flight(t, p.InitialConnWindowUpdate)
		if len(s) != 4 || !slices.Equal(wire.writeSizes(), []int{24, 33, 13}) {
			t.Fatalf("settings = %v; writes = %v", s, wire.writeSizes())
		}
	})
	t.Run("forced slot and collision", func(t *testing.T) {
		p := chrome.H2V133()
		p.GREASESetting = profile.GREASESettingPolicy{Enabled: true, IDBase: 0x0a0a, FixedValue: 99}
		p.InitialSettings = append(p.InitialSettings, profile.H2Setting{ID: 0x0b00, Value: 2})
		_, server, _ := pipe(t, p)
		s := server.flight(t, p.InitialConnWindowUpdate)
		if len(s) != 6 || s[4].ID != 0x0a0a || s[4].Val != 99 || s[5].ID != 0x0b00 {
			t.Fatalf("wrong GREASE slot: %v", s)
		}

		p.InitialSettings = slices.Insert(p.InitialSettings, 4, profile.H2Setting{ID: 0x0a0a, Value: 42})
		_, server, _ = pipe(t, p)
		s = server.flight(t, p.InitialConnWindowUpdate)
		if len(s) != 6 || s[4].Val != 42 {
			t.Fatalf("GREASE changed explicit setting: %v", s)
		}
	})
	t.Run("per connection", func(t *testing.T) {
		p := chrome.H2V133()
		draws := make(map[http2.Setting]bool)
		for range 8 {
			c, server, _ := pipe(t, p)
			s := server.flight(t, p.InitialConnWindowUpdate)
			if len(s) != 5 || uint16(s[4].ID)&0x0f0f != 0x0a0a {
				t.Fatalf("unexpected settings: %v", s)
			}
			draws[s[4]] = true
			check(t, c.Close())
		}
		if len(draws) < 2 {
			t.Fatal("GREASE did not vary between connections")
		}
	})
}

func TestChromeClientProbes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		write func(*http2.Framer) error
		debug string
	}{
		{
			name:  "h2_server_unsolicited_ping_ack",
			write: func(f *http2.Framer) error { return f.WritePing(true, [8]byte{0xff}) },
			debug: "Unexpected PING ACK.",
		},
		{
			name:  "h2_server_zero_window_update",
			write: func(f *http2.Framer) error { return f.WriteRawFrame(http2.FrameWindowUpdate, 0, 0, []byte{0, 0, 0, 0}) },
			debug: "Received WINDOW_UPDATE with an invalid delta_window_size 0",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := chrome.H2V133()
			c, server, _ := pipe(t, p)
			server.flight(t, p.InitialConnWindowUpdate)
			server.settings(t)
			ch := request(c, context.Background(), navigation())
			readFrame[*http2.HeadersFrame](t, server)
			check(t, tc.write(server.f))
			f := readFrame[*http2.GoAwayFrame](t, server)
			if f.ErrCode != http2.ErrCodeProtocol || f.LastStreamID != 0 || string(f.DebugData()) != tc.debug {
				t.Fatalf("GOAWAY = %+v, debug = %q", f, f.DebugData())
			}
			server.eof(t)
			var connErr http2.ConnectionError
			if err := getResult(t, ch).err; !errors.As(err, &connErr) || http2.ErrCode(connErr) != http2.ErrCodeProtocol {
				t.Fatalf("request error = %v", err)
			}
		})
	}

	t.Run("h2_server_invalid_settings", func(t *testing.T) {
		p := chrome.H2V133()
		c, server, _ := pipe(t, p)
		server.flight(t, p.InitialConnWindowUpdate)
		// spdy_session.cc:OnSettings queues an ACK and HandleSetting
		// has no MAX_FRAME_SIZE case. The pinned probe gets an ACK
		// and no GOAWAY. PING and a request prove the connection lives.
		server.settings(t,
			http2.Setting{ID: http2.SettingMaxFrameSize, Val: 16383},
			http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0xffffffff},
			http2.Setting{ID: http2.SettingHeaderTableSize, Val: 0},
		)
		server.ping(t)
		ch := request(c, context.Background(), navigation())
		f := readFrame[*http2.HeadersFrame](t, server)
		if f.HeaderBlockFragment()[0] != 0x20 {
			t.Fatal("valid HEADER_TABLE_SIZE following invalid settings was lost")
		}
		server.ok(t, f.StreamID, true)
		response(t, ch)
	})

	t.Run("h2_server_goaway_no_error", func(t *testing.T) {
		p := chrome.H2V133()
		c, server, _ := pipe(t, p)
		server.flight(t, p.InitialConnWindowUpdate)
		server.settings(t)
		a := request(c, context.Background(), navigation())
		first := readFrame[*http2.HeadersFrame](t, server).StreamID
		b := request(c, context.Background(), navigation())
		second := readFrame[*http2.HeadersFrame](t, server).StreamID
		check(t, server.f.WriteGoAway(first, http2.ErrCodeNo, nil))
		var goaway *h2.GoAwayError
		if err := getResult(t, b).err; !errors.As(err, &goaway) || goaway.LastStreamID != first || second <= first {
			t.Fatalf("stream above GOAWAY watermark: %v", err)
		}
		if _, err := c.Do(context.Background(), navigation()); !errors.As(err, &goaway) {
			t.Fatalf("new stream after GOAWAY: %v", err)
		}
		server.ping(t) // a CANCEL on either stream would be read here
		server.ok(t, first, false)
		check(t, server.f.WriteData(first, true, []byte("drained")))
		body, err := io.ReadAll(response(t, a).Body)
		check(t, err)
		if string(body) != "drained" {
			t.Fatalf("body = %q", body)
		}
		server.eof(t) // no CANCEL when the accepted stream finishes
	})

	t.Run("h2_server_rst_stream_protocol_error", func(t *testing.T) {
		p := chrome.H2V133()
		c, server, _ := pipe(t, p)
		server.flight(t, p.InitialConnWindowUpdate)
		server.settings(t)
		a := request(c, context.Background(), navigation())
		first := readFrame[*http2.HeadersFrame](t, server).StreamID
		b := request(c, context.Background(), navigation())
		second := readFrame[*http2.HeadersFrame](t, server).StreamID
		check(t, server.f.WriteRSTStream(first, http2.ErrCodeProtocol))
		var reset http2.StreamError
		if err := getResult(t, a).err; !errors.As(err, &reset) || reset.StreamID != first || reset.Code != http2.ErrCodeProtocol {
			t.Fatalf("reset error = %v", err)
		}
		server.ok(t, second, true)
		response(t, b)
		server.ping(t)
		next := request(c, context.Background(), navigation())
		server.ok(t, readFrame[*http2.HeadersFrame](t, server).StreamID, true)
		response(t, next)
	})
}

func TestProfileCanIgnorePingAndZeroWindowUpdate(t *testing.T) {
	p := chrome.H2V133()
	p.Errors.UnsolicitedPingAck = profile.H2Ignore
	p.Errors.ZeroWindowUpdate = profile.H2Ignore
	_, server, _ := pipe(t, p)
	server.flight(t, p.InitialConnWindowUpdate)
	server.settings(t)
	check(t, server.f.WritePing(true, [8]byte{}))
	check(t, server.f.WriteRawFrame(http2.FrameWindowUpdate, 0, 0, []byte{0, 0, 0, 0}))
	server.ping(t)
}

func TestPrefacePingAcknowledgment(t *testing.T) {
	p := chrome.H2V133()
	p.Ping.IdleBeforeWrite = time.Nanosecond
	c, server, _ := pipe(t, p)
	server.flight(t, p.InitialConnWindowUpdate)
	server.settings(t)
	server.ping(t) // idle alone did not send a liveness PING
	ch := request(c, context.Background(), navigation())
	f := readFrame[*http2.PingFrame](t, server)
	if f.IsAck() || f.Data != [8]byte{7: 1} {
		t.Fatalf("preface PING = %+v", f)
	}
	check(t, server.f.WritePing(true, f.Data))
	server.ok(t, readFrame[*http2.HeadersFrame](t, server).StreamID, true)
	response(t, ch)
	server.ping(t)
}

func TestHeadersContinuationAndTrailers(t *testing.T) {
	p := chrome.H2V133()
	c, server, _ := pipe(t, p)
	server.flight(t, p.InitialConnWindowUpdate)
	server.settings(t)
	req := navigation()
	req.OmitDefaultHeaders = true
	large := strings.Repeat("z", 33000)
	req.Headers = []h2.OrderedHeader{{Name: "x-first", Value: large}, {Name: "X-Second", Value: "right"}}
	ch := request(c, context.Background(), req)
	server.f.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	f := readFrame[*http2.MetaHeadersFrame](t, server)
	id := f.StreamID
	if fields := f.RegularFields(); len(fields) != 2 || fields[0].Name != "x-first" ||
		fields[0].Value != large || fields[1].Name != "x-second" {
		t.Fatal("outgoing CONTINUATION did not preserve headers")
	}

	var block bytes.Buffer
	encoder := hpack.NewEncoder(&block)
	writeHeaders := func(end bool, fields ...hpack.HeaderField) {
		t.Helper()
		block.Reset()
		for _, field := range fields {
			check(t, encoder.WriteField(field))
		}
		check(t, server.f.WriteHeaders(http2.HeadersFrameParam{
			StreamID: id, EndStream: end, BlockFragment: block.Bytes()[:1],
		}))
		check(t, server.f.WriteContinuation(id, true, block.Bytes()[1:]))
	}
	writeHeaders(false, hpack.HeaderField{Name: ":status", Value: "103"}, hpack.HeaderField{Name: "link", Value: "</style.css>"})
	writeHeaders(false, hpack.HeaderField{Name: ":status", Value: "200"},
		hpack.HeaderField{Name: "x-z", Value: "1"}, hpack.HeaderField{Name: "x-a", Value: "2"})
	resp := response(t, ch)
	check(t, server.f.WriteData(id, false, []byte("hello")))
	writeHeaders(true, hpack.HeaderField{Name: "x-trailer", Value: "end"})
	body, err := io.ReadAll(resp.Body)
	check(t, err)
	if resp.StatusCode != 200 || string(body) != "hello" ||
		!slices.Equal(resp.Headers, []h2.OrderedHeader{{Name: "x-z", Value: "1"}, {Name: "x-a", Value: "2"}}) ||
		len(resp.EarlyHints) != 1 || !slices.Equal(resp.EarlyHints[0], []h2.OrderedHeader{{Name: "link", Value: "</style.css>"}}) ||
		!slices.Equal(resp.Trailers(), []h2.OrderedHeader{{Name: "x-trailer", Value: "end"}}) {
		t.Fatalf("response = %+v, body = %q, trailers = %v", resp, body, resp.Trailers())
	}
}
