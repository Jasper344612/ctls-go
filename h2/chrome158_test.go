package h2_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"ctls/h2"
	"ctls/profile"
	"ctls/profile/chrome"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestChrome158FlightAndRequestFingerprint(t *testing.T) {
	p, ok := profile.Get(chrome.V158ID)
	if !ok {
		t.Fatal("missing chrome/158 profile")
	}
	c, server, wire := pipe(t, p.H2Client)
	const window = 15663105
	settings := server.flight(t, window)
	if sizes := wire.writeSizes(); !slices.Equal(sizes, []int{70}) {
		t.Fatalf("initial preface, SETTINGS and WINDOW_UPDATE writes = %v", sizes)
	}
	var settingParts []string
	for _, setting := range settings {
		settingParts = append(settingParts, fmt.Sprintf("%d:%d", setting.ID, setting.Val))
	}
	server.settings(t, http2.Setting{ID: http2.SettingHeaderTableSize, Val: 4096})
	check(t, server.f.WriteSettingsAck())

	ch := request(c, context.Background(), &h2.Request{Authority: "ctls.test:18443", Path: "/"})
	frame := readFrame[*http2.HeadersFrame](t, server)
	if frame.StreamID != 1 || frame.Flags != 0x25 ||
		frame.Priority != (http2.PriorityParam{Exclusive: true, Weight: 255}) {
		t.Fatalf("unexpected first HEADERS: %+v", frame)
	}
	fields, err := hpack.NewDecoder(4096, nil).DecodeFull(frame.HeaderBlockFragment())
	check(t, err)
	var pseudo []string
	var headers []profile.H2Header
	for _, field := range fields {
		if field.IsPseudo() {
			pseudo = append(pseudo, field.Name[1:2])
		}
		headers = append(headers, profile.H2Header{Name: field.Name, Value: field.Value})
	}
	got := fmt.Sprintf("%s|%d|0|%s", strings.Join(settingParts, ";"), window, strings.Join(pseudo, ","))
	const fingerprint = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
	if got != fingerprint {
		t.Fatalf("Akamai fingerprint = %q, want %q", got, fingerprint)
	}
	type capturedFrame struct {
		Type    string
		Length  uint32
		Headers []profile.H2Header
	}
	for i := 1; i <= 3; i++ {
		data, err := os.ReadFile(fmt.Sprintf("../baselines/2026-12-09/samples/chrome-client-%d.profile.json", i))
		check(t, err)
		var capture struct {
			H2 struct {
				Akamai string `json:"akamai_fingerprint"`
				C2S    struct {
					Frames []capturedFrame
				}
			}
		}
		check(t, json.Unmarshal(data, &capture))
		idx := slices.IndexFunc(capture.H2.C2S.Frames, func(f capturedFrame) bool { return f.Type == "HEADERS" })
		if idx < 0 {
			t.Fatalf("capture %d has no HEADERS", i)
		}
		want := capture.H2.C2S.Frames[idx]
		if got != capture.H2.Akamai || !slices.Equal(headers, want.Headers) || frame.Length != want.Length {
			t.Fatalf("first request differs from capture %d: HEADERS length %d, fields %v", i, frame.Length, headers)
		}
	}
	server.ok(t, frame.StreamID, true)
	if got := response(t, ch).StatusCode; got != 200 {
		t.Fatalf("response status = %d", got)
	}
}

func TestChrome158ResetAfterResponseDuringUpload(t *testing.T) {
	for _, tc := range []struct {
		status  int
		reset   http2.ErrCode
		end     bool
		wantEOF bool
	}{
		{200, http2.ErrCodeNo, true, true},
		{413, http2.ErrCodeCancel, true, true},
		{413, http2.ErrCodeStreamClosed, true, true},
		{200, http2.ErrCodeCancel, true, false},
		{413, http2.ErrCodeCancel, false, false},
	} {
		t.Run(fmt.Sprintf("%d/%s/end=%t", tc.status, tc.reset, tc.end), func(t *testing.T) {
			p := chrome.H2V158()
			c, server, _ := pipe(t, p)
			server.flight(t, p.InitialConnWindowUpdate)
			server.settings(t, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
			ch := request(c, context.Background(), &h2.Request{
				Method: "POST", Authority: "ctls.test", Body: []byte("pending upload"),
			})
			id := readFrame[*http2.HeadersFrame](t, server).StreamID
			var block bytes.Buffer
			check(t, hpack.NewEncoder(&block).WriteField(hpack.HeaderField{Name: ":status", Value: fmt.Sprint(tc.status)}))
			check(t, server.f.WriteHeaders(http2.HeadersFrameParam{
				StreamID: id, BlockFragment: block.Bytes(), EndHeaders: true,
			}))
			resp := response(t, ch)
			check(t, server.f.WriteData(id, tc.end, []byte("response")))
			check(t, server.f.WriteRSTStream(id, tc.reset))
			server.ping(t)
			body, err := io.ReadAll(resp.Body)
			if string(body) != "response" {
				t.Fatalf("body = %q", body)
			}
			var streamErr http2.StreamError
			if tc.wantEOF && err != nil || !tc.wantEOF && (!errors.As(err, &streamErr) || streamErr.Code != tc.reset) {
				t.Fatalf("read after reset = %v, want EOF=%t", err, tc.wantEOF)
			}
		})
	}
}

func TestChrome158PathStaticNameIndex(t *testing.T) {
	for _, tc := range []struct {
		path      string
		wantFirst byte
	}{
		{path: "/", wantFirst: 0x84},
		{path: "/baseline", wantFirst: 0x04},
		{path: "/index.html", wantFirst: 0x85},
	} {
		t.Run(tc.path, func(t *testing.T) {
			p := chrome.H2V158()
			c, server, _ := pipe(t, p)
			server.flight(t, p.InitialConnWindowUpdate)
			ch := request(c, context.Background(), &h2.Request{
				Authority: "ctls.test", Path: tc.path,
			})
			headers := readFrame[*http2.HeadersFrame](t, server)
			block := headers.HeaderBlockFragment()
			// Pseudo-headers order is :method, :authority, :scheme, :path.
			// Skip :method (1 byte: 0x82), :authority (literal), and :scheme (1 byte: 0x87).
			if len(block) < 5 || block[0] != 0x82 || block[1] != 0x41 {
				t.Fatalf("unexpected HPACK prefix %x", block[:min(len(block), 8)])
			}
			n := int(block[2] & 0x7f)
			pos := 3 + n
			if pos+2 > len(block) || block[pos] != 0x87 {
				t.Fatalf("unexpected :scheme byte at %d in %x", pos, block)
			}
			pos++
			if got := block[pos]; got != tc.wantFirst {
				t.Fatalf("path %q HPACK first byte = %#02x, want %#02x (block=%x)", tc.path, got, tc.wantFirst, block)
			}
			var respBlock bytes.Buffer
			check(t, hpack.NewEncoder(&respBlock).WriteField(hpack.HeaderField{Name: ":status", Value: "200"}))
			check(t, server.f.WriteHeaders(http2.HeadersFrameParam{
				StreamID: headers.StreamID, BlockFragment: respBlock.Bytes(), EndHeaders: true, EndStream: true,
			}))
			resp := response(t, ch)
			_ = resp.Body.Close()
		})
	}
}
