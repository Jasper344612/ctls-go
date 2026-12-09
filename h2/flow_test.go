package h2_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	"ctls/h2"
	"ctls/profile/chrome"

	"golang.org/x/net/http2"
)

func TestWindowUpdateStrictlyAboveHalfAfterConsumption(t *testing.T) {
	p := chrome.H2V133()
	p.InitialConnWindowUpdate = 1 // 65536 bytes, exactly divisible by two
	p.InitialSettings[2].Value = 65536
	p.FlowControl.SmallUpdateInterval = 0
	c, server, _ := pipe(t, p)
	server.flight(t, 1)
	server.settings(t)
	ch := request(c, context.Background(), navigation())
	id := readFrame[*http2.HeadersFrame](t, server).StreamID
	server.ok(t, id, false)
	resp := response(t, ch)
	chunk := bytes.Repeat([]byte{'a'}, 16384)
	for range 2 {
		check(t, server.f.WriteData(id, false, chunk))
	}
	// Credit is granted on Body.Read, rather than just receipt on the wire.
	server.ping(t)
	_, err := io.ReadFull(resp.Body, make([]byte, 32768))
	check(t, err)
	server.ping(t) // exactly half, so no update may precede this PING ACK
	check(t, server.f.WriteData(id, false, []byte{'b'}))
	server.ping(t) // received threshold+1, still no update before consumption
	_, err = io.ReadFull(resp.Body, make([]byte, 1))
	check(t, err)
	for _, want := range []uint32{0, id} {
		f := readFrame[*http2.WindowUpdateFrame](t, server)
		if f.StreamID != want || f.Increment != 32769 {
			t.Fatalf("WINDOW_UPDATE = %+v; want id=%d, delta=32769", f, want)
		}
	}
	check(t, server.f.WriteData(id, true, nil))
	_, err = io.ReadAll(resp.Body)
	check(t, err)
}

func TestInterleavedResponsesExceedBothWindows(t *testing.T) {
	p := chrome.H2V133()
	p.FlowControl.SmallUpdateInterval = 0
	c, server, _ := pipe(t, p)
	server.flight(t, p.InitialConnWindowUpdate)
	server.settings(t)

	var ids [2]uint32
	var readers [2]<-chan error
	const chunkSize = 16384
	const chunks = 8 * 1024 * 1024 / chunkSize
	payload := [2][]byte{bytes.Repeat([]byte{'a'}, chunkSize), bytes.Repeat([]byte{'b'}, chunkSize)}
	for i := range ids {
		r := request(c, context.Background(), navigation())
		ids[i] = readFrame[*http2.HeadersFrame](t, server).StreamID
		server.ok(t, ids[i], false)
		resp := response(t, r)
		ch := make(chan error, 1)
		readers[i] = ch
		go func() {
			buf := make([]byte, chunkSize)
			for j := range chunks {
				if _, err := io.ReadFull(resp.Body, buf); err != nil {
					ch <- fmt.Errorf("chunk %d: %w", j, err)
					return
				}
				if !bytes.Equal(buf, payload[i]) {
					ch <- fmt.Errorf("stream %d chunk %d came from a different stream", i, j)
					return
				}
			}
			if _, err := resp.Body.Read(buf); err != io.EOF {
				ch <- fmt.Errorf("expected EOF, got %v", err)
				return
			}
			ch <- nil
		}()
	}

	connWindow := int64(65535 + p.InitialConnWindowUpdate)
	streamWindow := int64(p.InitialSettings[2].Value)
	credit := map[uint32]int64{0: connWindow, ids[0]: streamWindow, ids[1]: streamWindow}
	updates := make(map[uint32]int)
	for j := range chunks {
		for i, id := range ids {
			for min(credit[0], credit[id]) < chunkSize {
				f := readFrame[*http2.WindowUpdateFrame](t, server)
				updates[f.StreamID]++
				credit[f.StreamID] += int64(f.Increment)
				limit := streamWindow
				if f.StreamID == 0 {
					limit = connWindow
				}
				if int64(f.Increment) <= limit/2 || credit[f.StreamID] > limit {
					t.Fatalf("invalid flow-control increment %+v (limit %d)", f, limit)
				}
			}
			check(t, server.f.WriteData(id, j == chunks-1, payload[i]))
			credit[0] -= chunkSize
			credit[id] -= chunkSize
		}
	}
	for _, ch := range readers {
		check(t, <-ch)
	}
	for _, id := range []uint32{0, ids[0], ids[1]} {
		if updates[id] == 0 {
			t.Fatalf("missing a WINDOW_UPDATE for stream ID %d", id)
		}
	}
}

func TestPaddingConsumesBothWindows(t *testing.T) {
	p := chrome.H2V133()
	p.InitialConnWindowUpdate = 1
	p.InitialSettings[2].Value = 65536
	p.FlowControl.SmallUpdateInterval = 0
	c, server, _ := pipe(t, p)
	server.flight(t, 1)
	server.settings(t)
	ch := request(c, context.Background(), navigation())
	id := readFrame[*http2.HeadersFrame](t, server).StreamID
	server.ok(t, id, false)
	resp := response(t, ch)
	// Application reads no data. Each padding-only DATA frame consumes 256
	// flow-controlled bytes including its pad length byte.
	for range 128 {
		check(t, server.f.WriteDataPadded(id, false, nil, make([]byte, 255)))
	}
	server.ping(t)
	// A nonempty pad creates a frame with both a length byte and a pad byte.
	check(t, server.f.WriteDataPadded(id, false, nil, []byte{0}))
	for _, want := range []uint32{0, id} {
		f := readFrame[*http2.WindowUpdateFrame](t, server)
		if f.StreamID != want || f.Increment != 32770 {
			t.Fatalf("padded WINDOW_UPDATE = %+v", f)
		}
	}
	check(t, server.f.WriteData(id, true, nil))
	body, err := io.ReadAll(resp.Body)
	check(t, err)
	if len(body) != 0 {
		t.Fatalf("padding was delivered to the app: %x", body)
	}
}

func TestUploadResumesWithStreamAndConnectionCredit(t *testing.T) {
	p := chrome.H2V133()
	c, server, _ := pipe(t, p)
	server.flight(t, p.InitialConnWindowUpdate)
	server.settings(t, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
	req := navigation()
	req.Method = "POST"
	req.Body = bytes.Repeat([]byte{'x'}, 70000)
	ch := request(c, context.Background(), req)
	head := readFrame[*http2.HeadersFrame](t, server)
	id := head.StreamID
	if head.StreamEnded() {
		t.Fatal("HEADERS ended a POST with a body")
	}
	server.ping(t)
	// Reopen the stream window with SETTINGS and exhaust the session window.
	server.settings(t, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 70000})
	var sent []byte
	for len(sent) < 65535 {
		f := readFrame[*http2.DataFrame](t, server)
		if f.StreamID != id || f.StreamEnded() || len(f.Data()) > 16375 {
			t.Fatalf("DATA before connection update = %+v", f)
		}
		sent = append(sent, f.Data()...)
	}
	server.ping(t)
	check(t, server.f.WriteWindowUpdate(0, 4465))
	f := readFrame[*http2.DataFrame](t, server)
	sent = append(sent, f.Data()...)
	if f.StreamID != id || !f.StreamEnded() || !bytes.Equal(sent, req.Body) {
		t.Fatalf("last DATA = %+v; sent %d bytes", f, len(sent))
	}
	server.ok(t, id, true)
	response(t, ch)
}

func TestPendingAndActiveCancellation(t *testing.T) {
	p := chrome.H2V133()
	c, server, _ := pipe(t, p)
	server.flight(t, p.InitialConnWindowUpdate)
	server.settings(t, http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 0})
	ctx, cancel := context.WithCancel(context.Background())
	pending := request(c, ctx, navigation())
	server.ping(t)
	cancel()
	if err := getResult(t, pending).err; !errors.Is(err, context.Canceled) {
		t.Fatalf("pending error = %v", err)
	}
	server.settings(t, http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 1})
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	active := request(c, ctx, &h2.Request{Authority: "localhost"})
	first := readFrame[*http2.HeadersFrame](t, server).StreamID
	cancel()
	f := readFrame[*http2.RSTStreamFrame](t, server)
	if f.StreamID != first || first != 1 || f.ErrCode != http2.ErrCodeCancel {
		t.Fatalf("cancel frame = %+v", f)
	}
	if err := getResult(t, active).err; !errors.Is(err, context.Canceled) {
		t.Fatalf("active error = %v", err)
	}
	server.ping(t)
}
