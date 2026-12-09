package h2_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"ctls/h2"
	"ctls/profile"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type httpResult struct {
	response *http.Response
	err      error
}

func httpRequest(client *http.Client, req *http.Request) <-chan httpResult {
	result := make(chan httpResult, 1)
	go func() {
		resp, err := client.Do(req)
		result <- httpResult{resp, err}
	}()
	return result
}

func receiveResponse(t *testing.T, from <-chan httpResult) *http.Response {
	t.Helper()
	select {
	case res := <-from:
		check(t, res.err)
		t.Cleanup(func() { res.response.Body.Close() })
		return res.response
	case <-time.After(5 * time.Second):
		t.Fatal("HTTP request did not finish")
		return nil
	}
}

func roundTripper(t *testing.T) (*h2.RoundTripper, []*peer, <-chan string) {
	t.Helper()
	peers := make([]*peer, 3)
	connections := make(chan net.Conn, len(peers))
	for i := range peers {
		client, server := net.Pipe()
		t.Cleanup(func() { client.Close(); server.Close() })
		check(t, server.SetDeadline(time.Now().Add(10*time.Second)))
		frame := http2.NewFramer(server, server)
		frame.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
		peers[i] = &peer{wire: server, f: frame}
		connections <- client
	}
	dials := make(chan string, 10)
	tr := h2.NewRoundTripper(func(ctx context.Context, addr string) (net.Conn, error) {
		dials <- addr
		select {
		case conn := <-connections:
			return conn, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
			return nil, fmt.Errorf("unexpected dial to %s", addr)
		}
	}, &profile.H2ClientProfile{})
	t.Cleanup(tr.CloseIdleConnections)
	return tr, peers, dials
}

func serveH2Flight(t *testing.T, server *peer, dials <-chan string, addr string) {
	t.Helper()
	select {
	case got := <-dials:
		if got != addr {
			t.Fatalf("dial addr = %q, want %q", got, addr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("expected a dial")
	}
	server.flight(t, 0)
	check(t, server.f.WriteSettings())
}

func readRequestFrame[T http2.Frame](t *testing.T, p *peer) T {
	t.Helper()
	for {
		f, err := p.f.ReadFrame()
		check(t, err)
		switch f := f.(type) {
		case T:
			return f
		case *http2.SettingsFrame, *http2.WindowUpdateFrame:
			continue
		default:
			t.Fatalf("got frame %T, want %T", f, *new(T))
		}
	}
}

func assertClosed(t *testing.T, server *peer) {
	t.Helper()
	for {
		f, err := server.f.ReadFrame()
		if errors.Is(err, io.EOF) {
			return
		}
		check(t, err)
		if _, ok := f.(*http2.SettingsFrame); !ok {
			t.Fatalf("unexpected frame %T while closing", f)
		}
	}
}

func TestRoundTripperOrderedHeadersAndPool(t *testing.T) {
	tr, peers, dials := roundTripper(t)
	client := &http.Client{Transport: tr}
	ordered := []h2.OrderedHeader{{Name: "X-Z", Value: "first"}, {Name: "x-z", Value: "second"}, {Name: "X-M", Value: "third"}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = h2.WithOrderedHeaders(ctx, ordered)
	ordered[0].Value = "mutated after WithOrderedHeaders"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ctls.test/path?query=1", nil)
	check(t, err)
	req.Host = "virtual.test"
	req.Header.Set("X-Z", "overridden")
	req.Header.Set("X-A", "alphabetical")
	req.Header.Set("X-B", "last")
	server := peers[0]

	for i := range 2 {
		res := httpRequest(client, req)
		if i == 0 {
			serveH2Flight(t, server, dials, "ctls.test:443")
		}
		f := readRequestFrame[*http2.MetaHeadersFrame](t, server)
		if f.PseudoValue("method") != "GET" || f.PseudoValue("path") != "/path?query=1" || f.PseudoValue("authority") != "virtual.test" {
			t.Fatalf("pseudo headers = %v", f.PseudoFields())
		}
		var received []string
		for _, header := range f.RegularFields() {
			received = append(received, header.Name+"="+header.Value)
		}
		want := []string{"x-z=first", "x-z=second", "x-m=third", "x-a=alphabetical", "x-b=last"}
		if !slices.Equal(received, want) {
			t.Fatalf("wire headers = %v; want %v", received, want)
		}
		id := f.StreamID
		server.ok(t, id, false)
		resp := receiveResponse(t, res)
		if resp.Proto != "HTTP/2.0" || resp.Status != "200 OK" || resp.Request != req {
			t.Fatalf("received response %+v", resp)
		}
		tr.CloseIdleConnections() // response body is still active
		check(t, server.f.WriteData(id, true, []byte("response")))
		body, err := io.ReadAll(resp.Body)
		check(t, err)
		check(t, resp.Body.Close())
		if string(body) != "response" {
			t.Fatalf("body = %q", body)
		}
	}

	other, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://other.test/", nil)
	check(t, err)
	res := httpRequest(client, other)
	serveH2Flight(t, peers[1], dials, "other.test:443")
	f := readRequestFrame[*http2.MetaHeadersFrame](t, peers[1])
	peers[1].ok(t, f.StreamID, true)
	check(t, receiveResponse(t, res).Body.Close())
	tr.CloseIdleConnections()
	assertClosed(t, peers[0])
	assertClosed(t, peers[1])
	select {
	case addr := <-dials:
		t.Fatalf("unexpected dial to %s", addr)
	default:
	}
}

func TestRoundTripperRedialsAfterGoAway(t *testing.T) {
	tr, peers, dials := roundTripper(t)
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	req, err := http.NewRequest(http.MethodPost, "https://ctls.test/", strings.NewReader("payload"))
	check(t, err)
	req.GetBody = nil // the buffered request can be resent after an unprocessed GOAWAY
	res := httpRequest(client, req)
	serveH2Flight(t, peers[0], dials, "ctls.test:443")
	_ = readRequestFrame[*http2.MetaHeadersFrame](t, peers[0])
	check(t, peers[0].f.WriteGoAway(0, http2.ErrCodeNo, nil))

	serveH2Flight(t, peers[1], dials, "ctls.test:443")
	headers := readRequestFrame[*http2.MetaHeadersFrame](t, peers[1])
	data := readRequestFrame[*http2.DataFrame](t, peers[1])
	if headers.PseudoValue("method") != "POST" || data.StreamID != headers.StreamID ||
		!data.StreamEnded() || string(data.Data()) != "payload" {
		t.Fatalf("retried request = %v / %q", headers.Fields, data.Data())
	}
	peers[1].ok(t, data.StreamID, true)
	check(t, receiveResponse(t, res).Body.Close())
}

func TestRoundTripperRedialsAfterDisconnect(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			tr, peers, dials := roundTripper(t)
			client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
			first, err := http.NewRequest(http.MethodGet, "https://ctls.test/first", nil)
			check(t, err)
			res := httpRequest(client, first)
			serveH2Flight(t, peers[0], dials, "ctls.test:443")
			f := readRequestFrame[*http2.MetaHeadersFrame](t, peers[0])
			peers[0].ok(t, f.StreamID, true)
			check(t, receiveResponse(t, res).Body.Close())

			next, err := http.NewRequest(method, "https://ctls.test/second", nil)
			check(t, err)
			res = httpRequest(client, next)
			_ = readRequestFrame[*http2.MetaHeadersFrame](t, peers[0])
			check(t, peers[0].wire.Close())
			if method == http.MethodPost {
				select {
				case result := <-res:
					if !errors.Is(result.err, io.EOF) {
						t.Fatalf("POST error = %v, want EOF", result.err)
					}
				case addr := <-dials:
					t.Fatalf("unconfirmed POST was repeated to %s", addr)
				case <-time.After(5 * time.Second):
					t.Fatal("request did not finish")
				}
				return
			}
			serveH2Flight(t, peers[1], dials, "ctls.test:443")
			f = readRequestFrame[*http2.MetaHeadersFrame](t, peers[1])
			peers[1].ok(t, f.StreamID, true)
			check(t, receiveResponse(t, res).Body.Close())
		})
	}
}
