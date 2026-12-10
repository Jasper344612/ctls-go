package ctls

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync"
	"time"

	"ctls/h2"
	"ctls/tls"

	"golang.org/x/net/http/httpguts"
)

// Transport sends HTTPS requests using ctls and dispatches them to HTTP/2
// or HTTP/1.1 based on the negotiated ALPN. Plain HTTP uses net/http.
// Profiled HTTP/1.1 and HTTP/2 requests use the profile's Accept-Encoding
// header by default and return Response.Body without automatic decompression.
// A Transport must be constructed with NewTransport and may be shared.
type Transport struct {
	h1        *http.Transport
	h2        *h2.RoundTripper
	h1Headers http.Header
	h1Order   map[string]h1HeaderField

	mu          sync.Mutex
	preferHTTP1 map[string]bool
}

var _ http.RoundTripper = (*Transport)(nil)

// NewTransport builds a reusable transport. Select a profile such as
// chrome/133 (or use WithH2Profile) to enable profiled HTTP/2.
func NewTransport(opts ...Option) (*Transport, error) {
	o, err := resolve(opts)
	if err != nil {
		return nil, err
	}
	protos := o.config.NextProtos
	if p := o.config.ClientProfile; p != nil && p.ALPN != nil {
		protos = p.ALPN
	}
	if o.h2 != nil && protos == nil {
		protos = []string{"h2", "http/1.1"}
		setALPN(o.config, protos)
	}
	if o.h2 == nil && slices.Contains(protos, "h2") {
		protos = slices.DeleteFunc(slices.Clone(protos), func(p string) bool { return p == "h2" })
		setALPN(o.config, protos)
	}

	t := &Transport{preferHTTP1: make(map[string]bool)}
	if o.http1Client != nil || o.h2 != nil && len(o.h2.DefaultHeaders) > 0 {
		t.h1Headers = make(http.Header)
		if o.h2 != nil {
			for _, h := range o.h2.DefaultHeaders {
				name := http.CanonicalHeaderKey(h.Name)
				if name == "" || name == "Host" || name == "Priority" || strings.HasPrefix(name, ":") {
					continue
				}
				t.h1Headers.Set(name, h.Value)
			}
		}
		if _, ok := t.h1Headers["Connection"]; !ok {
			t.h1Headers.Set("Connection", "keep-alive")
		}
	}
	if p := o.http1Client; p != nil && len(p.HeaderOrder) > 0 {
		t.h1Order = make(map[string]h1HeaderField, len(p.HeaderOrder))
		for _, name := range p.HeaderOrder {
			if !httpguts.ValidHeaderFieldName(name) {
				continue
			}
			key := strings.ToLower(name)
			if _, exists := t.h1Order[key]; !exists {
				t.h1Order[key] = h1HeaderField{name: name, rank: len(t.h1Order)}
			}
		}
	}
	t.h1 = &http.Transport{
		DialContext:     o.dial,
		MaxIdleConns:    100,
		IdleConnTimeout: 90 * time.Second,
	}
	t.h1.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := o.dialHTTP(ctx, network, addr, false)
		if err != nil || t.h1Order == nil {
			return conn, err
		}
		return &h1HeaderConn{Conn: conn, order: t.h1Order}, nil
	}
	if o.h2 != nil && slices.Contains(protos, "h2") {
		t.h2 = h2.NewRoundTripper(func(ctx context.Context, addr string) (net.Conn, error) {
			return o.dialHTTP(ctx, "tcp", addr, true)
		}, o.h2)
	}
	return t, nil
}

// RoundTrip sends an HTTP request. Selecting a protocol does not send the
// request twice: an ALPN handoff reuses the negotiated connection before I/O.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, fmt.Errorf("ctls: nil request")
	}
	if t.h2 == nil || req.URL == nil || req.URL.Scheme != "https" {
		return t.roundTripH1(req)
	}
	authority := strings.ToLower(req.URL.Host)
	t.mu.Lock()
	useH2 := !t.preferHTTP1[authority]
	t.mu.Unlock()

	handoff := new(protocolHandoff)
	defer handoff.close()
	ctx := context.WithValue(req.Context(), handoffKey{}, handoff)
	for try := 0; ; try++ {
		attempt := req.WithContext(ctx)
		var body *routedBody
		if attempt.Body != nil && attempt.Body != http.NoBody {
			body = &routedBody{ReadCloser: attempt.Body}
			attempt.Body = body
		}
		var resp *http.Response
		var err error
		if useH2 {
			resp, err = t.h2.RoundTrip(attempt)
		} else {
			resp, err = t.roundTripH1(attempt)
		}
		if errors.Is(err, errSwitchProtocol) && try == 0 && req.Context().Err() == nil &&
			(body == nil || body.detach()) {
			useH2 = !useH2
			t.mu.Lock()
			if useH2 {
				delete(t.preferHTTP1, authority)
			} else {
				t.preferHTTP1[authority] = true
			}
			t.mu.Unlock()
			continue
		}
		if body != nil {
			body.commit()
		}
		if resp != nil {
			resp.Request = req
		}
		return resp, err
	}
}

func (t *Transport) roundTripH1(req *http.Request) (*http.Response, error) {
	if len(t.h1Headers) == 0 || req.URL == nil || req.URL.Scheme != "https" {
		return t.h1.RoundTrip(req)
	}
	ctx := req.Context()
	if t.h1Order != nil {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			if conn, ok := info.Conn.(*h1HeaderConn); ok {
				conn.header = []byte{}
			}
		}})
	}
	cloned := req.WithContext(ctx)
	cloned.Header = make(http.Header, len(req.Header)+len(t.h1Headers))
	for name, values := range req.Header {
		name = http.CanonicalHeaderKey(name)
		cloned.Header[name] = append(cloned.Header[name], values...)
	}
	for name, values := range t.h1Headers {
		if name == "Connection" && req.Close {
			continue
		}
		if _, ok := cloned.Header[name]; !ok {
			cloned.Header[name] = slices.Clone(values)
		}
	}
	resp, err := t.h1.RoundTrip(cloned)
	if resp != nil {
		resp.Request = req
	}
	return resp, err
}

// CloseIdleConnections closes idle HTTP/1.1 and HTTP/2 connections.
func (t *Transport) CloseIdleConnections() {
	t.mu.Lock()
	clear(t.preferHTTP1)
	t.mu.Unlock()
	t.h1.CloseIdleConnections()
	if t.h2 != nil {
		t.h2.CloseIdleConnections()
	}
}

var errSwitchProtocol = errors.New("ctls: TLS negotiated a different HTTP protocol")

type handoffKey struct{}

// A TLS dial can outlive the RoundTrip that started it in net/http. Keeping
// ownership with the handoff allows a late or unused connection to be closed.
type protocolHandoff struct {
	mu   sync.Mutex
	conn *tls.Conn
	addr string
	dead bool
}

func (h *protocolHandoff) take(addr string) *tls.Conn {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.addr != addr {
		return nil
	}
	conn := h.conn
	h.conn = nil
	return conn
}

func (h *protocolHandoff) put(addr string, conn *tls.Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dead || h.conn != nil {
		_ = conn.NetConn().Close()
		return
	}
	h.conn, h.addr = conn, addr
}

func (h *protocolHandoff) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dead = true
	if h.conn != nil {
		_ = h.conn.NetConn().Close()
		h.conn = nil
	}
}

func (o options) dialHTTP(ctx context.Context, network, addr string, wantH2 bool) (net.Conn, error) {
	handoff, _ := ctx.Value(handoffKey{}).(*protocolHandoff)
	var conn *tls.Conn
	if handoff != nil {
		conn = handoff.take(addr)
	}
	if conn == nil {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		var err error
		conn, err = o.dialTLS(ctx, network, addr)
		if err != nil {
			return nil, err
		}
	}
	protocol := conn.ConnectionState().NegotiatedProtocol
	switch protocol {
	case "h2", "http/1.1", "":
		if (protocol == "h2") == wantH2 {
			return conn, nil
		}
		if handoff != nil {
			handoff.put(addr, conn)
			return nil, errSwitchProtocol
		}
	}
	_ = conn.NetConn().Close()
	return nil, fmt.Errorf("ctls: unsupported negotiated HTTP protocol %q", protocol)
}

// routedBody defers a pre-write close until RoundTrip has picked a protocol.
// Once a transport reads from it, Close must still unblock concurrent reads.
type routedBody struct {
	io.ReadCloser
	mu                         sync.Mutex
	started, closed, committed bool
}

func (b *routedBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	b.started = true
	b.mu.Unlock()
	return b.ReadCloser.Read(p)
}

func (b *routedBody) Close() error {
	b.mu.Lock()
	closeBody := !b.closed && (b.started || b.committed)
	b.closed = true
	b.mu.Unlock()
	if closeBody {
		return b.ReadCloser.Close()
	}
	return nil
}

func (b *routedBody) detach() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.started {
		return false
	}
	b.closed = true
	return true
}

func (b *routedBody) commit() {
	b.mu.Lock()
	closeBody := b.closed && !b.started
	b.committed = true
	b.mu.Unlock()
	if closeBody {
		_ = b.ReadCloser.Close()
	}
}
