package h2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"ctls/profile"

	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/idna"
)

type orderedHeadersKey struct{}

// WithOrderedHeaders sets the HTTP/2 header fields sent in the given order.
// These fields replace same-name entries in Request.Header. Remaining entries
// from Request.Header are appended in name order. The profile still controls
// pseudo-headers and supplies any default fields that were not set.
func WithOrderedHeaders(ctx context.Context, headers []OrderedHeader) context.Context {
	return context.WithValue(ctx, orderedHeadersKey{}, slices.Clone(headers))
}

// RoundTripper adapts standard HTTP requests to a pool of HTTP/2 connections.
// It is safe for concurrent use and must be constructed with NewRoundTripper.
type RoundTripper struct {
	dial    func(context.Context, string) (net.Conn, error)
	profile *profile.H2ClientProfile

	mu   sync.Mutex
	pool map[string]*pooledConn
}

type pooledConn struct {
	ready chan struct{} // non-nil while a dial for this address is in progress
	conn  *ClientConn
	users int // requests holding this entry before receiving response headers
}

var _ http.RoundTripper = (*RoundTripper)(nil)

// NewRoundTripper pools connections established by dialTLS, which must return
// a connection ready for HTTP/2. A nil profile selects the HTTP/2 defaults.
func NewRoundTripper(dialTLS func(ctx context.Context, addr string) (net.Conn, error), prof *profile.H2ClientProfile) *RoundTripper {
	if prof == nil {
		prof = new(profile.H2ClientProfile)
	}
	return &RoundTripper{dial: dialTLS, profile: prof.Clone(), pool: make(map[string]*pooledConn)}
}

// RoundTrip sends req and returns once its final response headers arrive.
// Request bodies are buffered before sending. Response bodies stream and
// retain their original content encoding.
func (t *RoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, fmt.Errorf("h2: nil request")
	}
	var closeBody func()
	if req.Body != nil {
		closeBody = sync.OnceFunc(func() { _ = req.Body.Close() })
		defer closeBody()
	}
	addr, err := dialAddress(req.URL)
	if err != nil {
		return nil, err
	}
	wireReq, err := makeRequest(req)
	if err != nil {
		return nil, err
	}
	headers, err := requestHeaders(t.profile, wireReq)
	if err != nil {
		return nil, err
	}
	ctx := req.Context()
	key := req.URL.Scheme + "://" + addr
	entry, reused, err := t.acquire(ctx, key, addr)
	if err != nil {
		return nil, err
	}
	defer func() { t.release(entry) }()

	if req.Body != nil && req.Body != http.NoBody {
		stop := context.AfterFunc(ctx, closeBody)
		wireReq.Body, err = io.ReadAll(req.Body)
		stop()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, err
		}
	}
	if req.ContentLength > 0 && req.ContentLength != int64(len(wireReq.Body)) {
		return nil, fmt.Errorf("h2: ContentLength=%d with body length %d", req.ContentLength, len(wireReq.Body))
	}

	res, unprocessed, err := entry.conn.do(ctx, headers, wireReq.Body)
	if err != nil && ctx.Err() == nil && (unprocessed || reused && isReplayable(wireReq) && disconnected(err)) {
		t.release(entry)
		entry, _, err = t.acquire(ctx, key, addr)
		if err == nil {
			res, _, err = entry.conn.do(ctx, headers, wireReq.Body)
		}
	}
	if err != nil {
		return nil, err
	}
	return makeResponse(req, res), nil
}

func (t *RoundTripper) acquire(ctx context.Context, key, addr string) (*pooledConn, bool, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		t.mu.Lock()
		entry := t.pool[key]
		if entry != nil && entry.ready != nil {
			ready := entry.ready
			t.mu.Unlock()
			select {
			case <-ready:
			case <-ctx.Done():
				return nil, false, ctx.Err()
			}
			continue
		}
		if entry != nil && entry.conn.acceptingRequests() {
			entry.users++
			t.mu.Unlock()
			return entry, true, nil
		}
		entry = &pooledConn{ready: make(chan struct{}), users: 1}
		t.pool[key] = entry
		t.mu.Unlock()

		conn, err := t.dialConn(ctx, addr)
		t.mu.Lock()
		close(entry.ready)
		entry.ready, entry.conn = nil, conn
		if err != nil {
			delete(t.pool, key)
		}
		t.mu.Unlock()
		if err != nil {
			return nil, false, err
		}
		return entry, false, nil
	}
}

func (t *RoundTripper) dialConn(ctx context.Context, addr string) (*ClientConn, error) {
	if t.dial == nil {
		return nil, fmt.Errorf("h2: nil dialer")
	}
	wire, err := t.dial(ctx, addr)
	if err == nil {
		if err = ctx.Err(); err == nil {
			var c *ClientConn
			c, err = NewClientConn(wire, t.profile)
			if err == nil {
				return c, nil
			}
		}
	}
	if wire != nil {
		_ = wire.Close()
	}
	return nil, err
}

func (t *RoundTripper) release(entry *pooledConn) {
	if entry != nil {
		t.mu.Lock()
		entry.users--
		t.mu.Unlock()
	}
}

func (c *ClientConn) acceptingRequests() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err == nil && c.draining == nil
}

func (c *ClientConn) idle() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pending.Len() == 0 && len(c.streams) == 0
}

// CloseIdleConnections closes pooled connections with no pending or active
// requests. Active requests can complete on their existing connections.
func (t *RoundTripper) CloseIdleConnections() {
	var idle []*ClientConn
	t.mu.Lock()
	for addr, entry := range t.pool {
		if entry.ready == nil && entry.users == 0 && entry.conn.idle() {
			delete(t.pool, addr)
			idle = append(idle, entry.conn)
		}
	}
	t.mu.Unlock()
	for _, c := range idle {
		_ = c.Close()
	}
}

func disconnected(err error) bool {
	var netErr net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || errors.As(err, &netErr)
}

func isReplayable(req *Request) bool {
	switch req.Method {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	for _, h := range req.Headers {
		if h.Value != "" && (strings.EqualFold(h.Name, "idempotency-key") || strings.EqualFold(h.Name, "x-idempotency-key")) {
			return true
		}
	}
	return false
}

func dialAddress(u *url.URL) (string, error) {
	if u == nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("h2: request URL must have an http or https scheme and a host")
	}
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	if strings.IndexFunc(host, func(r rune) bool { return r > 127 }) >= 0 {
		var err error
		host, err = idna.Lookup.ToASCII(host)
		if err != nil {
			return "", err
		}
	}
	return net.JoinHostPort(host, port), nil
}

func makeRequest(req *http.Request) (*Request, error) {
	ordered, _ := req.Context().Value(orderedHeadersKey{}).([]OrderedHeader)
	fields := slices.Clone(ordered)
	seen := make(map[string]bool, len(ordered))
	for _, h := range ordered {
		seen[strings.ToLower(h.Name)] = true
	}
	names := make([]string, 0, len(req.Header))
	for name := range req.Header {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if lower := strings.ToLower(name); !seen[lower] {
			for _, value := range req.Header[name] {
				fields = append(fields, OrderedHeader{Name: name, Value: value})
			}
			if len(req.Header[name]) > 0 && lower == "content-length" {
				seen[lower] = true
			}
		}
	}
	if req.ContentLength > 0 && !seen["content-length"] {
		fields = append(fields, OrderedHeader{Name: "content-length", Value: strconv.FormatInt(req.ContentLength, 10)})
	}
	authority := req.Host
	if authority == "" {
		authority = req.URL.Host
	}
	authority, err := httpguts.PunycodeHostPort(authority)
	if err != nil {
		return nil, err
	}
	return &Request{
		Method: req.Method, Scheme: req.URL.Scheme, Path: req.URL.RequestURI(),
		Authority: authority, Headers: fields,
	}, nil
}

func makeResponse(req *http.Request, res *Response) *http.Response {
	status := strconv.Itoa(res.StatusCode)
	if reason := http.StatusText(res.StatusCode); reason != "" {
		status += " " + reason
	}
	out := &http.Response{
		Status: status, StatusCode: res.StatusCode, Proto: "HTTP/2.0", ProtoMajor: 2,
		Header: make(http.Header, len(res.Headers)), Trailer: make(http.Header),
		ContentLength: -1, Request: req,
	}
	for _, h := range res.Headers {
		out.Header.Add(h.Name, h.Value)
	}
	for _, field := range out.Header.Values("Trailer") {
		for name := range strings.SplitSeq(field, ",") {
			out.Trailer[http.CanonicalHeaderKey(strings.TrimSpace(name))] = nil
		}
	}
	if length, err := strconv.ParseInt(out.Header.Get("Content-Length"), 10, 64); err == nil && length >= 0 {
		out.ContentLength = length
	}
	out.Body = &responseBody{response: res, trailers: out.Trailer}
	return out
}

type responseBody struct {
	response *Response
	trailers http.Header
	eof      bool
}

func (b *responseBody) Read(p []byte) (int, error) {
	n, err := b.response.Body.Read(p)
	if err == io.EOF && !b.eof {
		b.eof = true
		for _, h := range b.response.Trailers() {
			b.trailers.Add(h.Name, h.Value)
		}
	}
	return n, err
}

func (b *responseBody) Close() error { return b.response.Body.Close() }
