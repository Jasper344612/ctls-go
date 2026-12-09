package h2

import (
	"context"
	"fmt"

	"golang.org/x/net/http2"
)

// Transport sends requests on a single caller-supplied HTTP/2 connection.
type Transport struct {
	Conn *ClientConn
}

func (t Transport) Do(ctx context.Context, req *Request) (*Response, error) {
	if t.Conn == nil {
		return nil, fmt.Errorf("h2: transport has no connection")
	}
	return t.Conn.Do(ctx, req)
}

// Do sends a request and waits for final response headers. The context also
// controls the stream while either direction remains open.
func (c *ClientConn) Do(ctx context.Context, req *Request) (*Response, error) {
	headers, err := requestHeaders(c.profile, req)
	if err != nil {
		return nil, err
	}
	resp, _, err := c.do(ctx, headers, req.Body)
	return resp, err
}

// The second return value reports whether a failed request can safely be
// sent on another connection even if its method is not idempotent.
func (c *ClientConn) do(ctx context.Context, headers []OrderedHeader, body []byte) (*Response, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if c.draining != nil {
		return nil, true, c.draining
	}
	if c.err != nil {
		return nil, true, c.err
	}
	s := &stream{
		conn: c, ctx: ctx, requestHeaders: headers, uploadBody: body,
	}
	s.pending = c.pending.PushBack(s)
	s.stop = context.AfterFunc(ctx, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if s.pending != nil || c.streams[s.id] == s {
			s.cancelLocked(ctx.Err())
		}
	})
	c.signalLocked()
	for s.response == nil && s.err == nil {
		changed := c.changed
		c.mu.Unlock()
		<-changed
		c.mu.Lock()
	}
	if s.response != nil {
		return s.response, false, nil
	}
	unprocessed := s.id == 0
	switch err := s.err.(type) {
	case *GoAwayError:
		unprocessed = unprocessed || s.id > err.LastStreamID
	case http2.StreamError:
		unprocessed = err.Code == http2.ErrCodeRefusedStream
	}
	return nil, unprocessed, s.err
}
