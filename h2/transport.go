package h2

import (
	"context"
	"fmt"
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
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.draining != nil {
		return nil, c.draining
	}
	if c.err != nil {
		return nil, c.err
	}
	s := &stream{
		conn: c, ctx: ctx, requestHeaders: headers, uploadBody: req.Body,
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
		return s.response, nil
	}
	return nil, s.err
}
