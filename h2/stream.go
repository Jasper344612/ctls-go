package h2

import (
	"bytes"
	"container/list"
	"context"
	"fmt"
	"io"
	"strconv"

	"golang.org/x/net/http2"
)

type stream struct {
	conn *ClientConn
	ctx  context.Context
	stop func() bool

	id              uint32
	pending, upload *list.Element
	requestHeaders  []OrderedHeader
	uploadBody      []byte
	sendWindow      int64
	recv            receiveWindow

	localEnd, remoteEnd bool
	bodyClosed          bool
	err                 error
	body                bytes.Buffer
	response            *Response
	earlyHints          [][]OrderedHeader
	trailers            []OrderedHeader
}

// writeDataLocked selects one ready upload, rotating between active streams.
// spdy_session.cc:CreateDataBuffer caps payload by both flow-control windows.
func (c *ClientConn) writeDataLocked(f *http2.Framer) (bool, error) {
	if c.sendWindow <= 0 {
		return false, nil
	}
	for elem := c.uploads.Front(); elem != nil; elem = elem.Next() {
		s := elem.Value.(*stream)
		if s.sendWindow <= 0 {
			continue
		}
		if c.shouldPingLocked() {
			return true, c.writePingLocked(f)
		}
		limit := c.maxFrameSize
		if cap := c.profile.MaxDataFramePayload; cap != 0 {
			limit = min(limit, int(cap))
		}
		n := min(int64(len(s.uploadBody)), int64(limit), s.sendWindow, c.sendWindow)
		data := s.uploadBody[:n]
		s.uploadBody = s.uploadBody[n:]
		c.sendWindow -= n
		s.sendWindow -= n
		if len(s.uploadBody) == 0 {
			s.localEnd = true
			c.uploads.Remove(s.upload)
			s.upload, s.uploadBody = nil, nil
			c.completeLocked(s)
		} else {
			c.uploads.MoveToBack(elem)
		}
		return true, f.WriteData(s.id, s.localEnd, data)
	}
	return false, nil
}

func (c *ClientConn) onHeadersLocked(f *http2.MetaHeadersFrame) {
	// buffered_spdy_framer.cc:OnHeaderFrameEnd delivers the complete
	// ordered block. spdy_stream.cc:OnHeadersReceived distinguishes
	// informational headers, final headers, and trailers.
	s := c.streams[f.StreamID]
	if s == nil {
		return
	}
	if f.Truncated || s.remoteEnd {
		c.badStreamLocked(s, http2.ErrCodeProtocol, "unexpected or oversized response header block")
		return
	}
	fields := make([]OrderedHeader, 0, len(f.Fields))
	for _, field := range f.RegularFields() {
		if connectionHeader(field.Name) {
			c.badStreamLocked(s, http2.ErrCodeProtocol, "connection-specific response header")
			return
		}
		fields = append(fields, OrderedHeader{Name: field.Name, Value: field.Value})
	}
	if s.response == nil {
		statusField := f.PseudoValue("status")
		status, err := strconv.Atoi(statusField)
		if len(f.PseudoFields()) != 1 || err != nil || len(statusField) != 3 || status < 100 {
			c.badStreamLocked(s, http2.ErrCodeProtocol, "missing or invalid :status")
			return
		}
		if status < 200 && status != 101 {
			if f.StreamEnded() {
				c.badStreamLocked(s, http2.ErrCodeProtocol, "informational response ended the stream")
			} else if status == 103 {
				s.earlyHints = append(s.earlyHints, fields)
			}
			return
		}
		s.response = &Response{
			StatusCode: status, Headers: fields, EarlyHints: s.earlyHints,
			Body: s, stream: s,
		}
		s.earlyHints = nil
	} else {
		if len(f.PseudoFields()) != 0 || !f.StreamEnded() {
			c.badStreamLocked(s, http2.ErrCodeProtocol, "invalid response trailers")
			return
		}
		s.trailers = fields
	}
	if f.StreamEnded() {
		s.remoteEnd = true
		c.completeLocked(s)
	}
	c.signalLocked()
}

func (c *ClientConn) onDataLocked(f *http2.DataFrame) {
	// spdy_session.cc:OnStreamFrameData accounts for session credit even
	// when the stream was cancelled. OnStreamPadding immediately consumes
	// padding, including the length byte (BufferedSpdyFramer::OnStreamPadLength).
	n := int64(f.Length)
	if n > c.recv.available {
		c.protocolErrorLocked(http2.ErrCodeFlowControl, "DATA exceeds connection receive window.")
		return
	}
	c.recv.available -= n
	s := c.streams[f.StreamID]
	switch {
	case s == nil:
		c.consumeLocked(&c.recv, 0, n)
		return
	case n > s.recv.available:
		c.consumeLocked(&c.recv, 0, n)
		c.badStreamLocked(s, http2.ErrCodeFlowControl, "DATA exceeds stream receive window")
		return
	case s.remoteEnd:
		c.consumeLocked(&c.recv, 0, n)
		c.badStreamLocked(s, http2.ErrCodeStreamClosed, "DATA after END_STREAM")
		return
	case s.response == nil:
		c.consumeLocked(&c.recv, 0, n)
		c.badStreamLocked(s, http2.ErrCodeProtocol, "DATA before response headers")
		return
	}

	// spdy_stream.cc:OnDataReceived / OnPaddingConsumed account for the
	// stream window; Body.Read returns credit for delivered payload.
	s.recv.available -= n
	data := f.Data()
	pad := n - int64(len(data))
	c.consumeLocked(&c.recv, 0, pad)
	c.consumeLocked(&s.recv, s.id, pad)
	s.body.Write(data)
	if f.StreamEnded() {
		s.remoteEnd = true
		c.completeLocked(s)
	}
	c.signalLocked()
}

func (c *ClientConn) badStreamLocked(s *stream, code http2.ErrCode, why string) {
	c.resetLocked(s, code, http2.StreamError{StreamID: s.id, Code: code, Cause: fmt.Errorf("h2: %s", why)})
}

func (c *ClientConn) resetLocked(s *stream, code http2.ErrCode, err error) {
	id := s.id
	c.queueLocked(func(f *http2.Framer) error { return f.WriteRSTStream(id, code) })
	c.retireLocked(s, err)
}

func (c *ClientConn) completeLocked(s *stream) {
	// spdy_stream.cc:OnDataReceived completes when both directions end.
	if s.localEnd && s.remoteEnd {
		c.retireLocked(s, nil)
	}
}

func (c *ClientConn) retireLocked(s *stream, err error) {
	if s.pending != nil {
		c.pending.Remove(s.pending)
		s.pending = nil
	}
	if s.upload != nil {
		c.uploads.Remove(s.upload)
		s.upload = nil
	}
	if s.id != 0 {
		delete(c.streams, s.id)
	}
	s.requestHeaders, s.uploadBody = nil, nil
	s.err = err
	s.stop()
	c.signalLocked()
	c.maybeFinishDrainingLocked()
}

// Read delivers response bytes in order and replenishes flow-control credit
// on consumption (spdy_session.cc and spdy_stream.cc:OnReadBufferConsumed).
func (s *stream) Read(p []byte) (int, error) {
	c := s.conn
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		switch {
		case s.bodyClosed:
			return 0, io.ErrClosedPipe
		case len(p) == 0:
			return 0, nil
		case s.body.Len() > 0:
			n, _ := s.body.Read(p)
			c.consumeLocked(&c.recv, 0, int64(n))
			if c.streams[s.id] == s {
				c.consumeLocked(&s.recv, s.id, int64(n))
			}
			return n, nil
		case s.err != nil:
			return 0, s.err
		case s.remoteEnd:
			return 0, io.EOF
		default:
			changed := c.changed
			c.mu.Unlock()
			<-changed
			c.mu.Lock()
		}
	}
}

func (s *stream) Close() error {
	c := s.conn
	c.mu.Lock()
	defer c.mu.Unlock()
	if !s.bodyClosed {
		s.bodyClosed = true
		s.cancelLocked(io.ErrClosedPipe)
	}
	return nil
}

func (s *stream) cancelLocked(err error) {
	c := s.conn
	c.consumeLocked(&c.recv, 0, int64(s.body.Len()))
	s.body = bytes.Buffer{}
	switch {
	case s.pending != nil:
		c.retireLocked(s, err)
	case c.streams[s.id] == s:
		c.resetLocked(s, http2.ErrCodeCancel, err)
	default:
		c.signalLocked()
	}
}
