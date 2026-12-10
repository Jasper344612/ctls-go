package h2

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"ctls/internal/httpserver"
	"ctls/profile"

	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const (
	serverDefaultWindow = 65535
	serverDefaultFrame  = 16384
	serverMaxBody       = 16 << 20
)

type serverStream struct {
	request  *http.Request
	cancel   context.CancelFunc
	body     bytes.Buffer
	ended    bool
	send     int64
	recv     int64
	response *httpserver.Response
}

type serverResult struct {
	id       uint32
	response httpserver.Response
}

type serverConn struct {
	conn              net.Conn
	handler           http.Handler
	profile           *profile.H2ServerProfile
	headers           *profile.HTTP1ServerProfile
	ctx               context.Context
	writer            *http2.Framer
	reader            *http2.Framer
	output            bytes.Buffer
	headerBlock       bytes.Buffer
	headerEncoder     *hpack.Encoder
	headerTableUpdate bool
	streams           map[uint32]*serverStream
	results           chan serverResult
	lastStream        uint32
	settings          bool
	send              int64
	recv              int64
	recvMax           int64
	peerWindow        int64
	localWindow       int64
	peerFrame         int
	maxStreams        uint32
}

// ServeConn serves HTTP/2 and closes conn on return. An optional HTTP response
// profile supplies the server header and special pages shared with HTTP/1.
func ServeConn(conn net.Conn, handler http.Handler, p *profile.H2ServerProfile, headers ...*profile.HTTP1ServerProfile) error {
	defer conn.Close()
	if handler == nil {
		handler = http.DefaultServeMux
	}
	if p == nil {
		p = &profile.H2ServerProfile{FastCloseOnError: true}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &serverConn{
		conn: conn, handler: handler, profile: p, ctx: ctx,
		streams: make(map[uint32]*serverStream), results: make(chan serverResult),
		send: serverDefaultWindow, recv: serverDefaultWindow,
		peerWindow: serverDefaultWindow, localWindow: serverDefaultWindow,
		peerFrame: serverDefaultFrame, maxStreams: ^uint32(0),
	}
	if len(headers) != 0 {
		c.headers = headers[0]
	}
	c.writer = http2.NewFramer(&c.output, nil)
	if p.UseHPACKDynamicTable && !p.UseHPACKStaticTableOnly {
		c.headerEncoder = hpack.NewEncoder(&c.headerBlock)
	}
	c.reader = http2.NewFramer(nil, conn)
	c.reader.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	c.reader.MaxHeaderListSize = 64 << 10
	if err := c.queueInitialFlight(); err != nil {
		return err
	}
	return c.serve()
}

func (c *serverConn) queueInitialFlight() error {
	// ngx_http_v2.c:ngx_http_v2_init queues SETTINGS then WINDOW_UPDATE
	// before reading the peer preface.
	var settings []http2.Setting
	frameSize := uint32(serverDefaultFrame)
	for _, item := range c.profile.InitialSettings {
		switch http2.SettingID(item.ID) {
		case http2.SettingInitialWindowSize:
			c.localWindow = int64(item.Value)
		case http2.SettingMaxConcurrentStreams:
			c.maxStreams = item.Value
		case http2.SettingMaxFrameSize:
			frameSize = item.Value
		}
		settings = append(settings, http2.Setting{ID: http2.SettingID(item.ID), Val: item.Value})
	}
	c.reader.SetMaxReadFrameSize(frameSize)
	if err := c.writer.WriteSettings(settings...); err != nil {
		return err
	}
	if delta := c.profile.InitialConnWindowUpdate; delta != 0 {
		if delta > maxWindow-serverDefaultWindow {
			return errors.New("h2: invalid initial connection window")
		}
		if err := c.writer.WriteWindowUpdate(0, delta); err != nil {
			return err
		}
		c.recv += int64(delta)
	}
	c.recvMax = c.recv
	return nil
}

func (c *serverConn) readPreface() error {
	// ngx_http_v2.c:ngx_http_v2_state_preface rejects the first mismatched byte.
	var b [1]byte
	for i := range len(http2.ClientPreface) {
		if _, err := io.ReadFull(c.conn, b[:]); err != nil {
			return err
		}
		if b[0] != http2.ClientPreface[i] {
			return http2.ConnectionError(http2.ErrCodeProtocol)
		}
	}
	return nil
}

type serverFrame struct {
	header http2.FrameHeader
	frame  http2.Frame
	err    error
}

func (c *serverConn) serve() error {
	var initialFlush <-chan time.Time
	if wait := c.profile.InitialFlightReadWindow; wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		initialFlush = timer.C
	} else if err := c.flush(); err != nil {
		return err
	}

	incoming, advance := make(chan serverFrame), make(chan struct{})
	go c.readFrames(incoming, advance)
	for {
		select {
		case input := <-incoming:
			if err := c.receive(input); err != nil {
				return c.finish(err, initialFlush != nil)
			}
			// Framer reuses its read buffer. All frame data is consumed before
			// handing it back to the reader.
			advance <- struct{}{}
			if initialFlush != nil {
				continue
			}
		case <-initialFlush:
			initialFlush = nil
		case result := <-c.results:
			if stream := c.streams[result.id]; stream != nil {
				// Send queued control frames before the first handler response.
				if initialFlush != nil {
					initialFlush = nil
					if err := c.flush(); err != nil {
						return err
					}
				}
				if err := c.respond(result.id, stream, result.response); err != nil {
					return c.finish(err, false)
				}
			} else {
				continue
			}
		}
		if err := c.flush(); err != nil {
			return err
		}
	}
}

func (c *serverConn) readFrames(incoming chan<- serverFrame, advance <-chan struct{}) {
	if err := c.readPreface(); err != nil {
		select {
		case incoming <- serverFrame{err: err}:
		case <-c.ctx.Done():
		}
		return
	}
	for {
		header, err := c.reader.ReadFrameHeader()
		var frame http2.Frame
		if err == nil {
			frame, err = c.reader.ReadFrameForHeader(header)
		}
		select {
		case incoming <- serverFrame{header, frame, err}:
		case <-c.ctx.Done():
			return
		}
		select {
		case <-advance:
		case <-c.ctx.Done():
			return
		}
	}
}

func (c *serverConn) receive(input serverFrame) error {
	if input.err != nil {
		var streamErr http2.StreamError
		if errors.As(input.err, &streamErr) {
			// ngx_http_v2.c:ngx_http_v2_state_window_update treats a zero
			// increment as a connection error even on a nonzero stream ID.
			if input.header.Type == http2.FrameWindowUpdate {
				return http2.ConnectionError(http2.ErrCodeProtocol)
			}
			return c.reset(streamErr.StreamID, streamErr.Code)
		}
		if errors.Is(input.err, http2.ErrFrameTooLarge) {
			return http2.ConnectionError(http2.ErrCodeFrameSize)
		}
		return input.err
	}
	f := input.frame
	if !c.settings {
		if settings, ok := f.(*http2.SettingsFrame); ok && !settings.IsAck() {
			c.settings = true
		} else if _, ping := f.(*http2.PingFrame); !ping || !c.profile.AllowPingBeforeSettings {
			return http2.ConnectionError(http2.ErrCodeProtocol)
		}
	}
	id := f.Header().StreamID
	switch f := f.(type) {
	case *http2.SettingsFrame:
		return c.applySettings(f)
	case *http2.PingFrame:
		// ngx_http_v2.c:ngx_http_v2_state_ping echoes a PING and skips ACK.
		if !f.IsAck() {
			return c.writer.WritePing(true, f.Data)
		}
		if !c.profile.IgnoreUnsolicitedPingAck {
			return http2.ConnectionError(http2.ErrCodeProtocol)
		}
	case *http2.MetaHeadersFrame:
		return c.receiveHeaders(f)
	case *http2.DataFrame:
		return c.receiveData(f)
	case *http2.WindowUpdateFrame:
		return c.updateWindow(id, int64(f.Increment))
	case *http2.RSTStreamFrame:
		if id > c.lastStream && !c.profile.IgnoreUnknownStreamRST {
			return http2.ConnectionError(http2.ErrCodeProtocol)
		}
		c.remove(id)
	case *http2.GoAwayFrame:
		return io.EOF
	case *http2.PushPromiseFrame:
		return http2.ConnectionError(http2.ErrCodeProtocol)
	}
	return nil
}

func (c *serverConn) applySettings(f *http2.SettingsFrame) error {
	if f.IsAck() {
		return nil
	}
	// ngx_http_v2.c:ngx_http_v2_state_settings_params validates these
	// parameters and ignores unhandled IDs. ACK follows validation.
	window := c.peerWindow
	err := f.ForeachSetting(func(s http2.Setting) error {
		switch s.ID {
		case http2.SettingInitialWindowSize, http2.SettingMaxFrameSize, http2.SettingEnablePush:
			if err := s.Valid(); err != nil {
				return err
			}
		}
		switch s.ID {
		case http2.SettingHeaderTableSize:
			if c.profile.UseHPACKStaticTableOnly {
				c.headerTableUpdate = true
			} else if c.headerEncoder != nil {
				c.headerEncoder.SetMaxDynamicTableSizeLimit(s.Val)
				c.headerEncoder.SetMaxDynamicTableSize(s.Val)
			}
		case http2.SettingInitialWindowSize:
			window = int64(s.Val)
		case http2.SettingMaxFrameSize:
			c.peerFrame = int(s.Val)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := c.writer.WriteSettingsAck(); err != nil {
		return err
	}
	delta := window - c.peerWindow
	c.peerWindow = window
	for id, stream := range c.streams {
		stream.send += delta
		if stream.send > maxWindow {
			if err := c.flowError(id); err != nil {
				return err
			}
		}
	}
	return c.sendPending()
}

func (c *serverConn) updateWindow(id uint32, delta int64) error {
	// ngx_http_v2.c:ngx_http_v2_state_window_update checks the remaining
	// connection or stream send window before adding the increment.
	if id == 0 {
		if c.send+delta > maxWindow {
			return http2.ConnectionError(http2.ErrCodeFlowControl)
		}
		c.send += delta
		return c.sendPending()
	}
	if stream := c.streams[id]; stream != nil {
		if stream.send+delta > maxWindow {
			return c.flowError(id)
		}
		stream.send += delta
		return c.sendData(id, stream)
	}
	if id > c.lastStream && c.profile.FastCloseOnError {
		return http2.ConnectionError(http2.ErrCodeProtocol)
	}
	return nil
}

func (c *serverConn) flowError(id uint32) error {
	if c.profile.FastCloseOnError {
		return http2.ConnectionError(http2.ErrCodeFlowControl)
	}
	return c.reset(id, http2.ErrCodeFlowControl)
}

func (c *serverConn) receiveHeaders(frame *http2.MetaHeadersFrame) error {
	id := frame.StreamID
	if stream := c.streams[id]; stream != nil {
		if stream.ended || !frame.StreamEnded() || len(frame.PseudoFields()) != 0 {
			return c.reset(id, http2.ErrCodeProtocol)
		}
		stream.request.Trailer = fieldsToHeader(frame.RegularFields())
		return c.dispatch(id, stream)
	}
	if id%2 == 0 || id <= c.lastStream {
		return http2.ConnectionError(http2.ErrCodeProtocol)
	}
	c.lastStream = id
	if frame.Truncated || uint32(len(c.streams)) >= c.maxStreams {
		return c.reset(id, http2.ErrCodeRefusedStream)
	}
	method, path, scheme := frame.PseudoValue("method"), frame.PseudoValue("path"), frame.PseudoValue("scheme")
	headers := fieldsToHeader(frame.RegularFields())
	authority, hostHeader := frame.PseudoValue("authority"), headers.Get("Host")
	host := authority
	if host == "" {
		host = hostHeader
	}
	headers.Del("Host")

	requestContext, cancel := context.WithCancel(c.ctx)
	req := &http.Request{
		Method: method, RequestURI: path, Host: host, Header: headers,
		Proto: "HTTP/2.0", ProtoMajor: 2, RemoteAddr: c.conn.RemoteAddr().String(),
	}
	if tlsConn, ok := c.conn.(interface{ HTTPConnectionState() *tls.ConnectionState }); ok {
		req.TLS = tlsConn.HTTPConnectionState()
	}
	req = req.WithContext(requestContext)
	stream := &serverStream{request: req, cancel: cancel, send: c.peerWindow, recv: c.localWindow}
	c.streams[id] = stream

	// ngx_http_v2.c:ngx_http_v2_construct_request_line sends an HTTP
	// error response for missing :method, :scheme or :path.
	target, err := url.ParseRequestURI(path)
	connect := method == http.MethodConnect && path == "" && host != ""
	if !httpguts.ValidHeaderFieldName(method) || !connect && (scheme == "" || err != nil) {
		if c.profile.MissingMethodStatus == 0 {
			return c.reset(id, http2.ErrCodeProtocol)
		}
		return c.respond(id, stream, httpserver.Error(c.profile.MissingMethodStatus))
	}
	// ngx_http_v2.c:ngx_http_v2_run_request requires :authority or Host
	// and rejects two different values.
	if c.headers != nil && c.headers.RequireHost &&
		(host == "" || !httpguts.ValidHostHeader(host) || authority != "" && hostHeader != "" && authority != hostHeader) {
		return c.respond(id, stream, httpserver.Error(http.StatusBadRequest))
	}
	if connect {
		req.RequestURI, target = host, &url.URL{Host: host}
	}
	req.URL = target
	if frame.StreamEnded() {
		return c.dispatch(id, stream)
	}
	return nil
}

func fieldsToHeader(fields []hpack.HeaderField) http.Header {
	h := make(http.Header)
	for _, field := range fields {
		h.Add(field.Name, field.Value)
	}
	if cookies := h.Values("Cookie"); len(cookies) > 1 {
		h.Set("Cookie", strings.Join(cookies, "; "))
	}
	return h
}

func (c *serverConn) receiveData(frame *http2.DataFrame) error {
	id, size := frame.StreamID, int64(frame.Length)
	// ngx_http_v2.c:ngx_http_v2_state_data charges padding to flow control.
	c.recv -= size
	if c.recv < 0 {
		return http2.ConnectionError(http2.ErrCodeFlowControl)
	}
	if c.recv < c.recvMax/4 {
		if err := c.writer.WriteWindowUpdate(0, uint32(c.recvMax-c.recv)); err != nil {
			return err
		}
		c.recv = c.recvMax
	}
	stream := c.streams[id]
	if stream == nil {
		if id > c.lastStream && c.profile.FastCloseOnError {
			return http2.ConnectionError(http2.ErrCodeProtocol)
		}
		return nil
	}
	if stream.ended {
		return c.reset(id, http2.ErrCodeStreamClosed)
	}
	stream.recv -= size
	if stream.recv < 0 {
		return c.flowError(id)
	}
	data := frame.Data()
	if len(data) > serverMaxBody-stream.body.Len() {
		return c.reset(id, http2.ErrCodeEnhanceYourCalm)
	}
	stream.body.Write(data)
	if frame.StreamEnded() {
		return c.dispatch(id, stream)
	}
	if stream.recv <= c.localWindow/2 && c.localWindow > stream.recv {
		if err := c.writer.WriteWindowUpdate(id, uint32(c.localWindow-stream.recv)); err != nil {
			return err
		}
		stream.recv = c.localWindow
	}
	return nil
}

func (c *serverConn) dispatch(id uint32, stream *serverStream) error {
	stream.ended = true
	req := stream.request
	req.Body = http.NoBody
	req.ContentLength = int64(stream.body.Len())
	if req.ContentLength != 0 {
		req.Body = io.NopCloser(bytes.NewReader(stream.body.Bytes()))
	}
	if length := req.Header.Get("Content-Length"); length != "" && length != strconv.FormatInt(req.ContentLength, 10) {
		declared, err := strconv.ParseInt(length, 10, 64)
		if err != nil || declared != req.ContentLength {
			return c.respond(id, stream, httpserver.Error(http.StatusBadRequest))
		}
	}
	go func() {
		response := httpserver.Run(c.handler, req)
		select {
		case c.results <- serverResult{id, response}:
		case <-req.Context().Done():
		}
	}()
	return nil
}

func (c *serverConn) respond(id uint32, stream *serverStream, response httpserver.Response) error {
	response.Prepare(c.headers, stream.request)
	if err := c.writeHeaders(id, response); err != nil {
		return err
	}
	if len(response.Body) == 0 {
		c.remove(id)
		return nil
	}
	if c.profile.FlushHeadersBeforeData {
		if err := c.flush(); err != nil {
			return err
		}
	}
	stream.ended = true
	stream.response = &response
	return c.sendData(id, stream)
}

func (c *serverConn) writeHeaders(id uint32, response httpserver.Response) error {
	var block bytes.Buffer
	output := &block
	enc := c.headerEncoder
	staticOnly := c.profile.UseHPACKStaticTableOnly
	if staticOnly {
		if c.headerTableUpdate {
			block.WriteByte(0x20) // HPACK dynamic table size update to zero.
			c.headerTableUpdate = false
		}
	} else if enc == nil {
		enc = hpack.NewEncoder(output)
		enc.SetMaxDynamicTableSizeLimit(0)
	} else {
		output = &c.headerBlock
		output.Reset()
	}
	writeField := func(name, value string) error {
		if staticOnly {
			writeStaticHPACKField(&block, name, value)
			return nil
		}
		return enc.WriteField(hpack.HeaderField{Name: name, Value: value})
	}
	if err := writeField(":status", strconv.Itoa(response.Status)); err != nil {
		return err
	}
	var keys []string
	for name := range response.Header {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	if c.headers != nil {
		var ordered []string
		for _, name := range c.headers.HeaderOrder {
			name = http.CanonicalHeaderKey(name)
			if slices.Contains(keys, name) {
				ordered = append(ordered, name)
				keys = slices.DeleteFunc(keys, func(key string) bool { return key == name })
			}
		}
		keys = append(ordered, keys...)
	}
	for _, name := range keys {
		switch strings.ToLower(name) {
		case "connection", "transfer-encoding", "keep-alive", "proxy-connection", "upgrade", "trailer":
			continue
		}
		if !httpguts.ValidHeaderFieldName(name) {
			continue
		}
		for _, value := range response.Header[name] {
			if !httpguts.ValidHeaderFieldValue(value) {
				continue
			}
			if err := writeField(strings.ToLower(name), value); err != nil {
				return err
			}
		}
	}
	data := output.Bytes()
	n := min(len(data), c.peerFrame)
	if err := c.writer.WriteHeaders(http2.HeadersFrameParam{
		StreamID: id, BlockFragment: data[:n], EndHeaders: n == len(data), EndStream: len(response.Body) == 0,
	}); err != nil {
		return err
	}
	for data = data[n:]; len(data) > 0; data = data[n:] {
		n = min(len(data), c.peerFrame)
		if err := c.writer.WriteContinuation(id, n == len(data), data[:n]); err != nil {
			return err
		}
	}
	return nil
}

func (c *serverConn) sendData(id uint32, stream *serverStream) error {
	if stream.response == nil {
		return nil
	}
	for c.send > 0 && stream.send > 0 {
		body := stream.response.Body
		n := min(int64(len(body)), int64(c.peerFrame), c.send, stream.send)
		last := n == int64(len(body))
		if err := c.writer.WriteData(id, last, body[:n]); err != nil {
			return err
		}
		stream.response.Body = body[n:]
		stream.send -= n
		c.send -= n
		if last {
			c.remove(id)
			return nil
		}
	}
	return nil
}

func (c *serverConn) sendPending() error {
	var ids []uint32
	for id := range c.streams {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		if err := c.sendData(id, c.streams[id]); err != nil {
			return err
		}
	}
	return nil
}

func (c *serverConn) reset(id uint32, code http2.ErrCode) error {
	c.remove(id)
	return c.writer.WriteRSTStream(id, code)
}

func (c *serverConn) remove(id uint32) {
	if stream := c.streams[id]; stream != nil {
		stream.cancel()
		delete(c.streams, id)
	}
}

func (c *serverConn) flush() error {
	if c.output.Len() == 0 {
		return nil
	}
	_, err := c.output.WriteTo(c.conn)
	return err
}

func (c *serverConn) finish(err error, initialFlightPending bool) error {
	if errors.Is(err, io.EOF) {
		return nil
	}
	var code http2.ConnectionError
	if c.profile.FastCloseOnError && errors.As(err, &code) {
		// ngx_http_v2.c:ngx_http_v2_finalize_connection flushes GOAWAY
		// before ngx_http_close_connection starts the TLS shutdown.
		_ = c.conn.SetWriteDeadline(time.Now().Add(time.Second))
		if !initialFlightPending {
			c.output.Reset()
		}
		if writeErr := c.writer.WriteGoAway(c.lastStream, http2.ErrCode(code), nil); writeErr == nil {
			_ = c.flush()
		}
	}
	return err
}
