// Package h2 implements a profile-driven HTTP/2 client over an existing connection.
package h2

import (
	"bytes"
	"container/list"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"ctls/profile"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const (
	initialWindow    = 65535
	initialFrame     = 16384
	maxWindow        = 1<<31 - 1
	maxFrame         = 1<<24 - 1
	maxQueuedControl = 10000 // spdy_session.h:kSpdySessionMaxQueuedCappedFrames
)

type frameWrite func(*http2.Framer) error

// ClientConn owns a single multiplexed HTTP/2 connection. Its reader and
// writer run independently. mu protects protocol state; socket I/O never
// holds mu. The writer alone serializes the outbound wire order.
type ClientConn struct {
	conn    net.Conn
	profile *profile.H2ClientProfile
	reader  *http2.Framer

	mu      sync.Mutex
	changed chan struct{}
	pending list.List // *stream, awaiting an ID
	uploads list.List // *stream, with pending DATA
	streams map[uint32]*stream
	control []frameWrite

	nextID        uint32
	maxStreams    uint32
	maxFrameSize  int
	peerWindow    int64
	sendWindow    int64
	streamRecvMax int64
	recv          receiveWindow
	encoder       *hpack.Encoder
	headerBlock   bytes.Buffer

	lastRead      time.Time
	pingID        uint64
	pingInFlight  bool
	pingTimer     *time.Timer
	settingsSeen  bool
	peerConnect   bool
	peerNoRFC7540 bool
	draining      *GoAwayError
	err           error
	closeAction   profile.CloseAction
	closeOnce     sync.Once
	closeErr      error
}

// NewClientConn takes ownership of conn after successful construction and
// starts the initial flight. A TLS connection must use ALPN h2.
func NewClientConn(conn net.Conn, p *profile.H2ClientProfile) (*ClientConn, error) {
	if conn == nil || p == nil {
		return nil, fmt.Errorf("h2: connection and client profile are required")
	}
	p = p.Clone()
	if err := validateProfile(p); err != nil {
		return nil, err
	}
	flight, err := initialFlight(p)
	if err != nil {
		return nil, err
	}

	tableSize := uint32(4096)
	maxReadSize := uint32(initialFrame)
	// A bounded default when the profile omits a header list limit.
	headerMax := uint32(16 << 20)
	streamWindow := int64(initialWindow)
	for _, s := range p.InitialSettings {
		switch http2.SettingID(s.ID) {
		case http2.SettingHeaderTableSize:
			tableSize = s.Value
		case http2.SettingInitialWindowSize:
			streamWindow = int64(s.Value)
		case http2.SettingMaxFrameSize:
			maxReadSize = s.Value
		case http2.SettingMaxHeaderListSize:
			headerMax = max(1, s.Value)
		}
	}
	maxStreams := p.InitialMaxConcurrentStreams
	if maxStreams == 0 {
		maxStreams = math.MaxUint32
	}
	if p.MaxConcurrentStreams != 0 {
		maxStreams = min(maxStreams, p.MaxConcurrentStreams)
	}
	c := &ClientConn{
		conn: conn, profile: p,
		changed: make(chan struct{}), streams: make(map[uint32]*stream),
		nextID: 1, maxStreams: maxStreams, maxFrameSize: initialFrame,
		peerWindow: initialWindow, sendWindow: initialWindow,
		streamRecvMax: streamWindow, closeAction: p.Errors.Close,
		recv:     newReceiveWindow(initialWindow + int64(p.InitialConnWindowUpdate)),
		lastRead: time.Now(),
	}
	// spdy_session.cc:InitializeInternal configures the response decoder
	// with the locally advertised header table/list limits.
	c.reader = http2.NewFramer(nil, sessionReader{c})
	c.reader.SetMaxReadFrameSize(maxReadSize)
	c.reader.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	c.reader.ReadMetaHeaders.SetAllowedMaxDynamicTableSize(tableSize)
	c.reader.ReadMetaHeaders.SetMaxDynamicTableSize(min(tableSize, 4096))
	c.reader.MaxHeaderListSize = headerMax
	c.encoder = hpack.NewEncoder(&c.headerBlock)
	go c.writeLoop(flight)
	go c.readLoop()
	return c, nil
}

func validateProfile(p *profile.H2ClientProfile) error {
	if p.InitialConnWindowUpdate > maxWindow-initialWindow {
		return fmt.Errorf("h2: initial connection window exceeds the protocol limit")
	}
	flow := p.FlowControl
	if ratio := flow.WindowUpdateThresholdRatio; math.IsNaN(ratio) || ratio < 0 || ratio >= 1 || flow.SmallUpdateInterval < 0 {
		return fmt.Errorf("h2: invalid receive window update policy")
	}
	if p.Ping.IdleBeforeWrite < 0 || p.Ping.HungInterval < 0 ||
		(p.Ping.IdleBeforeWrite > 0 && p.Ping.HungInterval == 0) {
		return fmt.Errorf("h2: invalid PING policy")
	}
	if p.RequestPriority != nil && p.RequestPriority.StreamDep > maxWindow {
		return fmt.Errorf("h2: invalid priority dependency")
	}
	if len(p.PseudoHeaderOrder) != 0 {
		order := slices.Clone(p.PseudoHeaderOrder)
		required := slices.Clone(defaultPseudoOrder[:])
		slices.Sort(order)
		slices.Sort(required)
		if !slices.Equal(order, required) {
			return fmt.Errorf("h2: invalid pseudo-header order")
		}
	}
	settings := make(map[uint16]bool, len(p.InitialSettings))
	if len(p.InitialSettings) > initialFrame/6 {
		return fmt.Errorf("h2: initial SETTINGS exceed the frame limit")
	}
	for _, s := range p.InitialSettings {
		setting := http2.Setting{ID: http2.SettingID(s.ID), Val: s.Value}
		if settings[s.ID] || setting.Valid() != nil {
			return fmt.Errorf("h2: invalid initial setting %v", setting)
		}
		settings[s.ID] = true
	}
	for _, h := range p.DefaultHeaders {
		if !validToken(h.Name) || h.Name != strings.ToLower(h.Name) || !validHeaderValue(h.Value) ||
			h.Name == "host" || connectionHeader(h.Name) {
			return fmt.Errorf("h2: invalid default header %q", h.Name)
		}
	}
	return nil
}

func initialFlight(p *profile.H2ClientProfile) ([][]byte, error) {
	settings := make([]http2.Setting, 0, len(p.InitialSettings)+1)
	for _, item := range p.InitialSettings {
		settings = append(settings, http2.Setting{ID: http2.SettingID(item.ID), Val: item.Value})
	}
	if grease := p.GREASESetting; grease.Enabled {
		// spdy_session.cc:SendInitialData uses an independent draw per
		// connection and leaves a colliding explicit setting untouched.
		var random [6]byte
		rand.Read(random[:])
		id := http2.SettingID(grease.IDBase | binary.BigEndian.Uint16(random[:2])&grease.IDMask)
		value := grease.FixedValue
		if grease.RandomValue {
			value = binary.BigEndian.Uint32(random[2:])
		}
		if !slices.ContainsFunc(settings, func(s http2.Setting) bool { return s.ID == id }) {
			i := slices.IndexFunc(settings, func(s http2.Setting) bool { return s.ID > id })
			if i < 0 {
				i = len(settings)
			}
			settings = slices.Insert(settings, i, http2.Setting{ID: id, Val: value})
		}
	}
	if len(settings)*6 > initialFrame {
		return nil, fmt.Errorf("h2: initial SETTINGS exceed the frame limit")
	}

	// spdy_session.cc:SendInitialData and buffered_spdy_framer.cc:CreateSettings
	// serialize the prefix, SETTINGS and initial WINDOW_UPDATE in wire order.
	var data bytes.Buffer
	f := http2.NewFramer(&data, nil)
	data.WriteString(http2.ClientPreface)
	settingsOffset := data.Len()
	if err := f.WriteSettings(settings...); err != nil {
		return nil, err
	}
	windowOffset := data.Len()
	if p.InitialConnWindowUpdate != 0 {
		if err := f.WriteWindowUpdate(0, p.InitialConnWindowUpdate); err != nil {
			return nil, err
		}
	}
	flight := data.Bytes()
	if p.CoalesceInitialFlight {
		return [][]byte{flight}, nil
	}
	parts := [][]byte{flight[:settingsOffset], flight[settingsOffset:windowOffset]}
	if len(flight) > windowOffset {
		parts = append(parts, flight[windowOffset:])
	}
	return parts, nil
}

func (c *ClientConn) signalLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

func (c *ClientConn) queueLocked(write frameWrite) {
	if c.err != nil {
		return
	}
	if len(c.control) >= maxQueuedControl {
		c.control = nil
		c.finishLocked(fmt.Errorf("h2: exceeded queued control frame limit"), c.profile.Errors.Close)
		return
	}
	c.control = append(c.control, write)
	c.signalLocked()
}

func (c *ClientConn) writeLoop(flight [][]byte) {
	for _, b := range flight {
		if err := c.writeBytes(b); err != nil {
			c.writeFailed(err)
			return
		}
	}
	var data bytes.Buffer
	f := http2.NewFramer(&data, nil)
	for {
		c.mu.Lock()
		data.Reset()
		wrote, err := c.nextWriteLocked(f)
		changed, terminal, action := c.changed, c.err, c.closeAction
		c.mu.Unlock()
		if err == nil && wrote && data.Len() != 0 {
			err = c.writeBytes(data.Bytes())
		}
		if err != nil {
			c.writeFailed(err)
			return
		}
		if wrote {
			continue
		}
		if terminal != nil {
			_ = c.closeSocket(action)
			return
		}
		<-changed
	}
}

func (c *ClientConn) nextWriteLocked(f *http2.Framer) (bool, error) {
	if len(c.control) > 0 {
		write := c.control[0]
		c.control[0] = nil
		c.control = c.control[1:]
		return true, write(f)
	}
	if c.err != nil {
		return false, nil
	}
	// spdy_session.cc:TryCreateStream and ActivateCreatedStream gate on
	// concurrent streams and allocate increasing odd client stream IDs.
	for c.pending.Len() > 0 && uint32(len(c.streams)) < c.maxStreams {
		s := c.pending.Front().Value.(*stream)
		if err := s.ctx.Err(); err != nil {
			c.retireLocked(s, err)
			continue
		}
		if c.nextID > maxWindow {
			c.retireLocked(s, fmt.Errorf("h2: no more client stream IDs"))
			continue
		}
		if c.shouldPingLocked() {
			return true, c.writePingLocked(f)
		}
		c.pending.Remove(s.pending)
		s.pending = nil
		s.id, s.sendWindow = c.nextID, c.peerWindow
		s.recv = newReceiveWindow(c.streamRecvMax)
		c.nextID += 2
		c.streams[s.id] = s
		s.localEnd = len(s.uploadBody) == 0
		if !s.localEnd {
			s.upload = c.uploads.PushBack(s)
		}
		err := c.writeHeaders(f, s)
		s.requestHeaders = nil
		return true, err
	}
	return c.writeDataLocked(f)
}

func (c *ClientConn) writeBytes(data []byte) error {
	n, err := c.conn.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

func (c *ClientConn) writeFailed(err error) {
	c.mu.Lock()
	c.control = nil
	c.finishLocked(err, c.profile.Errors.Close)
	action := c.closeAction
	c.mu.Unlock()
	_ = c.closeSocket(action)
}

// Close closes the connection and unblocks its streams.
func (c *ClientConn) Close() error {
	c.mu.Lock()
	c.control = nil
	c.finishLocked(net.ErrClosed, profile.CloseDefault)
	c.mu.Unlock()
	return c.closeSocket(profile.CloseDefault)
}

func (c *ClientConn) closeSocket(action profile.CloseAction) error {
	c.closeOnce.Do(func() {
		conn := c.conn
		if action == profile.CloseFIN || action == profile.CloseRST {
			// A ctls/tls.Conn (or crypto/tls.Conn) exposes the underlying
			// socket for Chromium-style shutdown without a TLS alert.
			if tls, ok := conn.(interface{ NetConn() net.Conn }); ok {
				conn = tls.NetConn()
			}
			if action == profile.CloseRST {
				if tcp, ok := conn.(interface{ SetLinger(int) error }); ok {
					_ = tcp.SetLinger(0)
				}
			}
		}
		c.closeErr = conn.Close()
	})
	return c.closeErr
}

func (c *ClientConn) finishLocked(err error, action profile.CloseAction) {
	if c.err != nil {
		return
	}
	c.err, c.closeAction = err, action
	if c.pingTimer != nil {
		c.pingTimer.Stop()
		c.pingTimer = nil
	}
	for c.pending.Len() > 0 {
		c.retireLocked(c.pending.Front().Value.(*stream), err)
	}
	for _, s := range c.streams {
		c.retireLocked(s, err)
	}
	// spdy_session.cc:DoDrainSession flushes queued frames before close.
	// Bound that flush when the peer stops reading.
	_ = c.conn.SetWriteDeadline(time.Now().Add(time.Second))
	c.signalLocked()
}

func (c *ClientConn) protocolErrorLocked(code http2.ErrCode, debug string) {
	c.errorActionLocked(profile.H2GoAwayAndClose, code, debug)
}

func (c *ClientConn) errorActionLocked(action profile.H2ErrorAction, code http2.ErrCode, debug string) {
	switch action {
	case profile.H2Ignore:
		return
	case profile.H2CloseNotify:
		c.control = nil
		c.finishLocked(fmt.Errorf("h2: %s: %w", debug, http2.ConnectionError(code)), profile.CloseNotify)
	default:
		// spdy_session.cc:DoDrainSession reports last_good_stream_id = 0.
		c.queueLocked(func(f *http2.Framer) error {
			return f.WriteGoAway(0, code, []byte(debug))
		})
		c.finishLocked(fmt.Errorf("h2: %s: %w", debug, http2.ConnectionError(code)), c.profile.Errors.Close)
	}
}

// GoAwayError marks a stream the peer did not accept or a connection that
// has stopped accepting new requests.
type GoAwayError struct {
	LastStreamID uint32
	Code         http2.ErrCode
	Debug        string
}

func (e *GoAwayError) Error() string {
	return fmt.Sprintf("h2: GOAWAY %s (last stream %d): %s", e.Code, e.LastStreamID, e.Debug)
}

func (c *ClientConn) readLoop() {
	for {
		header, err := c.reader.ReadFrameHeader()
		if err == nil && header.Type == http2.FrameSettings {
			err = c.readSettings(header)
		} else if err == nil {
			var frame http2.Frame
			frame, err = c.reader.ReadFrameForHeader(header)
			if err == nil {
				c.mu.Lock()
				if c.err == nil {
					c.handleFrameLocked(frame)
				}
				c.mu.Unlock()
			}
		}
		c.mu.Lock()
		if err != nil && c.err == nil {
			c.readErrorLocked(header, err)
		}
		done := c.err != nil
		c.mu.Unlock()
		if done {
			return
		}
	}
}

func (c *ClientConn) readErrorLocked(header http2.FrameHeader, err error) {
	var streamErr http2.StreamError
	var connErr http2.ConnectionError
	switch {
	case errors.Is(err, http2.ErrFrameTooLarge):
		c.protocolErrorLocked(http2.ErrCodeFrameSize, err.Error())
	case header.Type == http2.FrameWindowUpdate && header.Length == 4 && header.StreamID == 0 &&
		errors.As(err, &connErr) && http2.ErrCode(connErr) == http2.ErrCodeProtocol && c.reader.ErrorDetail() == nil:
		// Framer rejects a zero increment before it yields a frame.
		// spdy_session.cc:OnWindowUpdate handles this connection error.
		c.errorActionLocked(c.profile.Errors.ZeroWindowUpdate, http2.ErrCodeProtocol,
			"Received WINDOW_UPDATE with an invalid delta_window_size 0")
	case errors.As(err, &streamErr):
		if header.Type == http2.FrameWindowUpdate {
			// spdy_session.cc:OnWindowUpdate uses FLOW_CONTROL_ERROR for
			// a zero update on a live stream and ignores a closed stream.
			streamErr.Code = http2.ErrCodeFlowControl
		}
		if s := c.streams[streamErr.StreamID]; s != nil {
			c.resetLocked(s, streamErr.Code, streamErr)
		} else if header.Type == http2.FrameHeaders {
			id, code := streamErr.StreamID, streamErr.Code
			c.queueLocked(func(f *http2.Framer) error { return f.WriteRSTStream(id, code) })
		}
	case errors.As(err, &connErr):
		debug := err.Error()
		if detail := c.reader.ErrorDetail(); detail != nil {
			debug = detail.Error()
		}
		c.protocolErrorLocked(http2.ErrCode(connErr), debug)
	default:
		c.control = nil
		c.finishLocked(err, c.profile.Errors.Close)
	}
}

func (c *ClientConn) handleFrameLocked(frame http2.Frame) {
	switch f := frame.(type) {
	case *http2.PingFrame:
		// spdy_session.cc:OnPing replies to probes and rejects ACKs
		// when there is no outstanding client PING.
		if f.Flags.Has(http2.FlagPingAck) {
			if c.pingInFlight {
				c.pingInFlight = false
			} else {
				c.errorActionLocked(c.profile.Errors.UnsolicitedPingAck, http2.ErrCodeProtocol, "Unexpected PING ACK.")
			}
		} else {
			data := f.Data
			c.queueLocked(func(w *http2.Framer) error { return w.WritePing(true, data) })
		}
	case *http2.WindowUpdateFrame:
		c.windowUpdateLocked(f.StreamID, int64(f.Increment))
	case *http2.MetaHeadersFrame:
		c.onHeadersLocked(f)
	case *http2.DataFrame:
		c.onDataLocked(f)
	case *http2.RSTStreamFrame:
		s := c.streams[f.StreamID]
		if s == nil {
			return
		}
		if c.profile.Errors.PreserveCompletedResponseOnReset && s.remoteEnd {
			// spdy_session.cc:OnRstStream lets the peer stop the upload
			// while keeping its complete response readable.
			if f.ErrCode == http2.ErrCodeNo || ((f.ErrCode == http2.ErrCodeCancel ||
				f.ErrCode == http2.ErrCodeStreamClosed) && s.response.StatusCode >= 300) {
				c.retireLocked(s, nil)
				return
			}
		}
		// spdy_session.cc:OnRstStream normally closes only the active stream.
		action := c.profile.Errors.OnStreamReset
		if action == profile.H2CloseOnHTTP11Required && f.ErrCode == http2.ErrCodeHTTP11Required {
			c.finishLocked(http2.ConnectionError(f.ErrCode), c.profile.Errors.Close)
		} else if action == profile.H2CloseOnReset {
			c.protocolErrorLocked(f.ErrCode, "Server reset stream.")
		} else {
			c.retireLocked(s, http2.StreamError{StreamID: f.StreamID, Code: f.ErrCode})
		}
	case *http2.GoAwayFrame:
		c.onGoAwayLocked(f)
	case *http2.PushPromiseFrame:
		// spdy_session.cc:OnPushPromise rejects server push.
		c.protocolErrorLocked(http2.ErrCodeProtocol, "PUSH_PROMISE received")
	}
}

func (c *ClientConn) onGoAwayLocked(f *http2.GoAwayFrame) {
	// spdy_session.cc:OnGoAway / StartGoingAway rejects new requests and
	// abandons streams above the peer's watermark. Accepted streams drain.
	last := f.LastStreamID
	if c.draining != nil {
		last = min(last, c.draining.LastStreamID)
	}
	c.draining = &GoAwayError{LastStreamID: last, Code: f.ErrCode, Debug: string(f.DebugData())}
	if f.ErrCode == http2.ErrCodeHTTP11Required {
		c.finishLocked(c.draining, c.profile.Errors.Close)
		return
	}
	for c.pending.Len() > 0 {
		c.retireLocked(c.pending.Front().Value.(*stream), c.draining)
	}
	cancel := f.ErrCode == http2.ErrCodeNo &&
		c.profile.Errors.OnGoAwayNoError == profile.H2CancelActiveStreams
	for _, s := range c.streams {
		if cancel {
			c.resetLocked(s, http2.ErrCodeCancel, c.draining)
		} else if s.id > last {
			c.retireLocked(s, c.draining)
		}
	}
	c.maybeFinishDrainingLocked()
}

// spdy_session.cc:MaybeFinishGoingAway closes after the final active stream.
func (c *ClientConn) maybeFinishDrainingLocked() {
	if c.draining != nil && len(c.streams) == 0 {
		c.finishLocked(c.draining, c.profile.Errors.Close)
	}
}
