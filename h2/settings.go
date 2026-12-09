package h2

import (
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"golang.org/x/net/http2"
)

func (c *ClientConn) readSettings(h http2.FrameHeader) error {
	// buffered_spdy_framer.cc:OnSetting passes each pair to the session.
	// x/net's SETTINGS parser rejects oversized INITIAL_WINDOW_SIZE
	// before it returns the frame. Decode these pairs here so that the
	// profile can ignore that entry and still apply its neighbors.
	if h.Length%6 != 0 || (h.Flags.Has(http2.FlagSettingsAck) && h.Length != 0) {
		return http2.ConnectionError(http2.ErrCodeFrameSize)
	}
	if h.StreamID != 0 {
		return http2.ConnectionError(http2.ErrCodeProtocol)
	}
	if h.Flags.Has(http2.FlagSettingsAck) {
		// spdy_session.cc:OnSettingsAck records the ACK without sending a reply.
		return nil
	}
	payload := make([]byte, h.Length)
	if _, err := io.ReadFull(sessionReader{c}, payload); err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return nil
	}
	// spdy_session.cc:OnSettings queues the ACK before OnSetting callbacks.
	c.queueLocked((*http2.Framer).WriteSettingsAck)
	for len(payload) > 0 && c.err == nil {
		setting := http2.Setting{
			ID:  http2.SettingID(binary.BigEndian.Uint16(payload)),
			Val: binary.BigEndian.Uint32(payload[2:]),
		}
		payload = payload[6:]
		c.applySettingLocked(setting)
	}
	c.settingsSeen = true // spdy_session.cc:OnSettingsEnd
	return nil
}

func (c *ClientConn) applySettingLocked(setting http2.Setting) {
	// spdy_session.cc:HandleSetting applies only the settings with behavior.
	if err := setting.Valid(); err != nil {
		// In particular MAX_FRAME_SIZE=16383 is ignored by Chromium's
		// HandleSetting, leaving the preceding SETTINGS ACK queued, as
		// observed by h2_server_invalid_settings in the pinned baseline.
		c.errorActionLocked(c.profile.Errors.InvalidSettings[uint16(setting.ID)],
			http2.ErrCode(err.(http2.ConnectionError)), fmt.Sprintf("Invalid %v.", setting))
		return
	}
	switch setting.ID {
	case http2.SettingHeaderTableSize:
		// buffered_spdy_framer.cc:UpdateHeaderEncoderTableSize.
		const maxEncoderTable = 64 << 10
		size := min(setting.Val, maxEncoderTable)
		if size != c.encoder.MaxDynamicTableSize() {
			c.encoder.SetMaxDynamicTableSizeLimit(maxEncoderTable)
			c.encoder.SetMaxDynamicTableSize(size)
		}
	case http2.SettingMaxConcurrentStreams:
		c.maxStreams = setting.Val
		if limit := c.profile.MaxConcurrentStreams; limit != 0 {
			c.maxStreams = min(c.maxStreams, limit)
		}
	case http2.SettingInitialWindowSize:
		delta := int64(setting.Val) - c.peerWindow
		for _, s := range c.streams {
			s.sendWindow += delta
			if s.sendWindow > maxWindow {
				// spdy_session.cc:UpdateStreamsSendWindowSize treats
				// overflow from a SETTINGS delta as a session error.
				c.protocolErrorLocked(http2.ErrCodeFlowControl,
					fmt.Sprintf("New INITIAL_WINDOW_SIZE overflows stream %d.", s.id))
				return
			}
		}
		c.peerWindow = int64(setting.Val)
	case http2.SettingMaxFrameSize:
		if !c.profile.IgnorePeerMaxFrameSize {
			c.maxFrameSize = int(setting.Val)
		}
	case http2.SettingEnableConnectProtocol:
		if c.peerConnect && setting.Val == 0 {
			c.errorActionLocked(c.profile.Errors.InvalidSettings[uint16(setting.ID)],
				http2.ErrCodeProtocol, "ENABLE_CONNECT_PROTOCOL was disabled.")
		} else {
			c.peerConnect = setting.Val == 1
		}
	case http2.SettingNoRFC7540Priorities:
		next := setting.Val == 1
		if setting.Val > 1 || (c.settingsSeen && next != c.peerNoRFC7540) {
			c.errorActionLocked(c.profile.Errors.InvalidSettings[uint16(setting.ID)],
				http2.ErrCodeProtocol, "Invalid SETTINGS_DEPRECATE_HTTP2_PRIORITIES.")
		} else {
			c.peerNoRFC7540 = next
		}
	}
}

func (c *ClientConn) windowUpdateLocked(id uint32, delta int64) {
	// spdy_session.cc:IncreaseSendWindowSize and
	// spdy_stream.cc:IncreaseSendWindowSize resume stalled uploads.
	if id == 0 {
		if c.sendWindow+delta > maxWindow {
			c.protocolErrorLocked(http2.ErrCodeProtocol, "Connection send window overflow.")
			return
		}
		c.sendWindow += delta
		c.signalLocked()
	} else if s := c.streams[id]; s != nil {
		if s.sendWindow+delta > maxWindow {
			err := http2.StreamError{StreamID: id, Code: http2.ErrCodeFlowControl}
			c.resetLocked(s, err.Code, err)
			return
		}
		s.sendWindow += delta
		c.signalLocked()
	}
}

type receiveWindow struct {
	max       int64
	available int64
	consumed  int64
	last      time.Time
}

func newReceiveWindow(max int64) receiveWindow {
	return receiveWindow{max: max, available: max, last: time.Now()}
}

// spdy_session.cc:IncreaseRecvWindowSize / DecreaseRecvWindowSize and their
// counterparts in spdy_stream.cc track the credit currently known to the
// peer separately from consumed bytes awaiting WINDOW_UPDATE.
func (c *ClientConn) consumeLocked(w *receiveWindow, id uint32, n int64) {
	if n == 0 || c.err != nil {
		return
	}
	w.consumed += n
	p := c.profile.FlowControl
	ratio := p.WindowUpdateThresholdRatio
	if ratio == 0 {
		ratio = 0.5
	}
	threshold := float64(w.max) * ratio
	now := time.Now()
	due := p.SmallUpdateInterval > 0 && now.Sub(w.last) >= p.SmallUpdateInterval
	if float64(w.consumed) > threshold || (p.UpdateOnEqual && float64(w.consumed) == threshold) || due {
		delta := uint32(w.consumed)
		w.available += w.consumed
		w.consumed, w.last = 0, now
		c.queueLocked(func(f *http2.Framer) error {
			if id != 0 && c.streams[id] == nil {
				return nil
			}
			return f.WriteWindowUpdate(id, delta)
		})
	}
}
