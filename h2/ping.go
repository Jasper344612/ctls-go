package h2

import (
	"encoding/binary"
	"time"

	"golang.org/x/net/http2"
)

type sessionReader struct {
	c *ClientConn
}

func (r sessionReader) Read(p []byte) (int, error) {
	n, err := r.c.conn.Read(p)
	if n != 0 {
		// spdy_session.cc:DoReadComplete tracks socket activity, including
		// reads that contain only part of a frame.
		r.c.mu.Lock()
		r.c.lastRead = time.Now()
		r.c.mu.Unlock()
	}
	return n, err
}

func (c *ClientConn) shouldPingLocked() bool {
	// spdy_session.cc:MaybeSendPrefacePing checks right before a write.
	// An otherwise idle connection does not initiate PING on a timer.
	idle := c.profile.Ping.IdleBeforeWrite
	return idle > 0 && !c.pingInFlight && c.pingTimer == nil && time.Since(c.lastRead) > idle
}

func (c *ClientConn) writePingLocked(f *http2.Framer) error {
	// spdy_session.cc:WritePingFrame allows one outstanding PING and
	// increments the ID from one (spdy_session.h:next_ping_id_).
	c.pingID++
	var payload [8]byte
	binary.BigEndian.PutUint64(payload[:], c.pingID)
	c.pingInFlight = true
	now := time.Now()
	c.pingTimer = time.AfterFunc(c.profile.Ping.HungInterval, func() { c.checkPingStatus(now) })
	return f.WritePing(false, payload)
}

func (c *ClientConn) checkPingStatus(lastCheck time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil || !c.pingInFlight {
		c.pingTimer = nil
		return
	}
	// spdy_session.cc:CheckPingStatus tolerates traffic in the meantime,
	// then drains once the outstanding PING has gone unanswered and the
	// connection has stopped receiving traffic.
	now := time.Now()
	deadline := c.lastRead.Add(c.profile.Ping.HungInterval)
	if c.lastRead.Before(lastCheck) || !now.Before(deadline) {
		c.protocolErrorLocked(http2.ErrCodeProtocol, "Failed ping.")
		return
	}
	c.pingTimer = time.AfterFunc(deadline.Sub(now), func() { c.checkPingStatus(now) })
}
