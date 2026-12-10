package profile

import (
	"slices"
	"time"
)

// H2ServerProfile describes the server's HTTP/2 wire behavior.
type H2ServerProfile struct {
	InitialSettings         []H2Setting
	InitialConnWindowUpdate uint32
	// InitialFlightReadWindow bounds the time to gather immediate peer frames before
	// flushing the server preface. Zero sends the preface before reading.
	InitialFlightReadWindow  time.Duration
	AllowPingBeforeSettings  bool
	IgnoreUnsolicitedPingAck bool
	MissingMethodStatus      int
	FastCloseOnError         bool
	IgnoreUnknownStreamRST   bool
	FlushHeadersBeforeData   bool
	UseHPACKDynamicTable     bool
	// UseHPACKStaticTableOnly uses static indexes and advertises a zero
	// encoder table size when the peer sends SETTINGS_HEADER_TABLE_SIZE.
	// It takes precedence over UseHPACKDynamicTable.
	UseHPACKStaticTableOnly bool
}

func (p *H2ServerProfile) Clone() *H2ServerProfile {
	if p == nil {
		return nil
	}
	c := *p
	c.InitialSettings = slices.Clone(p.InitialSettings)
	return &c
}
