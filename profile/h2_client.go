package profile

import (
	"maps"
	"slices"
	"time"
)

type H2Setting struct {
	ID    uint16
	Value uint32
}

type H2Header struct {
	Name  string
	Value string
}

// GREASESettingPolicy draws an ID as IDBase | (randomUint16 & IDMask).
// RandomValue selects a uniform uint32 instead of FixedValue.
type GREASESettingPolicy struct {
	Enabled     bool
	IDBase      uint16
	IDMask      uint16
	RandomValue bool
	FixedValue  uint32
}

type H2Priority struct {
	StreamDep uint32
	Exclusive bool
	// Weight is the wire value, one less than the HTTP/2 weight.
	Weight uint8
}

type H2FlowControlPolicy struct {
	// A zero ratio selects one half. UpdateOnEqual permits updating at the
	// threshold, otherwise the consumed bytes must exceed it.
	WindowUpdateThresholdRatio float64
	UpdateOnEqual              bool
	// Small updates are sent on consumption after this interval has elapsed.
	SmallUpdateInterval time.Duration
}

type H2PingPolicy struct {
	// IdleBeforeWrite enables a liveness PING before writing request
	// HEADERS or DATA after this much time without receiving bytes.
	IdleBeforeWrite time.Duration
	HungInterval    time.Duration
}

type H2ErrorAction uint8

const (
	H2GoAwayAndClose H2ErrorAction = iota
	H2Ignore
	H2CloseNotify
)

type H2GoAwayAction uint8

const (
	H2DrainAcceptedStreams H2GoAwayAction = iota
	H2CancelActiveStreams
)

type H2ResetAction uint8

const (
	H2FailStream H2ResetAction = iota
	H2CloseOnReset
	H2CloseOnHTTP11Required
)

type H2ErrorPolicy struct {
	UnsolicitedPingAck H2ErrorAction
	// ZeroWindowUpdate applies to the connection window. A zero increment
	// on an active stream is a stream-scoped error.
	ZeroWindowUpdate H2ErrorAction
	// InvalidSettings overrides the default GOAWAY action by setting ID.
	InvalidSettings map[uint16]H2ErrorAction
	OnGoAwayNoError H2GoAwayAction
	OnStreamReset   H2ResetAction
	// PreserveCompletedResponseOnReset accepts NO_ERROR after END_STREAM,
	// and CANCEL or STREAM_CLOSED after END_STREAM with a status of 300+.
	PreserveCompletedResponseOnReset bool
	// Close controls the underlying shutdown for GOAWAY and stream draining.
	Close CloseAction
}

type H2ClientProfile struct {
	// InitialSettings is the order on the wire. GREASE is inserted by ID.
	InitialSettings         []H2Setting
	GREASESetting           GREASESettingPolicy
	InitialConnWindowUpdate uint32
	FlowControl             H2FlowControlPolicy
	Ping                    H2PingPolicy
	PseudoHeaderOrder       []string
	DefaultHeaders          []H2Header
	// LiteralHeaders selects names encoded without indexing when there
	// is no exact static-table entry.
	LiteralHeaders        []string
	RequestPriority       *H2Priority
	CoalesceInitialFlight bool
	Errors                H2ErrorPolicy

	InitialMaxConcurrentStreams uint32
	MaxConcurrentStreams        uint32
	// IgnorePeerMaxFrameSize keeps the protocol-default outbound frame cap.
	IgnorePeerMaxFrameSize bool
	MaxDataFramePayload    uint32
}

func (p *H2ClientProfile) Clone() *H2ClientProfile {
	if p == nil {
		return nil
	}
	out := *p
	out.InitialSettings = slices.Clone(p.InitialSettings)
	out.PseudoHeaderOrder = slices.Clone(p.PseudoHeaderOrder)
	out.DefaultHeaders = slices.Clone(p.DefaultHeaders)
	out.LiteralHeaders = slices.Clone(p.LiteralHeaders)
	out.Errors.InvalidSettings = maps.Clone(p.Errors.InvalidSettings)
	if p.RequestPriority != nil {
		priority := *p.RequestPriority
		out.RequestPriority = &priority
	}
	return &out
}
