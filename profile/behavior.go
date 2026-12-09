// Package profile describes the wire behavior of TLS clients and servers.
package profile

import "time"

// ErrorKind identifies a protocol failure independently of its wire alert.
type ErrorKind uint8

const (
	CertificateRejected ErrorKind = iota + 1
	MalformedServerHello
	UnsolicitedALPN
	DuplicateExtension
	BadCiphertext
)

const (
	AlertBadRecordMAC       uint8 = 20
	AlertCertificateUnknown uint8 = 46
	AlertIllegalParameter   uint8 = 47
	AlertDecodeError        uint8 = 50
)

// AlertPolicy overrides the wire alert sent for a protocol failure.
type AlertPolicy map[ErrorKind]uint8

type CloseAction uint8

const (
	// CloseDefault keeps the TLS engine's normal behavior.
	CloseDefault CloseAction = iota
	// CloseFIN closes the transport after the fatal alert.
	CloseFIN
	// CloseRST requests an abortive close on TCP transports.
	CloseRST
	// CloseNotify sends a close_notify after the fatal alert, then closes.
	CloseNotify
)

// ClosePolicy selects a close action, preferring ByError over ByAlert.
type ClosePolicy struct {
	ByError map[ErrorKind]CloseAction
	ByAlert map[uint8]CloseAction
}

type RecordSizingPolicy struct {
	// InitialPayload, Step and MaxPayload are plaintext byte counts.
	// A zero InitialPayload keeps the engine's default sizing.
	InitialPayload int
	Step           int
	MaxPayload     int
	// RecordsPerStep is the number of records sent at each size. Zero means one.
	RecordsPerStep int
	// BoostAfterBytes jumps to MaxPayload after this much application data.
	// Zero means increase only by record count.
	BoostAfterBytes int64

	// FinalFlight controls whether the handshake's final records share one
	// transport write. It does not combine TLS records or encryption levels.
	FinalFlight FlightMode
}

type FlightMode uint8

const (
	FlightDefault FlightMode = iota
	FlightSeparate
	FlightCoalesced
)

// ExtensionOrderPolicy specifies extension IDs in nominal wire order.
// With Shuffle, ordinary extensions are permuted once per handshake.
// GREASE boundary slots are set separately and pre_shared_key is always last.
type ExtensionOrderPolicy struct {
	Order   []uint16
	Shuffle bool
}

type TicketPolicy struct {
	Count    int
	Lifetime time.Duration
}
