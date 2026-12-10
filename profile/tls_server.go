package profile

import (
	"maps"
	"slices"
)

type TLSServerProfile struct {
	Versions []uint16
	// CipherSuites, when set, overrides both per-version cipher lists.
	CipherSuites              []uint16
	SupportedGroups           []uint16
	SignatureSchemes          []uint16
	ALPN                      []string
	CertificateCompression    []uint16
	PSKModes                  []uint8
	Alerts                    AlertPolicy
	Close                     ClosePolicy
	RecordSizing              RecordSizingPolicy
	Tickets                   TicketPolicy
	RejectClientRenegotiation bool
	PlainHTTPFallback         bool
	PreferredTLS12Ciphers     []uint16
	PreferClientTLS12Ciphers  bool
	PreferClientTLS13Ciphers  bool
	TLS13CipherSuites         []uint16
	// EncryptedExtensionOrder lists extensions to emit first in EncryptedExtensions.
	EncryptedExtensionOrder []uint16
	// AckServerNameOnResume acknowledges an offered SNI in TLS 1.3 resumption.
	AckServerNameOnResume        bool
	PreVersionAlertRecordVersion uint16
	// TLS12SessionIDSize sets the random session ID length for full handshakes without a ticket.
	TLS12SessionIDSize int
	// TLS12PointFormats overrides the server's default EC point format list.
	TLS12PointFormats []uint8
}

func (p *TLSServerProfile) Clone() *TLSServerProfile {
	if p == nil {
		return nil
	}
	c := *p
	c.Versions = slices.Clone(p.Versions)
	c.CipherSuites = slices.Clone(p.CipherSuites)
	c.PreferredTLS12Ciphers = slices.Clone(p.PreferredTLS12Ciphers)
	c.TLS13CipherSuites = slices.Clone(p.TLS13CipherSuites)
	c.SupportedGroups = slices.Clone(p.SupportedGroups)
	c.SignatureSchemes = slices.Clone(p.SignatureSchemes)
	c.ALPN = slices.Clone(p.ALPN)
	c.CertificateCompression = slices.Clone(p.CertificateCompression)
	c.PSKModes = slices.Clone(p.PSKModes)
	c.EncryptedExtensionOrder = slices.Clone(p.EncryptedExtensionOrder)
	c.TLS12PointFormats = slices.Clone(p.TLS12PointFormats)
	c.Alerts = maps.Clone(p.Alerts)
	c.Close.ByError = maps.Clone(p.Close.ByError)
	c.Close.ByAlert = maps.Clone(p.Close.ByAlert)
	return &c
}
