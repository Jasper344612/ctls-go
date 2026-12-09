package profile

import (
	"maps"
	"slices"
)

const (
	ExtensionCompressCertificate uint16 = 27
	ExtensionALPS                uint16 = 17613
	CertificateCompressionBrotli uint16 = 2
)

// GREASEPolicy inserts GREASE values into the selected vectors. The two
// extension values are distinct. The leading extension is empty.
type GREASEPolicy struct {
	CipherSuite, SupportedGroup, SupportedVersion, KeyShare bool
	LeadingExtension, TrailingExtension                     bool
}

type ECHGREASEPolicy struct {
	KDF, AEAD         uint16
	EncapsulationSize int
	// PayloadSizes include the AEAD tag and exclude the extension framing.
	PayloadSizes []int
}

type ALPSConfig struct {
	CodePoint uint16
	Protocols []string
}

// TLSClientProfile describes the ClientHello and client-side stream behavior.
// Nil version, cipher, group, signature and ALPN lists use the engine defaults.
type TLSClientProfile struct {
	Versions         []uint16
	CipherSuites     []uint16
	SupportedGroups  []uint16
	KeyShareGroups   []uint16
	SignatureSchemes []uint16
	ALPN             []string
	GREASE           GREASEPolicy
	ECHGREASE        ECHGREASEPolicy
	ALPS             ALPSConfig
	// CompatibilityExtensions enables the legacy and certificate-status
	// extensions. Nil uses the engine defaults.
	CompatibilityExtensions []uint16
	CertificateCompression  []uint16
	PSKModes                []uint8

	Alerts         AlertPolicy
	Close          ClosePolicy
	RecordSizing   RecordSizingPolicy
	ExtensionOrder ExtensionOrderPolicy
}

func (p *TLSClientProfile) Clone() *TLSClientProfile {
	if p == nil {
		return nil
	}
	c := *p
	c.Versions = slices.Clone(p.Versions)
	c.CipherSuites = slices.Clone(p.CipherSuites)
	c.SupportedGroups = slices.Clone(p.SupportedGroups)
	c.KeyShareGroups = slices.Clone(p.KeyShareGroups)
	c.SignatureSchemes = slices.Clone(p.SignatureSchemes)
	c.ALPN = slices.Clone(p.ALPN)
	c.ECHGREASE.PayloadSizes = slices.Clone(p.ECHGREASE.PayloadSizes)
	c.ALPS.Protocols = slices.Clone(p.ALPS.Protocols)
	c.CompatibilityExtensions = slices.Clone(p.CompatibilityExtensions)
	c.CertificateCompression = slices.Clone(p.CertificateCompression)
	c.PSKModes = slices.Clone(p.PSKModes)
	c.Alerts = maps.Clone(p.Alerts)
	c.Close.ByError = maps.Clone(p.Close.ByError)
	c.Close.ByAlert = maps.Clone(p.Close.ByAlert)
	c.ExtensionOrder.Order = slices.Clone(p.ExtensionOrder.Order)
	return &c
}
