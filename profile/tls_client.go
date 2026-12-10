package profile

import (
	"maps"
	"slices"
)

const (
	ExtensionPadding             uint16 = 21
	ExtensionCompressCertificate uint16 = 27
	ExtensionALPS                uint16 = 17613
	CertificateCompressionBrotli uint16 = 2
)

// GREASEPolicy inserts GREASE values into the selected vectors. The two
// extension values are distinct. The leading extension is empty.
type GREASEPolicy struct {
	CipherSuite, SupportedGroup, SupportedVersion, KeyShare bool
	SignatureScheme                                         bool
	LeadingExtension, TrailingExtension                     bool
}

type ECHGREASEPolicy struct {
	KDF, AEAD         uint16
	EncapsulationSize int
	// PayloadSizes include the AEAD tag and exclude the extension framing.
	// Chromium 133's BoringSSL setup_ech_grease selects four equally likely
	// 32-byte buckets (128..224) and adds the AEAD overhead (16 bytes).
	PayloadSizes []int
}

type RawExtension struct {
	Type uint16
	Data []byte
}

type ALPSConfig struct {
	CodePoint uint16
	Protocols []string
}

// TLSClientProfile describes the ClientHello and client-side stream behavior.
// Nil version, cipher, group, signature and ALPN lists use the engine defaults.
type TLSClientProfile struct {
	Versions        []uint16
	CipherSuites    []uint16
	SupportedGroups []uint16
	KeyShareGroups  []uint16
	// IndependentKeyShares gives each configured group its own key, even
	// when a hybrid group and its classical component are both offered.
	IndependentKeyShares bool
	SignatureSchemes     []uint16
	ALPN                 []string
	GREASE               GREASEPolicy
	ECHGREASE            ECHGREASEPolicy
	ALPS                 ALPSConfig
	// CompatibilityExtensions enables the legacy and certificate-status
	// extensions. Nil uses the engine defaults.
	CompatibilityExtensions []uint16
	CertificateCompression  []uint16
	PSKModes                []uint8
	// RawExtensions adds caller-supplied extensions to the outer ClientHello.
	// Duplicate types with built-in or other raw extensions are rejected.
	RawExtensions []RawExtension

	Alerts         AlertPolicy
	Close          ClosePolicy
	RecordSizing   RecordSizingPolicy
	ExtensionOrder ExtensionOrderPolicy
	KeyUpdate      KeyUpdatePolicy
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
	c.RawExtensions = make([]RawExtension, len(p.RawExtensions))
	for i, ext := range p.RawExtensions {
		c.RawExtensions[i] = RawExtension{Type: ext.Type, Data: slices.Clone(ext.Data)}
	}
	c.Alerts = maps.Clone(p.Alerts)
	c.Close.ByError = maps.Clone(p.Close.ByError)
	c.Close.ByAlert = maps.Clone(p.Close.ByAlert)
	c.ExtensionOrder.Order = slices.Clone(p.ExtensionOrder.Order)
	return &c
}
