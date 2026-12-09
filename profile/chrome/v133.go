package chrome

import "ctls/profile"

const V133ID = "chrome/133"

// V133 returns a fresh profile for Chrome for Testing 133.0.6943.141.
func V133() *profile.TLSClientProfile {
	p := common()
	p.Versions = []uint16{0x0304, 0x0303}
	p.CipherSuites = []uint16{
		0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
		0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
	}
	p.SupportedGroups = []uint16{4588, 29, 23, 24}
	p.KeyShareGroups = []uint16{4588, 29}
	p.SignatureSchemes = []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}
	p.ALPN = []string{"h2", "http/1.1"}
	p.GREASE = profile.GREASEPolicy{
		CipherSuite: true, SupportedGroup: true, SupportedVersion: true,
		KeyShare: true, LeadingExtension: true, TrailingExtension: true,
	}
	p.ECHGREASE = profile.ECHGREASEPolicy{
		KDF: 1, AEAD: 1, EncapsulationSize: 32,
		// Observed extension lengths are 186, 218 and 250 bytes.
		PayloadSizes: []int{144, 176, 208},
	}
	p.ALPS = profile.ALPSConfig{CodePoint: profile.ExtensionALPS, Protocols: []string{"h2"}}
	p.CompatibilityExtensions = []uint16{5, 11, 18, 23, 35, 65281}
	p.CertificateCompression = []uint16{profile.CertificateCompressionBrotli}
	p.PSKModes = []uint8{1}
	p.ExtensionOrder.Order = []uint16{0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 17613, 65037}
	return p
}

func init() {
	if err := profile.Register(profile.Profile{ID: V133ID, Client: V133()}); err != nil {
		panic(err)
	}
}
