package chrome

import "ctls/profile"

const V133ID = "chrome/133"

// V133 returns a fresh profile for Chrome for Testing 133.0.6943.141.
func V133() *profile.TLSClientProfile {
	p := common()
	p.Versions = []uint16{0x0304, 0x0303}
	// Chromium ssl_client_socket_impl.cc:Init sets the BoringSSL cipher
	// expression; ssl_cipher.cc:ssl_create_cipher_list supplies its ordering.
	p.CipherSuites = []uint16{
		0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
		0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
	}
	// Chromium ssl_client_socket_impl.cc:Init sets the PQ hybrid group and
	// verification preference list; BoringSSL extensions.cc encodes key_share.
	p.SupportedGroups = []uint16{4588, 29, 23, 24}
	p.KeyShareGroups = []uint16{4588, 29}
	p.SignatureSchemes = []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}
	p.ALPN = []string{"h2", "http/1.1"}
	p.GREASE = profile.GREASEPolicy{
		CipherSuite: true, SupportedGroup: true, SupportedVersion: true,
		KeyShare: true, LeadingExtension: true, TrailingExtension: true,
	}
	// BoringSSL encrypted_client_hello.cc:setup_ech_grease uses HKDF-SHA256
	// and chooses AES-128-GCM on the AES-hardware path (ChaCha20-Poly1305
	// otherwise); this profile records the pinned AES-hardware capture.
	p.ECHGREASE = profile.ECHGREASEPolicy{
		KDF: 1, AEAD: 1, EncapsulationSize: 32,
		// BoringSSL encrypted_client_hello.cc:setup_ech_grease selects
		// 32*{4,5,6,7} bytes plus the 16-byte AEAD tag.
		PayloadSizes: []int{144, 176, 208, 240},
	}
	// Chromium ssl_client_socket_impl.cc:Init enables ALPS with the new
	// codepoint; BoringSSL extensions.cc:ext_alps_add_clienthello encodes it.
	p.ALPS = profile.ALPSConfig{CodePoint: profile.ExtensionALPS, Protocols: []string{"h2"}}
	p.CompatibilityExtensions = []uint16{5, 11, 18, 23, 35, 65281}
	// BoringSSL extensions.cc:cert_compression_add_clienthello and
	// ext_psk_key_exchange_modes_add_clienthello emit Brotli (2) and DHE PSK (1).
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
