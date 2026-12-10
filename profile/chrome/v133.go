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

// H2V133 returns a fresh HTTP/2 profile for the pinned Chrome navigation.
func H2V133() *profile.H2ClientProfile {
	p := h2Common()
	// http_network_session.h:HttpNetworkSessionParams defaults the switch off;
	// the pinned browser enables it, as seen in each initial SETTINGS capture.
	p.GREASESetting.Enabled = true
	// spdy_http_utils.cc:CreateSpdyHeadersFromHttpRequest preserves input
	// order and appends the priority field. Values are from the pinned
	// macOS headless navigation capture (normal-chrome-1).
	p.DefaultHeaders = []profile.H2Header{
		{Name: "sec-ch-ua", Value: `"Chromium";v="133", "Not(A:Brand";v="99"`},
		{Name: "sec-ch-ua-mobile", Value: "?0"},
		{Name: "sec-ch-ua-platform", Value: `"macOS"`},
		{Name: "accept-language", Value: "zh-CN,zh;q=0.9"},
		{Name: "upgrade-insecure-requests", Value: "1"},
		{Name: "user-agent", Value: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/133.0.0.0 Safari/537.36"},
		{Name: "accept", Value: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"},
		{Name: "sec-fetch-site", Value: "none"},
		{Name: "sec-fetch-mode", Value: "navigate"},
		{Name: "sec-fetch-user", Value: "?1"},
		{Name: "sec-fetch-dest", Value: "document"},
		{Name: "accept-encoding", Value: "gzip, deflate, br, zstd"},
		{Name: "priority", Value: "u=0, i"},
	}
	// spdy_session.cc:CreateHeaders delegates compression to the framer.
	// The pinned capture encodes /baseline as a literal without indexing.
	p.LiteralHeaders = []string{":path"}
	return p
}

func init() {
	h2 := H2V133()
	if err := profile.Register(profile.Profile{ID: V133ID, Client: V133(), H2Client: h2, HTTP1Client: http1Profile(h2)}); err != nil {
		panic(err)
	}
}
