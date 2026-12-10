package chrome

import (
	"encoding/binary"

	"ctls/profile"
)

const V158ID = "chrome/158"

const extensionTrustAnchors = 0xca34 // BoringSSL TLSEXT_TYPE_trust_anchors.

// V158 returns a fresh profile for Google Chrome 158.0.8127.108.
func V158() *profile.TLSClientProfile {
	p := V133()
	// Chromium ssl_client_socket_impl.cc:Init prepends ML-DSA-44/65/87
	// to kVerifyPrefs. BoringSSL extensions.cc:ext_sigalgs_add_clienthello
	// puts a GREASE signature scheme before that list.
	p.SignatureSchemes = append([]uint16{0x0904, 0x0905, 0x0906}, p.SignatureSchemes...)
	p.GREASE.SignatureScheme = true

	// BoringSSL extensions.cc:ssl_setup_key_shares generates a fresh key for
	// each group, including the standalone X25519 share.
	p.IndependentKeyShares = true
	// BoringSSL extensions.cc:ssl_add_clienthello_tlsext retains the
	// empty-final-extension workaround and drops the 256–511 byte padding rule.
	p.ExtensionOrder.DisableLegacyPadding = true

	// Chromium ssl_client_socket_impl.cc:Init sets the configured Trust
	// Anchor IDs. BoringSSL extensions.cc:ext_trust_anchors_add_clienthello
	// wraps the IDs in a uint16-length-prefixed vector.
	p.RawExtensions = []profile.RawExtension{{Type: extensionTrustAnchors, Data: trustAnchorPayload()}}
	// BoringSSL extensions.cc:kExtensions provides the order before shuffling.
	p.ExtensionOrder.Order = []uint16{0, 65037, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 17613, extensionTrustAnchors}
	return p
}

func trustAnchorPayload() []byte {
	// ssl_config.h:SSLConfig::trust_anchor_ids stores uint8-length-prefixed
	// relative OIDs. All three pinned captures supply these 28 IDs in order.
	groups := [...]struct {
		prefix   string
		suffixes []byte
	}{
		{"\x82\xdf\x13\x02", []byte{1, 6, 13, 14, 15, 18, 19, 20}},
		{"\x83\x9a\x64\x8c\x9b\x2d\x01", []byte{7, 8, 9, 10, 11, 12, 13, 18, 19}},
		{"\xd6\x79\x09", []byte{1, 4, 5, 6, 7, 8, 10, 11, 12, 13, 15}},
	}
	payload := make([]byte, 2)
	for _, group := range groups {
		for _, suffix := range group.suffixes {
			payload = append(payload, byte(len(group.prefix)+1))
			payload = append(payload, group.prefix...)
			payload = append(payload, suffix)
		}
	}
	binary.BigEndian.PutUint16(payload, uint16(len(payload)-2))
	return payload
}

// H2V158 returns a fresh HTTP/2 profile for the pinned Chrome navigation.
func H2V158() *profile.H2ClientProfile {
	p := H2V133()
	// http_network_session.h:HttpNetworkSessionParams defaults the switch
	// off. spdy_session.cc:SendInitialData still supports the opt-in.
	p.GREASESetting.Enabled = false
	// spdy_session.cc:OnRstStream treats these resets as completion after
	// the peer closes its side of the stream.
	p.Errors.PreserveCompletedResponseOnReset = true
	// spdy_http_utils.cc:CreateSpdyHeadersFromHttpRequest preserves the input
	// order and appends priority. Values and order come from the three captures.
	p.DefaultHeaders = []profile.H2Header{
		{Name: "sec-ch-ua", Value: `"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"`},
		{Name: "sec-ch-ua-mobile", Value: "?0"},
		{Name: "sec-ch-ua-platform", Value: `"macOS"`},
		{Name: "upgrade-insecure-requests", Value: "1"},
		{Name: "user-agent", Value: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/158.0.0.0 Safari/537.36"},
		{Name: "accept", Value: "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"},
		{Name: "sec-fetch-site", Value: "none"},
		{Name: "sec-fetch-mode", Value: "navigate"},
		{Name: "sec-fetch-user", Value: "?1"},
		{Name: "sec-fetch-dest", Value: "document"},
		{Name: "accept-encoding", Value: "gzip, deflate, br, zstd"},
		{Name: "accept-language", Value: "zh-CN,zh;q=0.9"},
		{Name: "priority", Value: "u=0, i"},
	}
	return p
}

func init() {
	h2 := H2V158()
	if err := profile.Register(profile.Profile{ID: V158ID, Client: V158(), H2Client: h2, HTTP1Client: http1Profile(h2)}); err != nil {
		panic(err)
	}
}
