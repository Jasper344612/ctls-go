package tls

import (
	"bytes"
	"crypto/sha256"
	"ctls/profile"
	"ctls/profile/chrome"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/cryptobyte"
)

const baselineDir = "../baselines/2026-12-09/chromium-133-vs-utls-133/captures"

type chromeBaseline struct {
	TLS struct {
		JA4 string
		C2S struct {
			Handshakes []struct {
				Hello struct {
					CipherSuites      []uint16 `json:"cipher_suites"`
					SignatureSchemes  []uint16 `json:"signature_schemes"`
					SupportedGroups   []uint16 `json:"supported_groups"`
					SupportedVersions []uint16 `json:"supported_versions"`
					ALPN              []string
					Extensions        []struct{ ID, Length uint16 }
					KeyShares         []struct {
						Group  uint16
						Length int `json:"key_length"`
					} `json:"key_shares"`
				}
			}
		}
	}
}

func loadChromeBaseline(t *testing.T, capture, filename string) chromeBaseline {
	t.Helper()
	var baseline chromeBaseline
	readCaptureJSON(t, filepath.Join(baselineDir, capture, filename+".profile.json"), &baseline)
	return baseline
}

func readCaptureJSON(t *testing.T, path string, dest any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, dest); err != nil {
		t.Fatal(err)
	}
}

func TestChrome133ClientHello(t *testing.T) {
	base := loadChromeBaseline(t, "normal-chrome-1", "conn-001")
	want := base.TLS.C2S.Handshakes[0].Hello
	wantLengths := make(map[uint16]int)
	for _, ext := range want.Extensions {
		if !isGREASE(ext.ID) {
			wantLengths[ext.ID] = int(ext.Length)
		}
	}
	echLengths := make(map[int]bool)
	for round := 1; round <= 3; round++ {
		capture := loadChromeBaseline(t, fmt.Sprintf("normal-chrome-%d", round), "conn-001")
		for _, ext := range capture.TLS.C2S.Handshakes[0].Hello.Extensions {
			if ext.ID == extensionEncryptedClientHello {
				echLengths[int(ext.Length)] = true
			}
		}
	}

	// BoringSSL encrypted_client_hello.cc:setup_ech_grease has four
	// 32-byte buckets plus a 16-byte AEAD tag; captures cover only three.
	wantECHLengths := map[int]bool{186: true, 218: true, 250: true, 282: true}
	// Seed the shuffle reproducibly, while driving the production constructor.
	orders := make(map[string]bool)
	seenLengths := make(map[int]bool)
	for seed := 0; seed < 24; seed++ {
		conf := &Config{ServerName: "ctls.test", ClientProfile: chrome.V133(), Rand: repeatByteReader(seed)}
		c := Client(nil, conf)
		hello, _, _, err := c.makeClientHello()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := hello.marshal()
		if err != nil {
			t.Fatal(err)
		}
		parsed := parseClientHello(t, raw)
		extensions, order := helloExtensions(t, raw)
		if parsed.serverName != testServerName || !slices.Equal(withoutGREASE(parsed.cipherSuites), withoutGREASE(want.CipherSuites)) ||
			!slices.Equal(uint16s(parsed.supportedSignatureAlgorithms), want.SignatureSchemes) ||
			!slices.Equal(withoutGREASE(parsed.supportedCurves), withoutGREASE(want.SupportedGroups)) ||
			!slices.Equal(withoutGREASE(parsed.supportedVersions), withoutGREASE(want.SupportedVersions)) ||
			!slices.Equal(parsed.alpnProtocols, want.ALPN) {
			t.Fatalf("ClientHello fields differ from capture: suites %x, signatures %x, groups %v, versions %x, ALPN %v",
				parsed.cipherSuites, parsed.supportedSignatureAlgorithms, parsed.supportedCurves, parsed.supportedVersions, parsed.alpnProtocols)
		}
		if len(parsed.keyShares) != len(want.KeyShares) {
			t.Fatalf("unexpected key shares: %v", parsed.keyShares)
		}
		for i, share := range parsed.keyShares {
			groupMatches := uint16(share.group) == want.KeyShares[i].Group ||
				isGREASE(uint16(share.group)) && isGREASE(want.KeyShares[i].Group)
			if !groupMatches || len(share.data) != want.KeyShares[i].Length {
				t.Fatalf("share %d = %v/%d, want capture %v", i, share.group, len(share.data), want.KeyShares[i])
			}
		}
		first, last := order[0], order[len(order)-1]
		if len(order) != len(want.Extensions) || !isGREASE(first) || !isGREASE(last) || first == last ||
			len(extensions[first]) != 0 || !bytes.Equal(extensions[last], []byte{0}) ||
			!isGREASE(parsed.cipherSuites[0]) || !isGREASE(parsed.supportedVersions[0]) ||
			!isGREASE(uint16(parsed.supportedCurves[0])) || parsed.keyShares[0].group != parsed.supportedCurves[0] ||
			!bytes.Equal(parsed.keyShares[0].data, []byte{0}) {
			t.Fatalf("GREASE slots differ from capture: %x", order)
		}
		for id, length := range wantLengths {
			data, ok := extensions[id]
			if !ok {
				t.Fatalf("extension %d missing", id)
			}
			if id != extensionEncryptedClientHello && len(data) != length {
				t.Fatalf("extension %d length = %d, want %d", id, len(data), length)
			}
		}
		ech := extensions[extensionEncryptedClientHello]
		typ, suite, _, enc, payload, err := parseECHExt(ech)
		if err != nil || typ != outerECHExt || suite.KDFID != 1 || suite.AEADID != 1 ||
			len(enc) != 32 || len(payload) != len(ech)-42 || !wantECHLengths[len(ech)] {
			t.Fatalf("ECH GREASE shape differs from capture: length=%d KDF=%d AEAD=%d enc=%d payload=%d err=%v",
				len(ech), suite.KDFID, suite.AEADID, len(enc), len(payload), err)
		}
		if !bytes.Equal(extensions[17613], []byte{0, 3, 2, 'h', '2'}) ||
			!bytes.Equal(extensions[27], []byte{2, 0, 2}) || !slices.Equal(parsed.pskModes, []byte{1}) {
			t.Fatal("ALPS, certificate compression, or PSK modes differ from capture")
		}
		if got := clientJA4(parsed); got != base.TLS.JA4 {
			t.Fatalf("cold JA4 = %s, want %s", got, base.TLS.JA4)
		}
		orders[fmt.Sprint(withoutGREASE(order))] = true
		seenLengths[len(ech)] = true
	}
	if len(orders) < 2 || len(seenLengths) != len(wantECHLengths) {
		t.Fatalf("shuffle covered %d orders, ECH covered %v, want all four C++ buckets %v (captures saw %v)",
			len(orders), seenLengths, wantECHLengths, echLengths)
	}
	for length := range wantECHLengths {
		if !seenLengths[length] {
			t.Fatalf("ECH GREASE length %d was not generated", length)
		}
	}
}

func TestRawClientHelloExtension(t *testing.T) {
	p := chrome.V133()
	p.ECHGREASE = profile.ECHGREASEPolicy{}
	p.RawExtensions = []profile.RawExtension{{Type: 0xca34, Data: []byte{1, 2, 3}}}
	cloned := p.Clone()
	cloned.RawExtensions[0].Data[0] = 9
	if p.RawExtensions[0].Data[0] != 1 {
		t.Fatal("TLSClientProfile.Clone did not deep-copy raw extension data")
	}

	c := Client(nil, &Config{ServerName: testServerName, ClientProfile: p, Rand: repeatByteReader(7)})
	hello, _, _, err := c.makeClientHello()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hello.marshal()
	if err != nil {
		t.Fatal(err)
	}
	extensions, _ := helloExtensions(t, raw)
	if !bytes.Equal(extensions[0xca34], []byte{1, 2, 3}) {
		t.Fatalf("raw extension = %x, want 010203", extensions[0xca34])
	}
}

func TestBoringSSLExtensionPaddingBoundaries(t *testing.T) {
	var encoded cryptobyte.Builder
	encoded.AddUint16(0xca34)
	encoded.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
	input, err := encoded.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ length, want int }{
		{255, 255}, {256, 512}, {507, 512},
		// BoringSSL adds a one-byte minimum padding body when fewer than
		// five bytes remain, so the final record is 513..516 bytes.
		{508, 513}, {511, 516}, {512, 512},
	} {
		wire := &clientHelloProfileWire{padding: true}
		got, err := wire.marshalExtensions(input, nil, tc.length-len(input), false)
		if err != nil {
			t.Fatal(err)
		}
		if len(got)+tc.length-len(input) != tc.want {
			t.Fatalf("ClientHello length %d => %d, want %d", tc.length,
				len(got)+tc.length-len(input), tc.want)
		}
		var sawPadding bool
		for extensions := cryptobyte.String(got); !extensions.Empty(); {
			var id uint16
			var data []byte
			if !extensions.ReadUint16(&id) || !readUint16LengthPrefixed(&extensions, &data) {
				t.Fatal("invalid extension framing")
			}
			if id == 21 {
				sawPadding = true
				for _, b := range data {
					if b != 0 {
						t.Fatal("padding extension contains non-zero data")
					}
				}
			}
		}
		wantPadding := tc.length > 255 && tc.length < 512
		if sawPadding != wantPadding {
			t.Fatalf("length %d padding present=%v, want %v", tc.length, sawPadding, wantPadding)
		}
	}

	// BoringSSL extensions.cc:ssl_add_clienthello_tlsext suppresses this
	// compatibility padding after HelloRetryRequest.
	retryWire := &clientHelloProfileWire{padding: true, retry: true}
	retry, err := retryWire.marshalExtensions(input, nil, 256-len(input), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(retry) != len(input) {
		t.Fatalf("HRR ClientHello got %d extension bytes, want unchanged %d", len(retry), len(input))
	}
}

type repeatByteReader byte

func (r repeatByteReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}
	return len(p), nil
}

func parseClientHello(t *testing.T, raw []byte) *clientHelloMsg {
	t.Helper()
	var hello clientHelloMsg
	if !hello.unmarshal(raw) {
		t.Fatalf("could not parse ClientHello (%d bytes)", len(raw))
	}
	return &hello
}

func helloExtensions(t *testing.T, raw []byte) (map[uint16][]byte, []uint16) {
	t.Helper()
	data := cryptobyte.String(raw)
	var fields cryptobyte.String
	if !data.Skip(38) || !data.ReadUint8LengthPrefixed(&fields) ||
		!data.ReadUint16LengthPrefixed(&fields) || !data.ReadUint8LengthPrefixed(&fields) ||
		!data.ReadUint16LengthPrefixed(&fields) || !data.Empty() {
		t.Fatal("invalid ClientHello framing")
	}
	extensions := make(map[uint16][]byte)
	var order []uint16
	for !fields.Empty() {
		var id uint16
		var body []byte
		if !fields.ReadUint16(&id) || !readUint16LengthPrefixed(&fields, &body) {
			t.Fatal("invalid extension framing")
		}
		if _, ok := extensions[id]; ok {
			t.Fatalf("duplicate extension %d", id)
		}
		extensions[id] = body
		order = append(order, id)
	}
	return extensions, order
}

func isGREASE(id uint16) bool { return id>>8 == id&255 && id&15 == 10 }

func withoutGREASE[T ~uint16](values []T) []uint16 {
	return slices.DeleteFunc(uint16s(values), isGREASE)
}

func uint16s[T ~uint16](values []T) []uint16 {
	out := make([]uint16, len(values))
	for i, value := range values {
		out[i] = uint16(value)
	}
	return out
}

func clientJA4(h *clientHelloMsg) string {
	ciphers := withoutGREASE(h.cipherSuites)
	extensions := withoutGREASE(h.extensions)
	proto := h.alpnProtocols[0]
	prefix := fmt.Sprintf("t%02dd%02d%02d%c%c", 10+slices.Max(withoutGREASE(h.supportedVersions))-VersionTLS10,
		len(ciphers), len(extensions), proto[0], proto[len(proto)-1])
	slices.Sort(ciphers)
	slices.Sort(extensions)
	extensions = slices.DeleteFunc(extensions, func(id uint16) bool { return id == 0 || id == 16 })
	hexList := func(ids []uint16) string {
		codes := make([]string, len(ids))
		for i, id := range ids {
			codes[i] = fmt.Sprintf("%04x", id)
		}
		return strings.Join(codes, ",")
	}
	cipherHash := sha256.Sum256([]byte(hexList(ciphers)))
	extHash := sha256.Sum256([]byte(hexList(extensions) + "_" + hexList(withoutGREASE(h.supportedSignatureAlgorithms))))
	return fmt.Sprintf("%s_%x_%x", prefix, cipherHash[:6], extHash[:6])
}
