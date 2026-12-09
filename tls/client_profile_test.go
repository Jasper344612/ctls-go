package tls

import (
	"bytes"
	"crypto/sha256"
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
	data, err := os.ReadFile(filepath.Join(baselineDir, capture, filename+".profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	var baseline chromeBaseline
	if err := json.Unmarshal(data, &baseline); err != nil {
		t.Fatal(err)
	}
	return baseline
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
			len(enc) != 32 || len(payload) != len(ech)-42 || !echLengths[len(ech)] {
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
	if len(orders) < 2 || len(seenLengths) != len(echLengths) {
		t.Fatalf("shuffle covered %d orders, ECH covered %v, want %v", len(orders), seenLengths, echLengths)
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
	extHash := sha256.Sum256([]byte(hexList(extensions) + "_" + hexList(uint16s(h.supportedSignatureAlgorithms))))
	return fmt.Sprintf("%s_%x_%x", prefix, cipherHash[:6], extHash[:6])
}
