package tls

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"ctls/profile"
	"ctls/profile/chrome"

	"golang.org/x/crypto/cryptobyte"
)

const chrome158ColdJA4 = "t13d1517h2_8daaf6152771_cb7bf5808d99"

func TestChrome158ClientHello(t *testing.T) {
	p, ok := profile.Get(chrome.V158ID)
	if !ok {
		t.Fatal("missing chrome/158 profile")
	}
	for sample := 1; sample <= 3; sample++ {
		t.Run(fmt.Sprint(sample), func(t *testing.T) {
			path := fmt.Sprintf("../baselines/2026-12-09/samples/chrome-client-%d", sample)
			var capture chromeBaseline
			readCaptureJSON(t, path+".profile.json", &capture)
			want := capture.TLS.C2S.Handshakes[0].Hello

			c := Client(nil, &Config{
				ServerName: testServerName, ClientProfile: p.Client,
				Rand: rand.NewChaCha8([32]byte{byte(sample)}),
			})
			hello, _, _, err := c.makeClientHello()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := hello.marshal()
			if err != nil {
				t.Fatal(err)
			}
			parsed := parseClientHello(t, raw)
			if got := clientJA4(parsed); got != chrome158ColdJA4 || got != capture.TLS.JA4 {
				t.Fatalf("cold JA4 = %s, want %s (capture %s)", got, chrome158ColdJA4, capture.TLS.JA4)
			}
			if !slices.Equal(withoutGREASE(parsed.cipherSuites), withoutGREASE(want.CipherSuites)) ||
				!slices.Equal(withoutGREASE(parsed.supportedCurves), withoutGREASE(want.SupportedGroups)) ||
				!slices.Equal(withoutGREASE(parsed.supportedVersions), withoutGREASE(want.SupportedVersions)) ||
				!slices.Equal(parsed.alpnProtocols, want.ALPN) {
				t.Fatal("cipher suites, supported groups, TLS versions or ALPN differ from capture")
			}
			signatures := uint16s(parsed.supportedSignatureAlgorithms)
			if len(signatures) != 12 || !isGREASE(signatures[0]) ||
				!slices.Equal(signatures[1:], withoutGREASE(want.SignatureSchemes)) ||
				!slices.Equal(signatures[1:4], []uint16{0x0904, 0x0905, 0x0906}) {
				t.Fatalf("signature schemes = %04x, want GREASE and the captured list", signatures)
			}

			extensions, order := helloExtensions(t, raw)
			first, last := order[0], order[len(order)-1]
			if len(order) != len(want.Extensions) || !isGREASE(first) || !isGREASE(last) || first == last ||
				len(extensions[first]) != 0 || !bytes.Equal(extensions[last], []byte{0}) {
				t.Fatalf("wrong extension count or boundary GREASE: %x", order)
			}
			for _, ext := range want.Extensions {
				if isGREASE(ext.ID) {
					continue
				}
				body, ok := extensions[ext.ID]
				if !ok || (ext.ID != extensionEncryptedClientHello && len(body) != int(ext.Length)) {
					t.Fatalf("extension %04x: present=%v length=%d, want length %d", ext.ID, ok, len(body), ext.Length)
				}
			}

			if len(parsed.keyShares) != 3 || len(want.KeyShares) != 3 ||
				!isGREASE(parsed.cipherSuites[0]) || !isGREASE(parsed.supportedVersions[0]) ||
				!isGREASE(uint16(parsed.supportedCurves[0])) || parsed.keyShares[0].group != parsed.supportedCurves[0] ||
				!bytes.Equal(parsed.keyShares[0].data, []byte{0}) {
				t.Fatal("wrong GREASE slots in cipher suites, versions, groups or key shares")
			}
			hybrid, classic := parsed.keyShares[1], parsed.keyShares[2]
			if hybrid.group != X25519MLKEM768 || classic.group != X25519 ||
				len(hybrid.data) != want.KeyShares[1].Length || len(classic.data) != want.KeyShares[2].Length ||
				bytes.HasSuffix(hybrid.data, classic.data) {
				t.Fatal("wanted independent X25519MLKEM768 and X25519 key shares")
			}
			typ, suite, _, enc, payload, err := parseECHExt(extensions[extensionEncryptedClientHello])
			if err != nil || typ != outerECHExt || suite.KDFID != 1 || suite.AEADID != 1 || len(enc) != 32 ||
				!slices.Contains([]int{144, 176, 208, 240}, len(payload)) {
				t.Fatalf("unexpected ECH GREASE shape: KDF=%d AEAD=%d enc=%d payload=%d err=%v",
					suite.KDFID, suite.AEADID, len(enc), len(payload), err)
			}
			if !bytes.Equal(extensions[profile.ExtensionALPS], []byte{0, 3, 2, 'h', '2'}) ||
				!bytes.Equal(extensions[profile.ExtensionCompressCertificate], []byte{2, 0, 2}) ||
				!bytes.Equal(extensions[extensionPSKModes], []byte{1, 1}) {
				t.Fatal("ALPS, Brotli or PSK mode payload differs from the pinned ClientHello")
			}
			assertChrome158TrustAnchors(t, path, extensions[0xca34])
		})
	}
}

func assertChrome158TrustAnchors(t *testing.T, path string, payload []byte) {
	t.Helper()
	var trace struct {
		Events []struct {
			Direction string
			Data      []byte
		}
	}
	readCaptureJSON(t, path+".trace.json", &trace)
	var wire bytes.Buffer
	for _, event := range trace.Events {
		if event.Direction == "c2s" {
			wire.Write(event.Data)
		}
	}
	record, err := readWireRecord(&wire)
	if err != nil {
		t.Fatal(err)
	}
	extensions, _ := helloExtensions(t, record[recordHeaderLen:])
	if !bytes.Equal(payload, extensions[0xca34]) {
		t.Fatalf("Trust Anchor IDs extension differs from captured bytes: %x", payload)
	}

	body := cryptobyte.String(payload)
	var list cryptobyte.String
	if len(body) != 186 || !body.ReadUint16LengthPrefixed(&list) || !body.Empty() {
		t.Fatalf("invalid Trust Anchor IDs vector: %x", payload)
	}
	count := 0
	for !list.Empty() {
		var id cryptobyte.String
		if !list.ReadUint8LengthPrefixed(&id) || len(id) == 0 || len(id) > 32 {
			t.Fatalf("invalid Trust Anchor ID at index %d", count)
		}
		count++
	}
	if count != 28 {
		t.Fatalf("Trust Anchor IDs = %d, want 28", count)
	}
}

func TestChrome158ClientHelloPadding(t *testing.T) {
	wire := &clientHelloProfileWire{
		padding: true, disableLegacyPadding: chrome.V158().ExtensionOrder.DisableLegacyPadding,
	}
	for _, tc := range []struct {
		encoded, want []byte
	}{
		{[]byte{0, 18, 0, 1, 0}, []byte{0, 18, 0, 1, 0}},
		{[]byte{0, 18, 0, 0}, []byte{0, 18, 0, 0, 0, 21, 0, 1, 0}},
	} {
		got, err := wire.marshalExtensions(tc.encoded, nil, 256-len(tc.encoded), false)
		if err != nil || !bytes.Equal(got, tc.want) {
			t.Fatalf("padding of %x = %x, want %x, err %v", tc.encoded, got, tc.want, err)
		}
	}
}

func TestChrome158PSKResumption(t *testing.T) {
	p, ok := profile.Get(chrome.V158ID)
	if !ok {
		t.Fatal("missing chrome/158 profile")
	}
	for _, curve := range []CurveID{X25519MLKEM768, X25519} {
		t.Run(curve.String(), func(t *testing.T) {
			hello := testTLS13ResumeWithStandardServer(t, p.Client, curve)
			// Resumption adds pre_shared_key to the cold extension set.
			const wantJA4 = "t13d1518h2_8daaf6152771_e2d80978ab2e"
			if got := clientJA4(hello); got != wantJA4 {
				t.Fatalf("resumed JA4 = %s, want %s", got, wantJA4)
			}
			extensions, order := helloExtensions(t, hello.original)
			if !isGREASE(order[len(order)-2]) || !isGREASE(uint16(hello.supportedSignatureAlgorithms[0])) ||
				!bytes.Equal(extensions[0xca34], p.Client.RawExtensions[0].Data) {
				t.Fatal("resumed ClientHello lost the trailing GREASE, signature GREASE or Trust Anchor IDs")
			}
		})
	}
}
