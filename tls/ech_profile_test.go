package tls

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	stdtls "crypto/tls"
	"net"
	"slices"
	"testing"

	"ctls/profile"
	"ctls/profile/chrome"

	"golang.org/x/crypto/cryptobyte"
)

const (
	profileECHPublicName = "public.example"
	profileECHConfigID   = 123
	profileECHMaxNameLen = 32
)

func testProfileECHConfig(t *testing.T) (EncryptedClientHelloKey, []byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var config cryptobyte.Builder
	config.AddUint16(extensionEncryptedClientHello)
	config.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(profileECHConfigID)
		b.AddUint16(0x0020) // DHKEM(X25519, HKDF-SHA256)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(key.PublicKey().Bytes()) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(0x0001) // HKDF-SHA256
			b.AddUint16(0x0001) // AES-128-GCM
		})
		b.AddUint8(profileECHMaxNameLen)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(profileECHPublicName)) })
		b.AddUint16(0) // extensions
	})
	rawConfig := config.BytesOrPanic()
	var list cryptobyte.Builder
	list.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(rawConfig) })
	return EncryptedClientHelloKey{Config: rawConfig, PrivateKey: key.Bytes()}, list.BytesOrPanic()
}

func TestClientProfileECH(t *testing.T) {
	key, configList := testProfileECHConfig(t)
	cert, roots := testCertificate(t)
	for _, browser := range []struct {
		name    string
		profile *profile.TLSClientProfile
	}{
		{chrome.V133ID, chrome.V133()},
		{chrome.V158ID, chrome.V158()},
	} {
		for _, server := range []string{"ctls", "crypto/tls"} {
			for _, tc := range []struct {
				name  string
				group CurveID
			}{
				{"direct", X25519MLKEM768},
				{"retry", CurveP256},
			} {
				t.Run(browser.name+"/"+server+"/"+tc.name, func(t *testing.T) {
					clientConfig := &Config{
						ServerName: testServerName, RootCAs: roots, ClientProfile: browser.profile,
						EncryptedClientHelloConfigList: configList, ClientSessionCache: NewLRUClientSessionCache(1),
					}
					serve := profileECHServer(server, cert, key, tc.group)
					wantRetry := tc.group == CurveP256
					for _, round := range []struct {
						name   string
						resume bool
					}{{"full", false}, {"resumed", true}} {
						if !t.Run(round.name, func(t *testing.T) {
							state, serverState := runProfileECHHandshake(t, clientConfig, serve)
							if !state.ECHAccepted || !serverState.ECHAccepted ||
								state.DidResume != round.resume || serverState.DidResume != round.resume ||
								state.HelloRetryRequest != wantRetry || state.Version != VersionTLS13 ||
								state.NegotiatedProtocol != "h2" || serverState.ServerName != testServerName {
								t.Fatalf("unexpected handshake: client ECH=%v, server ECH=%v, client resumed=%v, server resumed=%v, retry=%v, version=%x, ALPN=%q, server name=%q",
									state.ECHAccepted, serverState.ECHAccepted, state.DidResume, serverState.DidResume,
									state.HelloRetryRequest, state.Version, state.NegotiatedProtocol, serverState.ServerName)
							}
							recipient := checkProfileECHCompression(t, key, nil, browser.profile, state.HandshakeRaw.ClientHello, round.resume)
							if wantRetry {
								checkProfileECHCompression(t, key, recipient, browser.profile, state.HandshakeRaw.ClientHelloRetry, round.resume)
							}
						}) {
							break
						}
					}
				})
			}
		}
	}
}

func profileECHServer(implementation string, cert Certificate, key EncryptedClientHelloKey, group CurveID) func(net.Conn) (ConnectionState, error) {
	if implementation == "ctls" {
		cfg := &Config{
			Certificates: []Certificate{cert}, NextProtos: []string{"h2"}, CurvePreferences: []CurveID{group},
		}
		if len(key.Config) > 0 {
			cfg.EncryptedClientHelloKeys = []EncryptedClientHelloKey{key}
		}
		return func(wire net.Conn) (ConnectionState, error) {
			server := Server(wire, cfg)
			_, err := server.Write([]byte("ok"))
			return server.ConnectionState(), err
		}
	}
	cfg := &stdtls.Config{
		Certificates: []stdtls.Certificate{stdCertificate(cert)}, NextProtos: []string{"h2"},
		CurvePreferences: []stdtls.CurveID{stdtls.CurveID(group)},
		EncryptedClientHelloKeys: []stdtls.EncryptedClientHelloKey{
			{Config: key.Config, PrivateKey: key.PrivateKey},
		},
	}
	return func(wire net.Conn) (ConnectionState, error) {
		server := stdtls.Server(wire, cfg)
		_, err := server.Write([]byte("ok"))
		state := server.ConnectionState()
		return ConnectionState{ECHAccepted: state.ECHAccepted, DidResume: state.DidResume, ServerName: state.ServerName}, err
	}
}

func runProfileECHHandshake(t *testing.T, cfg *Config, serve func(net.Conn) (ConnectionState, error)) (ConnectionState, ConnectionState) {
	t.Helper()
	clientWire, serverWire := bufferedTestWire(t)
	client := Client(clientWire, cfg)
	type result struct {
		state ConnectionState
		err   error
	}
	done := make(chan result, 1)
	go func() {
		state, err := serve(serverWire)
		done <- result{state, err}
	}()
	if err := expectPayload(client, "ok"); err != nil {
		_ = clientWire.Close()
		_ = serverWire.Close()
		t.Fatalf("client: %v, server: %v", err, (<-done).err)
	}
	server := <-done
	if server.err != nil {
		t.Fatal(server.err)
	}
	return client.ConnectionState(), server.state
}

func checkProfileECHCompression(t *testing.T, key EncryptedClientHelloKey, recipient *hpke.Recipient, p *profile.TLSClientProfile, raw []byte, resumed bool) *hpke.Recipient {
	t.Helper()
	outer := parseClientHello(t, raw)
	exts, order := checkProfileECHOuter(t, p, outer)
	typ, suite, id, enc, payload, err := parseECHExt(exts[extensionEncryptedClientHello])
	if err != nil || typ != outerECHExt || suite.KDFID != 1 || suite.AEADID != 1 || id != profileECHConfigID {
		t.Fatalf("unexpected outer ECH extension: type=%d suite=%+v config ID=%d err=%v", typ, suite, id, err)
	}
	if outer.serverName != profileECHPublicName || len(outer.pskIdentities) != 0 {
		t.Fatalf("unexpected outer hello: name=%q PSK count=%d", outer.serverName, len(outer.pskIdentities))
	}
	if recipient == nil {
		if len(enc) != 32 {
			t.Fatalf("first ClientHello encapsulation length = %d, want 32", len(enc))
		}
		priv, err := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(key.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		recipient, err = hpke.NewRecipient(enc, priv, hpke.HKDFSHA256(), hpke.AES128GCM(), append([]byte("tls ech\x00"), key.Config...))
		if err != nil {
			t.Fatal(err)
		}
	} else if len(enc) != 0 {
		t.Fatalf("retry ClientHello encapsulation length = %d, want 0", len(enc))
	}
	encoded, err := decryptECHPayload(recipient, raw, payload)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := decodeInnerClientHello(outer, encoded)
	if err != nil {
		t.Fatal(err)
	}
	encodedOrder, refs := profileECHEncodedExtensions(t, encoded)
	var wantRefs []uint16
	for _, id := range order {
		switch id {
		case extensionServerName, extensionEncryptedClientHello, extensionSupportedPoints, extensionSessionTicket,
			extensionRenegotiationInfo, extensionExtendedMasterSecret, profile.ExtensionPadding:
			continue
		}
		wantRefs = append(wantRefs, id)
	}
	if !slices.Equal(refs, wantRefs) {
		t.Fatalf("ech_outer_extensions = %x, want %x in outer order", refs, wantRefs)
	}
	wantEncoded := []uint16{extensionServerName, extensionEncryptedClientHello}
	if slices.Index(order, extensionServerName) > slices.Index(order, extensionEncryptedClientHello) {
		wantEncoded[0], wantEncoded[1] = wantEncoded[1], wantEncoded[0]
	}
	wantEncoded = append(wantEncoded, extensionECHOuterExtensions)
	if resumed {
		wantEncoded = append(wantEncoded, extensionPreSharedKey)
	}
	if !slices.Equal(encodedOrder, wantEncoded) || inner.serverName != testServerName || (len(inner.pskIdentities) > 0) != resumed {
		t.Fatalf("unexpected inner hello: extensions=%x (want %x), name=%q, PSK count=%d", encodedOrder, wantEncoded, inner.serverName, len(inner.pskIdentities))
	}

	// The expanded transcript gives the uncompressed length after removing
	// the handshake header and session ID, then applying the same ECH padding.
	uncompressedLen := len(inner.original) - 4 - len(inner.sessionId)
	namePadding := profileECHMaxNameLen - len(inner.serverName)
	uncompressedPayloadLen := (uncompressedLen+namePadding+31)/32*32 + 16
	if len(payload) >= uncompressedPayloadLen {
		t.Fatalf("ECH payload length = %d, want smaller than uncompressed length %d", len(payload), uncompressedPayloadLen)
	}
	t.Logf("ECH payload = %d bytes compressed, %d bytes uncompressed", len(payload), uncompressedPayloadLen)
	return recipient
}

func profileECHEncodedExtensions(t *testing.T, encoded []byte) (order, refs []uint16) {
	t.Helper()
	// EncodedClientHelloInner has no handshake header and ends with padding.
	exts, err := extractRawExtensions(append(make([]byte, 4), encoded...))
	if err != nil {
		t.Fatal(err)
	}
	for _, ext := range exts {
		order = append(order, ext.extType)
		if ext.extType == extensionECHOuterExtensions {
			data := cryptobyte.String(ext.data)
			var list cryptobyte.String
			if !data.ReadUint8LengthPrefixed(&list) || !data.Empty() || list.Empty() {
				t.Fatal("malformed ech_outer_extensions")
			}
			for !list.Empty() {
				var id uint16
				if !list.ReadUint16(&id) {
					t.Fatal("malformed ech_outer_extensions reference")
				}
				refs = append(refs, id)
			}
		}
	}
	return order, refs
}

func checkProfileECHOuter(t *testing.T, p *profile.TLSClientProfile, outer *clientHelloMsg) (map[uint16][]byte, []uint16) {
	t.Helper()
	exts, order := helloExtensions(t, outer.original)
	if !isGREASE(order[0]) || !isGREASE(order[len(order)-1]) ||
		!slices.Equal(outer.alpnProtocols, p.ALPN) || len(exts[profile.ExtensionALPS]) == 0 ||
		len(exts[profile.ExtensionCompressCertificate]) == 0 {
		t.Fatalf("outer hello lost profile extensions: %x, ALPN %v", order, outer.alpnProtocols)
	}
	if _, ok := exts[extensionECHOuterExtensions]; ok {
		t.Fatal("outer hello contains ech_outer_extensions")
	}
	return exts, order
}

func TestClientProfileECHGREASE(t *testing.T) {
	cert, roots := testCertificate(t)
	for _, browser := range []struct {
		name    string
		profile *profile.TLSClientProfile
	}{
		{chrome.V133ID, chrome.V133()},
		{chrome.V158ID, chrome.V158()},
	} {
		t.Run(browser.name, func(t *testing.T) {
			cfg := &Config{ServerName: testServerName, RootCAs: roots, ClientProfile: browser.profile}
			serve := profileECHServer("ctls", cert, EncryptedClientHelloKey{}, X25519MLKEM768)
			state, serverState := runProfileECHHandshake(t, cfg, serve)
			if state.ECHAccepted || serverState.ECHAccepted || serverState.ServerName != testServerName {
				t.Fatalf("unexpected GREASE handshake: client ECH=%v, server ECH=%v, server name=%q",
					state.ECHAccepted, serverState.ECHAccepted, serverState.ServerName)
			}
			outer := parseClientHello(t, state.HandshakeRaw.ClientHello)
			exts, _ := checkProfileECHOuter(t, browser.profile, outer)
			typ, suite, _, enc, payload, err := parseECHExt(exts[extensionEncryptedClientHello])
			p := browser.profile.ECHGREASE
			if err != nil || typ != outerECHExt || suite.KDFID != p.KDF || suite.AEADID != p.AEAD ||
				len(enc) != p.EncapsulationSize || !slices.Contains(p.PayloadSizes, len(payload)) || outer.serverName != testServerName {
				t.Fatalf("unexpected ECH GREASE: type=%d suite=%+v enc=%d payload=%d name=%q err=%v",
					typ, suite, len(enc), len(payload), outer.serverName, err)
			}
		})
	}
}

func TestProfileECHInnerEncoding(t *testing.T) {
	inner := &clientHelloMsg{
		vers: VersionTLS12, random: make([]byte, 32), sessionId: make([]byte, 32),
		cipherSuites: []uint16{TLS_AES_128_GCM_SHA256}, compressionMethods: []uint8{0},
		serverName: testServerName, supportedVersions: []uint16{VersionTLS13}, alpnProtocols: []string{"h2"},
		encryptedClientHello: []byte{byte(innerECHExt)}, pskModes: []uint8{pskModeDHE},
		pskIdentities: []pskIdentity{{label: []byte("ticket")}}, pskBinders: [][]byte{make([]byte, 32)},
		profileWire: &clientHelloProfileWire{
			order: []uint16{extensionALPN, extensionSupportedVersions, extensionEncryptedClientHello, extensionServerName},
		},
	}
	outer := inner.clone()
	outer.encryptedClientHello = []byte{byte(outerECHExt)}
	outer.supportedVersions = []uint16{VersionTLS13, VersionTLS12}
	outer.pskIdentities, outer.pskBinders = nil, nil
	if err := prepareProfileECHInner(outer, inner); err != nil {
		t.Fatal(err)
	}
	encoded, err := encodeInnerClientHello(inner, profileECHMaxNameLen)
	if err != nil {
		t.Fatal(err)
	}
	encodedOrder, refs := profileECHEncodedExtensions(t, encoded)
	wantRefs := []uint16{extensionALPN, extensionPSKModes}
	wantOrder := []uint16{extensionSupportedVersions, extensionEncryptedClientHello, extensionServerName,
		extensionECHOuterExtensions, extensionPreSharedKey}
	if !slices.Equal(refs, wantRefs) || !slices.Equal(encodedOrder, wantOrder) {
		t.Fatalf("encoded extensions = %x, references = %x, want %x and %x", encodedOrder, refs, wantOrder, wantRefs)
	}
	outerRaw, err := outer.marshal()
	if err != nil {
		t.Fatal(err)
	}
	reconstructed, err := decodeInnerClientHello(parseClientHello(t, outerRaw), encoded)
	if err != nil {
		t.Fatal(err)
	}
	transcript, err := inner.marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(transcript, reconstructed.original) {
		t.Fatal("reconstructed ClientHelloInner differs from the client's transcript")
	}
}
