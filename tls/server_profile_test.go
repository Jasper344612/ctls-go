package tls

import (
	"bytes"
	stdtls "crypto/tls"
	"encoding/binary"
	"io"
	"slices"
	"testing"

	"ctls/profile"
	"ctls/profile/nginx"

	"golang.org/x/crypto/cryptobyte"
)

func TestTLS12ServerHelloRecordSize(t *testing.T) {
	cert, roots := testCertificate(t)
	for _, test := range []struct {
		name    string
		profile *profile.TLSServerProfile
		size    int
		idSize  int
		formats []uint8
	}{
		{"default", nil, 63, 0, []uint8{0}},
		{"nginx", nginx.V130OpenSSL35(), 97, 32, []uint8{0, 1, 2}},
	} {
		t.Run(test.name, func(t *testing.T) {
			rawClient, rawServer := testWire(t, false)
			wire := &writeCapture{Conn: rawServer}
			server := Server(wire, &Config{Certificates: []Certificate{cert}, ServerProfile: test.profile})
			// Like tls12_valid_handshake, offer SNI and ECDHE with no ALPN or session cache.
			client := stdtls.Client(rawClient, &stdtls.Config{
				ServerName: testServerName, RootCAs: roots,
				MinVersion: stdtls.VersionTLS12, MaxVersion: stdtls.VersionTLS12,
				CipherSuites: []uint16{stdtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
			})
			done := make(chan error, 1)
			go func() { done <- server.Handshake() }()
			if err := client.Handshake(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			record := wireRecords(t, wire.takeWrites())[0]
			if size := len(record) - recordHeaderLen; size != test.size {
				t.Fatalf("ServerHello TLS record payload = %d, want %d", size, test.size)
			}
			var hello serverHelloMsg
			if !hello.unmarshal(record[recordHeaderLen:]) ||
				len(hello.sessionId) != test.idSize || !slices.Equal(hello.supportedPoints, test.formats) {
				t.Fatalf("ServerHello session ID length = %d, point formats = %v", len(hello.sessionId), hello.supportedPoints)
			}
		})
	}
}

func TestNginxTicketsWithoutPSKModes(t *testing.T) {
	cert, roots := testCertificate(t)
	separate := nginx.V130OpenSSL35()
	separate.Tickets.Coalesce = false
	for _, test := range []struct {
		name         string
		profile      *profile.TLSServerProfile
		disabled     bool
		tickets      int
		ticketWrites []int
	}{
		{"nginx", nginx.V130OpenSSL35(), false, 2, []int{2 * (recordHeaderLen + 266)}},
		{"nginx separate writes", separate, false, 2, []int{recordHeaderLen + 266, recordHeaderLen + 266}},
		{"nginx disabled", nginx.V130OpenSSL35(), true, 0, nil},
		{"default", nil, false, 0, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			rawClient, rawServer := testWire(t, false)
			wire := &writeCapture{Conn: rawServer}
			client := Client(rawClient, &Config{ServerName: testServerName, RootCAs: roots})
			server := Server(wire, &Config{
				Certificates: []Certificate{cert}, ServerProfile: test.profile, SessionTicketsDisabled: test.disabled,
			})
			done := make(chan error, 1)
			go func() {
				_, err := server.Write([]byte("ok"))
				done <- err
			}()
			if err := expectPayload(client, "ok"); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			var hello clientHelloMsg
			if !hello.unmarshal(client.HandshakeRaw().ClientHello) || len(hello.pskModes) != 0 {
				t.Fatal("test client must omit PSK modes")
			}
			if got := server.ticketsSent; got != uint64(test.tickets) {
				t.Fatalf("sent %d tickets, want %d", got, test.tickets)
			}
			if test.tickets > 0 {
				writes := wire.takeWrites()
				assertNginxTicketsOnWire(t, writes, server, test.tickets)
				// The last write is application data. Verify transport write
				// boundaries independently of the TLS record boundaries.
				end := len(writes) - 1
				if end < len(test.ticketWrites) {
					t.Fatal("missing ticket writes")
				}
				for i, want := range test.ticketWrites {
					if got := len(writes[end-len(test.ticketWrites)+i]); got != want {
						t.Fatalf("ticket write %d = %d bytes, want %d", i, got, want)
					}
				}
			}
		})
	}
}

func TestTLS13ResumedServerNameAck(t *testing.T) {
	cert, roots := testCertificate(t)
	withoutAck := nginx.V130OpenSSL35()
	withoutAck.AckServerNameOnResume = false
	for _, test := range []struct {
		name       string
		profile    *profile.TLSServerProfile
		serverName string
		wantSize   int
		wantIDs    []uint16
	}{
		{"nginx with SNI", nginx.V130OpenSSL35(), testServerName, 36, []uint16{extensionServerName, extensionALPN}},
		{"ack disabled", withoutAck, testServerName, 32, []uint16{extensionALPN}},
		{"no SNI offered", nginx.V130OpenSSL35(), "", 32, []uint16{extensionALPN}},
	} {
		t.Run(test.name, func(t *testing.T) {
			clientConfig := &stdtls.Config{
				MinVersion: stdtls.VersionTLS13, RootCAs: roots, ServerName: test.serverName,
				InsecureSkipVerify: test.serverName == "", // Exercise resumption without SNI.
				NextProtos:         []string{"h2"}, ClientSessionCache: stdtls.NewLRUClientSessionCache(1),
			}
			var keyLog bytes.Buffer
			serverConfig := &Config{
				Certificates: []Certificate{cert}, ServerProfile: test.profile, KeyLogWriter: &keyLog,
			}
			for round := range 2 {
				keyLog.Reset()
				rawClient, rawServer := testWire(t, false)
				wire := &writeCapture{Conn: rawServer}
				client := stdtls.Client(rawClient, clientConfig)
				server := Server(wire, serverConfig)
				done := make(chan error, 1)
				go func() {
					_, err := server.Write([]byte("ok"))
					done <- err
				}()
				if err := expectPayload(client, "ok"); err != nil {
					t.Fatal(err)
				}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				if client.ConnectionState().DidResume != (round == 1) || server.ConnectionState().DidResume != (round == 1) {
					t.Fatalf("unexpected resumption state on round %d", round)
				}
				if round == 0 {
					continue
				}
				record := wireRecords(t, wire.takeWrites())[2]
				if got := len(record) - recordHeaderLen; got != test.wantSize {
					t.Fatalf("resumed EncryptedExtensions payload = %d bytes, want %d", got, test.wantSize)
				}
				in := serverHandshakeRecordReader(t, keyLog.String(), server.cipherSuite)
				body, typ, err := in.decrypt(record)
				if err != nil || typ != recordTypeHandshake || len(body) < 4 || body[0] != typeEncryptedExtensions {
					t.Fatalf("record is not EncryptedExtensions: type %d, body %x, error %v", typ, body, err)
				}
				if got := encryptedExtensionIDs(t, body); !slices.Equal(got, test.wantIDs) {
					t.Fatalf("resumed EncryptedExtensions IDs = %v, want %v", got, test.wantIDs)
				}
			}
		})
	}
}

func assertNginxTicketsOnWire(t *testing.T, writes [][]byte, server *Conn, count int) {
	t.Helper()
	records := wireRecords(t, writes)
	if len(records) < count+1 {
		t.Fatal("missing ticket records")
	}
	// The server writes its post-handshake tickets immediately before the
	// test application payload, under the initial application traffic key.
	suite := cipherSuiteTLS13ByID(server.cipherSuite)
	in := halfConn{version: VersionTLS13}
	in.setTrafficSecret(suite, QUICEncryptionLevelApplication, server.out.trafficSecret)
	for i, record := range records[len(records)-count-1 : len(records)-1] {
		if size := len(record) - recordHeaderLen; size != 266 {
			t.Fatalf("ticket %d TLS record payload = %d, want 266", i, size)
		}
		body, typ, err := in.decrypt(record)
		if err != nil || typ != recordTypeHandshake || len(body) != 4+245 || body[0] != typeNewSessionTicket {
			t.Fatalf("ticket %d: type %d, handshake length %d, error %v", i, typ, len(body), err)
		}
		var ticket newSessionTicketMsgTLS13
		if !ticket.unmarshal(body) || len(ticket.label) != 224 ||
			!bytes.Equal(ticket.nonce, binary.BigEndian.AppendUint64(nil, uint64(i))) {
			t.Fatalf("ticket %d: identity length %d, nonce %x", i, len(ticket.label), ticket.nonce)
		}
		state, err := server.config.DecryptTicket(ticket.label, server.ConnectionState())
		if err != nil || state == nil {
			t.Fatalf("DecryptTicket failed for ticket %d: %v", i, err)
		}
		want := expandLabel(suite.hash.New, server.resumptionSecret, "resumption", ticket.nonce, suite.hash.Size())
		if !bytes.Equal(state.secret, want) {
			t.Fatalf("ticket %d decrypted to the wrong PSK", i)
		}
	}
}

func TestEncryptedExtensionsProfileOrder(t *testing.T) {
	msg := encryptedExtensionsMsg{
		extensionOrder: nginx.V130OpenSSL35().EncryptedExtensionOrder,
		serverNameAck:  true, alpnProtocol: "h2", earlyData: true,
		quicTransportParameters: []byte{}, echRetryConfigs: []byte{1},
	}
	raw, err := msg.marshal()
	if err != nil {
		t.Fatal(err)
	}
	want := []uint16{extensionServerName, extensionALPN, extensionQUICTransportParameters, extensionEarlyData, extensionEncryptedClientHello}
	if got := encryptedExtensionIDs(t, raw); !slices.Equal(got, want) {
		t.Fatalf("EncryptedExtensions order = %v, want %v", got, want)
	}
	var decoded encryptedExtensionsMsg
	if !decoded.unmarshal(raw) || !decoded.serverNameAck || decoded.alpnProtocol != "h2" ||
		!decoded.earlyData || decoded.quicTransportParameters == nil || !bytes.Equal(decoded.echRetryConfigs, []byte{1}) {
		t.Fatalf("EncryptedExtensions did not round-trip: %+v", decoded)
	}
}

func encryptedExtensionIDs(t *testing.T, raw []byte) []uint16 {
	t.Helper()
	s := cryptobyte.String(raw)
	var exts cryptobyte.String
	if !s.Skip(4) || !s.ReadUint16LengthPrefixed(&exts) || !s.Empty() {
		t.Fatal("invalid EncryptedExtensions framing")
	}
	var ids []uint16
	for !exts.Empty() {
		var id uint16
		var body cryptobyte.String
		if !exts.ReadUint16(&id) || !exts.ReadUint16LengthPrefixed(&body) {
			t.Fatal("invalid extension framing")
		}
		ids = append(ids, id)
	}
	return ids
}

func TestM3NginxBadCiphertextClosesWithoutNotify(t *testing.T) {
	cert, roots := testCertificate(t)
	rawClient, rawServer := testWire(t, true)
	wire := &corruptWrite{Conn: rawClient}
	client := Client(wire, &Config{ServerName: testServerName, RootCAs: roots})
	server := Server(rawServer, &Config{
		Certificates: []Certificate{cert}, ServerProfile: nginx.V130OpenSSL35(), SessionTicketsDisabled: true,
	})
	handshakePair(t, client, server)
	serverErr := make(chan error, 1)
	go func() {
		_, err := server.Read(make([]byte, 1))
		_ = server.Close()
		serverErr <- err
	}()
	wire.armed.Store(true)
	if _, err := client.Write([]byte("corrupt this record")); err != nil {
		t.Fatal(err)
	}
	assertEncryptedServerAlert(t, client, alertLevelError, alertBadRecordMAC)
	expectEOF(t, rawClient)
	expectAlert(t, <-serverErr, alertBadRecordMAC)
}

func TestM3NginxTLS12RenegotiationWarning(t *testing.T) {
	cert, roots := testCertificate(t)
	rawClient, rawServer := testWire(t, true)
	client := Client(rawClient, &Config{
		ServerName: testServerName, RootCAs: roots, MaxVersion: VersionTLS12,
	})
	server := Server(rawServer, &Config{
		Certificates: []Certificate{cert}, ServerProfile: nginx.V130OpenSSL35(), SessionTicketsDisabled: true,
	})
	handshakePair(t, client, server)
	if client.ConnectionState().Version != VersionTLS12 {
		t.Fatal("client did not negotiate TLS 1.2")
	}
	done := make(chan error, 1)
	go func() {
		payload := make([]byte, 2)
		if _, err := io.ReadFull(server, payload); err != nil {
			done <- err
			return
		}
		_, err := server.Write(payload)
		done <- err
	}()

	// Send an encrypted TLS 1.2 ClientHello in the existing connection.
	client.out.Lock()
	_, err := client.writeRecordLocked(recordTypeHandshake, client.HandshakeRaw().ClientHello)
	client.out.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	assertEncryptedServerAlert(t, client, alertLevelWarning, alertNoRenegotiation)
	if _, err := client.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if err := expectPayload(client, "ok"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestM3NginxTLS12NoSharedCipherOrGroup(t *testing.T) {
	cert, roots := testCertificate(t)
	for _, test := range []struct {
		name   string
		group  CurveID
		cipher uint16
	}{
		{"no shared curve", X25519, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		{"no shared cipher", CurveP256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	} {
		t.Run(test.name, func(t *testing.T) {
			rawClient, rawServer := testWire(t, true)
			p := nginx.V130OpenSSL35()
			p.SupportedGroups = []uint16{uint16(CurveP256)}
			p.PreferredTLS12Ciphers = []uint16{TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
			server := Server(rawServer, &Config{Certificates: []Certificate{cert}, ServerProfile: p})
			client := Client(rawClient, &Config{
				ServerName: testServerName, RootCAs: roots, MaxVersion: VersionTLS12,
				CurvePreferences: []CurveID{test.group}, CipherSuites: []uint16{test.cipher},
			})
			done := make(chan error, 1)
			go func() { done <- server.Handshake() }()
			expectAlert(t, client.Handshake(), alertHandshakeFailure)
			if err := <-done; err == nil {
				t.Fatal("server accepted an incompatible TLS 1.2 ClientHello")
			}
			expectEOF(t, rawClient)
		})
	}
}

func assertEncryptedServerAlert(t *testing.T, client *Conn, level uint8, code alert) {
	t.Helper()
	record, err := readWireRecord(client.NetConn())
	if err != nil {
		t.Fatal(err)
	}
	body, typ, err := client.in.decrypt(record)
	if err != nil || typ != recordTypeAlert || !bytes.Equal(body, []byte{level, byte(code)}) {
		t.Fatalf("expected alert [%d %d], got type %d payload %x err=%v", level, code, typ, body, err)
	}
}
