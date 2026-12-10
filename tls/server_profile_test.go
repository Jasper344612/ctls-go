package tls

import (
	"bytes"
	"io"
	"testing"

	"ctls/profile/nginx"
)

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
