package tls

import (
	"bytes"
	stdtls "crypto/tls"
	"crypto/x509"
	"ctls/profile"
	"ctls/profile/chrome"
	"ctls/profile/nginx"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestChromeAlertPolicyMappings(t *testing.T) {
	cases := []struct {
		kind profile.ErrorKind
		want alert
	}{
		{profile.CertificateRejected, alertCertificateUnknown},
		{profile.MalformedServerHello, alertDecodeError},
		{profile.UnsolicitedALPN, alertIllegalParameter},
		{profile.DuplicateExtension, alertDecodeError},
		{profile.BadCiphertext, alertBadRecordMAC},
		{profile.UnsupportedVersion, alertProtocolVersion},
		{profile.UnsupportedGroup, alertIllegalParameter},
		{profile.UnsupportedSignature, alertIllegalParameter},
		{profile.InvalidExtension, alertUnsupportedExtension},
		{profile.InvalidHelloRetryRequest, alertIllegalParameter},
		{profile.RepeatedHelloRetryRequest, alertUnexpectedMessage},
		{profile.MissingExtension, alertMissingExtension},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprint(tc.kind), func(t *testing.T) {
			clientWire, peerWire := testWire(t, false)
			client := Client(clientWire, &Config{ClientProfile: chrome.V133()})
			done := make(chan error, 1)
			go func() { done <- client.sendProtocolAlert(tc.kind, alert(255)) }()
			assertPlainAlert(t, peerWire, tc.want)
			<-done
		})
	}
}

func TestGenericAlertPolicyOverride(t *testing.T) {
	clientWire, peerWire := testWire(t, false)
	p := chrome.V133()
	p.Alerts[profile.GenericAlertIllegalParameter] = uint8(alertHandshakeFailure)
	client := Client(clientWire, &Config{ClientProfile: p})
	done := make(chan error, 1)
	go func() { done <- client.sendAlert(alertIllegalParameter) }()
	assertPlainAlert(t, peerWire, alertHandshakeFailure)
	<-done
}

func TestCertificateRejectedAlert(t *testing.T) {
	cert, roots := testCertificate(t)
	for _, scenario := range []struct {
		name string
		edit func(*Config)
	}{
		{"UnknownCA", func(c *Config) { c.RootCAs = x509.NewCertPool() }},
		{"WrongSAN", func(c *Config) { c.ServerName = "incorrect.test" }},
		{"Expired", func(c *Config) { c.Time = func() time.Time { return time.Now().Add(25 * time.Hour) } }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			clientWire, serverWire := testWire(t, true)
			clientConfig := &Config{ServerName: testServerName, RootCAs: roots, ClientProfile: chrome.V133()}
			scenario.edit(clientConfig)
			client := Client(clientWire, clientConfig)
			server := Server(serverWire, &Config{Certificates: []Certificate{cert}, SessionTicketsDisabled: true})
			peerErr := make(chan error, 1)
			go func() { peerErr <- server.Handshake() }()
			var certErr *CertificateVerificationError
			if err := client.Handshake(); !errors.As(err, &certErr) {
				t.Fatalf("client error = %v, want CertificateVerificationError", err)
			}
			expectAlert(t, <-peerErr, alertCertificateUnknown)
			expectEOF(t, serverWire)
		})
	}
}

func TestTruncatedServerHelloAlert(t *testing.T) {
	for _, tc := range []struct {
		name            string
		handshake       []byte
		truncatedRecord bool
		closePeerWriter bool
	}{
		{"MalformedBody", []byte{typeServerHello, 0, 0, 1, 3}, false, false},
		{"TruncatedHandshake", []byte{typeServerHello, 0, 0, 40, 3}, false, true},
		{"TruncatedRecord", []byte{typeServerHello, 0, 0, 40, 3}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientWire, serverWire := testWire(t, true)
			client := Client(clientWire, &Config{ServerName: testServerName, ClientProfile: chrome.V133()})
			result := make(chan error, 1)
			go func() { result <- client.Handshake() }()
			if _, err := readWireRecord(serverWire); err != nil {
				t.Fatal(err)
			}
			n := len(tc.handshake)
			if tc.truncatedRecord {
				n += 40
			}
			rec := []byte{byte(recordTypeHandshake), 3, 3, byte(n >> 8), byte(n)}
			if _, err := serverWire.Write(append(rec, tc.handshake...)); err != nil {
				t.Fatal(err)
			}
			if tc.closePeerWriter {
				_ = serverWire.(*halfClosePipe).CloseWrite()
			}
			assertPlainAlert(t, serverWire, alertDecodeError)
			if err := <-result; err == nil {
				t.Fatal("invalid ServerHello accepted")
			}
			expectEOF(t, serverWire)
		})
	}
}

func TestUnsolicitedALPNAlert(t *testing.T) {
	clientWire, serverWire := testWire(t, false)
	client := Client(clientWire, &Config{ServerName: testServerName, ClientProfile: chrome.V133()})
	server := Server(serverWire, &Config{SessionTicketsDisabled: true})
	peerErr := make(chan error, 1)
	go func() {
		hello, ech, err := server.readClientHello(t.Context())
		if err != nil {
			peerErr <- err
			return
		}
		hs := serverHandshakeStateTLS13{c: server, ctx: t.Context(), clientHello: hello, echContext: ech}
		if err = hs.processClientHello(); err != nil {
			peerErr <- err
			return
		}
		server.clientProtocol = "not-offered"
		server.buffering = true
		if err := hs.sendServerParameters(); err != nil {
			peerErr <- err
			return
		}
		if _, err := server.flush(); err != nil {
			peerErr <- err
			return
		}
		peerErr <- server.readRecord()
	}()
	if err := client.Handshake(); err == nil {
		t.Fatal("client negotiated an unoffered ALPN")
	}
	expectAlert(t, <-peerErr, alertIllegalParameter)
	expectEOF(t, serverWire)
}

func TestDuplicateExtensionAlert(t *testing.T) {
	clientWire, serverWire := testWire(t, false)
	server := Server(serverWire, &Config{ServerProfile: nginx.V130OpenSSL35()})
	peerErr := make(chan error, 1)
	go func() { peerErr <- server.Handshake() }()
	// Write a minimal Hello containing two occurrences of the same extension.
	// Use the local serializer to preserve valid message lengths.
	msg := &clientHelloMsg{
		vers: VersionTLS12, random: make([]byte, 32), compressionMethods: []uint8{0},
		cipherSuites: []uint16{TLS_AES_128_GCM_SHA256}, supportedVersions: []uint16{VersionTLS13},
	}
	raw, err := msg.marshal()
	if err != nil {
		t.Fatal(err)
	}
	extLengthOffset := len(raw) - 7 - 2 // supported_versions header and payload
	extension := bytes.Clone(raw[extLengthOffset+2:])
	raw = append(raw, extension...)
	binary.BigEndian.PutUint16(raw[extLengthOffset:], uint16(2*len(extension)))
	length := len(raw) - 4
	raw[1], raw[2], raw[3] = byte(length>>16), byte(length>>8), byte(length)
	record := []byte{byte(recordTypeHandshake), 3, 1, byte(len(raw) >> 8), byte(len(raw))}
	if _, err := clientWire.Write(append(record, raw...)); err != nil {
		t.Fatal(err)
	}
	alertRecord := assertPlainAlert(t, clientWire, alertIllegalParameter)
	if version := binary.BigEndian.Uint16(alertRecord[1:3]); version != VersionTLS12 {
		t.Fatalf("pre-version alert record version = %#04x, want %#04x", version, VersionTLS12)
	}
	expectAlert(t, <-peerErr, alertIllegalParameter)
	expectEOF(t, clientWire)
}

type corruptWrite struct {
	net.Conn
	armed atomic.Bool
}

func (w *corruptWrite) Write(b []byte) (int, error) {
	if w.armed.Swap(false) && len(b) > 0 {
		b = bytes.Clone(b)
		b[len(b)-1] ^= 1
	}
	return w.Conn.Write(b)
}

func TestBadCiphertextAlert(t *testing.T) {
	cert, roots := testCertificate(t)
	for _, testcase := range []struct {
		name       string
		action     profile.CloseAction
		wantAlerts int
	}{
		{"ChromeFIN", profile.CloseFIN, 1},
		{"ExplicitRST", profile.CloseRST, 1},
		{"ExplicitCloseNotify", profile.CloseNotify, 2},
	} {
		t.Run(testcase.name, func(t *testing.T) {
			plainClientWire, plainServerWire := testWire(t, false)
			clientWire := &writeCapture{Conn: plainClientWire}
			serverWire := &corruptWrite{Conn: plainServerWire}
			p := chrome.V133()
			if testcase.action != profile.CloseFIN {
				p.Close.ByError = map[profile.ErrorKind]profile.CloseAction{profile.BadCiphertext: testcase.action}
			}
			client := Client(clientWire, &Config{ServerName: testServerName, RootCAs: roots, ClientProfile: p})
			server := Server(serverWire, &Config{Certificates: []Certificate{cert}, SessionTicketsDisabled: true})
			handshakePair(t, client, server)
			clientWire.takeWrites()
			serverWire.armed.Store(true)
			peerErr := make(chan error, 1)
			go func() {
				if _, err := server.Write([]byte("damaged")); err != nil {
					peerErr <- err
					return
				}
				_, err := server.Read(make([]byte, 1))
				if testcase.wantAlerts == 2 && errors.Is(err, alertBadRecordMAC) {
					// The TLS reader stops at the fatal alert. Read raw here to
					// allow the client to deliver the explicitly configured one.
					if _, readErr := readWireRecord(serverWire); readErr != nil {
						peerErr <- fmt.Errorf("second alert: %w", readErr)
						return
					}
				}
				peerErr <- err
			}()
			_, err := client.Read(make([]byte, 1))
			expectAlert(t, err, alertBadRecordMAC)
			expectAlert(t, <-peerErr, alertBadRecordMAC)
			_ = client.Close()
			expectEOF(t, serverWire)
			if count := len(wireRecords(t, clientWire.takeWrites())); count != testcase.wantAlerts {
				t.Fatalf("client sent %d records after corruption, want %d", count, testcase.wantAlerts)
			}
		})
	}
}

func TestProfileTLS12Fallback(t *testing.T) {
	cert, roots := testCertificate(t)
	clientWire, serverWire := testWire(t, false)
	server := stdtls.Server(serverWire, &stdtls.Config{
		Certificates: []stdtls.Certificate{stdCertificate(cert)},
		MaxVersion:   stdtls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	client := Client(clientWire, &Config{ServerName: testServerName, RootCAs: roots, ClientProfile: chrome.V133()})
	done := make(chan error, 1)
	go func() {
		_, err := server.Write([]byte("fallback"))
		done <- err
	}()
	if err := expectPayload(client, "fallback"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	state := client.ConnectionState()
	if state.Version != VersionTLS12 || state.NegotiatedProtocol != "http/1.1" {
		t.Fatalf("fallback negotiated %x/%q", state.Version, state.NegotiatedProtocol)
	}
}

func readWireRecord(r io.Reader) ([]byte, error) {
	var header [recordHeaderLen]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	data := make([]byte, recordHeaderLen+int(binary.BigEndian.Uint16(header[3:])))
	copy(data, header[:])
	_, err := io.ReadFull(r, data[recordHeaderLen:])
	return data, err
}

func assertPlainAlert(t *testing.T, conn net.Conn, want alert) []byte {
	t.Helper()
	record, err := readWireRecord(conn)
	if err != nil {
		t.Fatal(err)
	}
	if len(record) != recordHeaderLen+2 || record[0] != byte(recordTypeAlert) ||
		!bytes.Equal(record[recordHeaderLen:], []byte{alertLevelError, byte(want)}) {
		t.Fatalf("received record %x, want alert %d", record, want)
	}
	return record
}

func expectAlert(t *testing.T, err error, want alert) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("received %v, want alert %d (%v)", err, want, want)
	}
}

func expectEOF(t *testing.T, conn net.Conn) {
	t.Helper()
	if n, err := conn.Read(make([]byte, 32)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("transport read returned %d bytes, %v, want EOF", n, err)
	}
}

func handshakePair(t *testing.T, client, server *Conn) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- server.Handshake() }()
	if err := client.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
}
