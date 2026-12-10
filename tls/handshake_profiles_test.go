package tls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"ctls/profile"
	"ctls/profile/chrome"
	"ctls/profile/nginx"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const testServerName = "ctls.test"

func testCertificate(t *testing.T) (Certificate, *x509.CertPool) {
	t.Helper()
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ctls testing root"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
	}
	parentDER, err := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := x509.ParseCertificate(parentDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		DNSNames:     []string{testServerName},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		// Make certificate compression observable even with a small test key.
		ExtraExtensions: []pkix.Extension{{Id: []int{1, 2, 3, 4, 5}, Value: make([]byte, 1024)}},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, parent, &leafKey.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parent)
	return Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, roots
}

func testWire(t *testing.T, halfClose bool) (net.Conn, net.Conn) {
	t.Helper()
	var left, right net.Conn
	if halfClose {
		leftRead, rightWrite := net.Pipe()
		rightRead, leftWrite := net.Pipe()
		left = &halfClosePipe{Conn: leftRead, writer: leftWrite}
		right = &halfClosePipe{Conn: rightRead, writer: rightWrite}
	} else {
		left, right = net.Pipe()
	}
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	deadline := time.Now().Add(4 * time.Second)
	for _, conn := range []net.Conn{left, right} {
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
	}
	return left, right
}

// bufferedTestWire models a full-duplex transport that allows the two
// peers to send compatibility CCS records at the same time during HRR.
func bufferedTestWire(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	client, clientRelay := testWire(t, false)
	server, serverRelay := testWire(t, false)
	go func() { _, _ = io.Copy(serverRelay, clientRelay) }()
	go func() { _, _ = io.Copy(clientRelay, serverRelay) }()
	return client, server
}

type halfClosePipe struct {
	net.Conn
	writer net.Conn
}

func (p *halfClosePipe) Write(b []byte) (int, error) { return p.writer.Write(b) }
func (p *halfClosePipe) CloseWrite() error           { return p.writer.Close() }
func (p *halfClosePipe) Close() error {
	_ = p.writer.Close()
	return p.Conn.Close()
}
func (p *halfClosePipe) SetWriteDeadline(at time.Time) error { return p.writer.SetWriteDeadline(at) }
func (p *halfClosePipe) SetDeadline(at time.Time) error {
	if err := p.SetReadDeadline(at); err != nil {
		return err
	}
	return p.SetWriteDeadline(at)
}

type writeCapture struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (w *writeCapture) Write(b []byte) (int, error) {
	w.mu.Lock()
	w.writes = append(w.writes, bytes.Clone(b))
	w.mu.Unlock()
	return w.Conn.Write(b)
}

func (w *writeCapture) takeWrites() [][]byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	data := w.writes
	w.writes = nil
	return data
}

func stdCertificate(cert Certificate) stdtls.Certificate {
	return stdtls.Certificate{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey}
}

func expectPayload(conn io.Reader, want string) error {
	data := make([]byte, len(want))
	if _, err := io.ReadFull(conn, data); err != nil {
		return err
	}
	if string(data) != want {
		return fmt.Errorf("unexpected payload %q, want %q", data, want)
	}
	return nil
}

func TestTLS13ResumeWithStandardServer(t *testing.T) {
	hello := testTLS13ResumeWithStandardServer(t, chrome.V133(), X25519MLKEM768)
	base := loadChromeBaseline(t, "psk-chrome-1", "conn-002")
	if got := clientJA4(hello); got != base.TLS.JA4 {
		t.Fatalf("resumed JA4 = %s, want %s", got, base.TLS.JA4)
	}
}

func testTLS13ResumeWithStandardServer(t *testing.T, clientProfile *profile.TLSClientProfile, curve CurveID) *clientHelloMsg {
	t.Helper()
	cert, roots := testCertificate(t)
	serverConf := &stdtls.Config{
		Certificates: []stdtls.Certificate{stdCertificate(cert)}, NextProtos: []string{"h2"},
		CurvePreferences: []stdtls.CurveID{stdtls.CurveID(curve)},
	}
	clientConf := &Config{ServerName: testServerName, RootCAs: roots, ClientProfile: clientProfile, ClientSessionCache: NewLRUClientSessionCache(4)}
	clientConf.BeforeClientHelloMarshal = func(h *ClientHelloHookContext) error {
		if !h.Retry {
			// This value must be included in the PSK binder when resuming.
			copy(h.SessionID, bytes.Repeat([]byte{0xa6}, len(h.SessionID)))
		}
		return nil
	}
	var hello *clientHelloMsg
	for round := range 2 {
		clientWire, serverWire := testWire(t, false)
		client, server := Client(clientWire, clientConf), stdtls.Server(serverWire, serverConf)
		type result struct {
			state stdtls.ConnectionState
			err   error
		}
		done := make(chan result, 1)
		go func() {
			if err := server.Handshake(); err != nil {
				done <- result{err: err}
				return
			}
			_, err := server.Write([]byte("server"))
			done <- result{state: server.ConnectionState(), err: err}
		}()
		if err := expectPayload(client, "server"); err != nil {
			t.Fatal(err)
		}
		peer := <-done
		state := client.ConnectionState()
		resume := round == 1
		if peer.err != nil || peer.state.DidResume != resume || state.DidResume != resume ||
			state.Version != VersionTLS13 || state.NegotiatedProtocol != "h2" || state.CurveID != curve {
			t.Fatalf("round %d: client resume=%v, server resume=%v, version=%x, ALPN=%q, group=%v, error=%v",
				round, state.DidResume, peer.state.DidResume, state.Version, state.NegotiatedProtocol, state.CurveID, peer.err)
		}
		hello = parseClientHello(t, state.HandshakeRaw.ClientHello)
		if resume {
			if hello.extensions[len(hello.extensions)-1] != extensionPreSharedKey ||
				len(hello.pskIdentities) != 1 || len(hello.pskBinders) != 1 || len(hello.pskBinders[0]) != 32 {
				t.Fatalf("invalid PSK extension: %x", hello.extensions)
			}
		} else if slices.Contains(hello.extensions, extensionPreSharedKey) {
			t.Fatal("cold connection advertised pre_shared_key")
		}
	}
	return hello
}

func TestP256RetryAndHook(t *testing.T) {
	cert, roots := testCertificate(t)
	clientConf := &Config{ServerName: testServerName, RootCAs: roots, ClientProfile: chrome.V133(), ClientSessionCache: NewLRUClientSessionCache(2)}
	serverConf := &stdtls.Config{Certificates: []stdtls.Certificate{stdCertificate(cert)}, CurvePreferences: []stdtls.CurveID{stdtls.CurveP256}}
	for round := range 2 {
		var hookSessions [][]byte
		hookCalls := 0
		clientConf.BeforeClientHelloMarshal = func(h *ClientHelloHookContext) error {
			hookCalls++
			hookSessions = append(hookSessions, bytes.Clone(h.Raw))
			if len(h.Random) != 32 || len(h.SessionID) != 32 || !bytes.Equal(h.Random, h.Raw[6:38]) {
				return fmt.Errorf("invalid raw hook views")
			}
			if !h.Retry {
				if len(h.KeyShares) != 2 || h.KeyShares[0].Group != X25519MLKEM768 ||
					h.KeyShares[0].MLKEM == nil || h.KeyShares[0].ECDH == nil ||
					h.KeyShares[1].Group != X25519 || h.KeyShares[1].ECDH != h.KeyShares[0].ECDH {
					return fmt.Errorf("expected reusable X25519 component and a hybrid share")
				}
				h.Raw[39] = 0x97
				h.Random[0] = 0x42
			} else if len(h.KeyShares) != 1 || h.KeyShares[0].Group != CurveP256 ||
				h.KeyShares[0].ECDH == nil || h.KeyShares[0].MLKEM != nil ||
				h.SessionID[0] != 0x97 || h.Random[0] != 0x42 {
				return fmt.Errorf("unexpected retry keys or changed handshake fields")
			}
			return nil
		}
		clientWire, serverWire := bufferedTestWire(t)
		client, server := Client(clientWire, clientConf), stdtls.Server(serverWire, serverConf)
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
		raw := client.HandshakeRaw()
		if hookCalls != 2 || len(raw.HelloRetryRequest) == 0 || len(raw.ServerHello) == 0 ||
			raw.ClientHello[39] != 0x97 || raw.ClientHello[6] != 0x42 ||
			raw.ClientHelloRetry[39] != 0x97 || raw.ClientHelloRetry[6] != 0x42 {
			t.Fatal("hook edits or raw retry messages were not retained")
		}
		first, retry := parseClientHello(t, raw.ClientHello), parseClientHello(t, raw.ClientHelloRetry)
		if len(retry.keyShares) != 1 || retry.keyShares[0].group != CurveP256 ||
			!slices.Equal(first.extensions, retry.extensions) || !bytes.Equal(first.encryptedClientHello, retry.encryptedClientHello) {
			t.Fatal("HRR changed extensions other than KeyShare and PSK contents")
		}
		resumed := round == 1
		if state := client.ConnectionState(); !state.HelloRetryRequest || state.CurveID != CurveP256 ||
			state.DidResume != resumed || server.ConnectionState().DidResume != resumed {
			t.Fatalf("unexpected HRR state: HRR=%v group=%v resume=%v peer=%v",
				state.HelloRetryRequest, state.CurveID, state.DidResume, server.ConnectionState().DidResume)
		}
		raw.ClientHello[39] = 0
		if client.ConnectionState().HandshakeRaw.ClientHello[39] != 0x97 || len(hookSessions) != 2 {
			t.Fatal("raw handshake snapshots were not isolated")
		}
	}
}

type trackingCache struct {
	ClientSessionCache
	sessions []*SessionState
}

func (c *trackingCache) Put(key string, state *ClientSessionState) {
	if state != nil {
		c.sessions = append(c.sessions, state.session)
	}
	c.ClientSessionCache.Put(key, state)
}

func TestBrotliCertificateAndNginxTickets(t *testing.T) {
	cert, roots := testCertificate(t)
	cache := &trackingCache{ClientSessionCache: NewLRUClientSessionCache(2)}
	var verifyCalled bool
	clientConf := &Config{
		ServerName: testServerName, RootCAs: roots, ClientProfile: chrome.V133(), ClientSessionCache: cache,
		NextProtos: []string{"h2"},
		VerifyPeerCertificate: func(certs [][]byte, chains [][]*x509.Certificate) error {
			verifyCalled = len(chains) > 0 && len(certs) == 1 && bytes.Equal(certs[0], cert.Certificate[0])
			return nil
		},
	}
	serverProfile := nginx.V130OpenSSL35()
	serverProfile.CertificateCompression = []uint16{profile.CertificateCompressionBrotli}
	var log bytes.Buffer
	serverConf := &Config{Certificates: []Certificate{cert}, ServerProfile: serverProfile, KeyLogWriter: &log}
	for round := range 2 {
		clientWire, serverWire := testWire(t, false)
		captured := &writeCapture{Conn: serverWire}
		server := Server(captured, serverConf)
		client := Client(clientWire, clientConf)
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
		state := client.ConnectionState()
		if state.DidResume != (round == 1) || server.ConnectionState().DidResume != (round == 1) {
			t.Fatalf("ticket resumption round %d failed", round)
		}
		writes := captured.takeWrites()
		assertNginxTicketsOnWire(t, writes, server, 2-round)
		if round == 0 {
			if !verifyCalled || len(state.PeerCertificates) != 1 ||
				!bytes.Equal(state.PeerCertificates[0].Raw, cert.Certificate[0]) {
				t.Fatal("verified certificate was not exposed by the hook and state")
			}
			assertCompressedCertificateOnWire(t, writes, log.String(), state.CipherSuite)
			if len(cache.sessions) != 2 || bytes.Equal(cache.sessions[0].secret, cache.sessions[1].secret) {
				t.Fatal("Nginx profile did not send two tickets with distinct PSKs")
			}
			for _, session := range cache.sessions {
				if lifetime := session.useBy - session.createdAt; lifetime != 300 {
					t.Fatalf("ticket lifetime = %d, want 300", lifetime)
				}
			}
		} else if len(cache.sessions) != 3 {
			t.Fatalf("Nginx profile should issue one ticket after resumption; got %d tickets total", len(cache.sessions))
		}
	}
}

func serverHandshakeRecordReader(t *testing.T, keylog string, suiteID uint16) *halfConn {
	t.Helper()
	var secret []byte
	for line := range strings.SplitSeq(keylog, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == keyLogLabelServerHandshake {
			var err error
			secret, err = hex.DecodeString(fields[2])
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if len(secret) == 0 {
		t.Fatal("server handshake traffic secret was not logged")
	}
	conn := &halfConn{version: VersionTLS13}
	conn.setTrafficSecret(cipherSuiteTLS13ByID(suiteID), QUICEncryptionLevelHandshake, secret)
	return conn
}

func assertCompressedCertificateOnWire(t *testing.T, writes [][]byte, keylog string, suiteID uint16) {
	t.Helper()
	conn := serverHandshakeRecordReader(t, keylog, suiteID)
	for _, record := range wireRecords(t, writes) {
		if recordType(record[0]) != recordTypeApplicationData {
			continue
		}
		body, typ, err := conn.decrypt(record)
		if err != nil || typ != recordTypeHandshake || len(body) < 4 {
			t.Fatalf("could not decrypt server handshake record: %v", err)
		}
		if body[0] == typeEncryptedExtensions {
			want := []uint16{extensionServerName, extensionALPN}
			if got := encryptedExtensionIDs(t, body); !slices.Equal(got, want) {
				t.Fatalf("wire EncryptedExtensions order = %v, want %v", got, want)
			}
		}
		if body[0] == typeCertificate {
			t.Fatal("server sent a plain Certificate despite Brotli negotiation")
		}
		if body[0] == typeCompressedCertificate {
			return
		}
	}
	t.Fatal("wire flight lacked a CompressedCertificate")
}

func wireRecords(t *testing.T, writes [][]byte) [][]byte {
	t.Helper()
	var records [][]byte
	for _, write := range writes {
		for len(write) > 0 {
			if len(write) < recordHeaderLen {
				t.Fatalf("short record write: %d bytes", len(write))
			}
			size := recordHeaderLen + (int(write[3])<<8 | int(write[4]))
			if size > len(write) {
				t.Fatalf("truncated record write: %d bytes, declared %d", len(write), size)
			}
			records = append(records, write[:size])
			write = write[size:]
		}
	}
	return records
}

func TestNginxServerProfileWithStandardClient(t *testing.T) {
	cert, roots := testCertificate(t)
	p := nginx.V131OpenSSL35()
	p.SupportedGroups = []uint16{uint16(X25519)}
	p.CipherSuites = []uint16{TLS_CHACHA20_POLY1305_SHA256}
	p.SignatureSchemes = []uint16{uint16(ECDSAWithP256AndSHA256)}
	p.ALPN = []string{"h2"}
	clientWire, serverWire := testWire(t, false)
	client := stdtls.Client(clientWire, &stdtls.Config{
		ServerName: testServerName, RootCAs: roots, NextProtos: []string{"http/1.1", "h2"},
	})
	server := Server(serverWire, &Config{Certificates: []Certificate{cert}, ServerProfile: p})
	done := make(chan error, 1)
	go func() {
		_, err := server.Write([]byte("nginx profile"))
		done <- err
	}()
	if err := expectPayload(client, "nginx profile"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	state := server.ConnectionState()
	if state.CipherSuite != TLS_CHACHA20_POLY1305_SHA256 || state.CurveID != X25519 ||
		state.NegotiatedProtocol != "h2" {
		t.Fatalf("server profile negotiated cipher=%x group=%v ALPN=%q", state.CipherSuite, state.CurveID, state.NegotiatedProtocol)
	}
}
