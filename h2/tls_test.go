package h2_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"ctls/h2"
	"ctls/profile/chrome"
	"ctls/tls"

	"golang.org/x/net/http2"
)

func TestOverCTLSTLS(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"ctls.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	check(t, err)
	leaf, err := x509.ParseCertificate(der)
	check(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	rawClient, rawServer := net.Pipe()
	t.Cleanup(func() { rawClient.Close(); rawServer.Close() })
	check(t, rawClient.SetDeadline(now.Add(10*time.Second)))
	check(t, rawServer.SetDeadline(now.Add(10*time.Second)))
	clientTLS := tls.Client(rawClient, &tls.Config{
		ServerName: "ctls.test", RootCAs: roots, ClientProfile: chrome.V133(),
	})
	serverTLS := tls.Server(rawServer, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h2"}, MinVersion: tls.VersionTLS13,
		SessionTicketsDisabled: true,
	})
	serverErr := make(chan error, 1)
	go func() { serverErr <- serverTLS.Handshake() }()
	check(t, clientTLS.Handshake())
	check(t, <-serverErr)
	if state := clientTLS.ConnectionState(); state.NegotiatedProtocol != "h2" {
		t.Fatalf("ALPN = %q", state.NegotiatedProtocol)
	}

	p := chrome.H2V133()
	c, err := h2.NewClientConn(clientTLS, p)
	check(t, err)
	t.Cleanup(func() {
		rawClient.Close()
		c.Close()
	})
	server := peer{wire: serverTLS, f: http2.NewFramer(serverTLS, serverTLS)}
	server.flight(t, p.InitialConnWindowUpdate)
	server.settings(t)
	ch := request(c, context.Background(), navigation())
	id := readFrame[*http2.HeadersFrame](t, server).StreamID
	server.ok(t, id, false)
	check(t, server.f.WriteData(id, true, []byte("ctls over h2")))
	body, err := io.ReadAll(response(t, ch).Body)
	check(t, err)
	if string(body) != "ctls over h2" {
		t.Fatalf("body = %q", body)
	}
	check(t, server.f.WriteGoAway(id, http2.ErrCodeNo, nil))
	server.eof(t)
}
