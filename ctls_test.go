package ctls_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ctls"
	"ctls/profile"
	"ctls/tls"

	"golang.org/x/net/http2"
)

const testHost = "ctls.test"

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func certificate(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{testHost},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	check(t, err)
	leaf, err := x509.ParseCertificate(der)
	check(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return &tls.Config{
		Certificates:           []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		SessionTicketsDisabled: true,
	}, roots
}

func pipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	for _, c := range []net.Conn{client, server} {
		check(t, c.SetDeadline(time.Now().Add(10*time.Second)))
	}
	return client, server
}

func TestProfilesAndALPNIsolation(t *testing.T) {
	for _, id := range []string{"chrome/133", "chrome/158", "nginx/1.31-openssl3.5"} {
		if !slices.Contains(ctls.Profiles(), id) {
			t.Fatalf("built-in profile %q is missing", id)
		}
	}
	const custom = "ctls-test/custom"
	if _, ok := profile.Get(custom); !ok {
		check(t, profile.Register(profile.Profile{ID: custom, Client: &profile.TLSClientProfile{ALPN: []string{"custom"}}}))
	}
	selected, err := ctls.NewTLSConfig(ctls.WithProfile(custom))
	check(t, err)
	if !slices.Equal(selected.ClientProfile.ALPN, []string{"custom"}) {
		t.Fatalf("custom profile = %+v", selected.ClientProfile)
	}
	if _, err := ctls.NewTLSConfig(ctls.WithProfile("unknown/profile")); err == nil {
		t.Fatal("unknown profile was accepted")
	}

	before, _ := profile.Get("chrome/133")
	alpn := []string{"http/1.1"}
	option := ctls.WithALPN(alpn...)
	alpn[0] = "changed"
	cfg, err := ctls.NewTLSConfig(option, ctls.WithProfile("chrome/133"))
	check(t, err)
	if !slices.Equal(cfg.ClientProfile.ALPN, []string{"http/1.1"}) || len(cfg.ClientProfile.ALPS.Protocols) != 0 {
		t.Fatalf("overridden ALPN/ALPS = %v/%v", cfg.ClientProfile.ALPN, cfg.ClientProfile.ALPS.Protocols)
	}
	cfg.ClientProfile.ALPN[0] = "changed again"
	cfg.ClientProfile.CipherSuites[0] = 0
	after, _ := profile.Get("chrome/133")
	if !slices.Equal(after.Client.ALPN, before.Client.ALPN) ||
		!slices.Equal(after.Client.ALPS.Protocols, before.Client.ALPS.Protocols) ||
		!slices.Equal(after.Client.CipherSuites, before.Client.CipherSuites) {
		t.Fatal("an option modified the registered Chrome profile")
	}

	input := &tls.Config{ClientProfile: before.Client, ServerName: "previous.test"}
	cfg, err = ctls.NewTLSConfig(ctls.WithTLSConfig(input), ctls.WithServerName(testHost), option, ctls.WithDefaultSessionCache(4))
	check(t, err)
	if cfg.ServerName != testHost || cfg.ClientSessionCache == nil || input.ServerName != "previous.test" ||
		!slices.Equal(input.ClientProfile.ALPN, []string{"h2", "http/1.1"}) {
		t.Fatal("configuration options failed to preserve their input")
	}
}

func TestTLSFacade(t *testing.T) {
	for _, dial := range []bool{false, true} {
		name := "Client"
		if dial {
			name = "DialContext"
		}
		t.Run(name, func(t *testing.T) {
			cfg, roots := certificate(t)
			rawClient, rawServer := pipe(t)
			server, err := ctls.TLSServer(rawServer, ctls.WithTLSConfig(cfg), ctls.WithProfile("nginx/1.31-openssl3.5"), ctls.WithALPN("http/1.1"))
			check(t, err)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- server.HandshakeContext(ctx) }()

			sessionID := bytes.Repeat([]byte{0xa6}, 32)
			var verifiedPeer, verifiedConn bool
			opts := []ctls.Option{
				ctls.WithProfile("chrome/133"), ctls.WithALPN("http/1.1"), ctls.WithRootCAs(roots),
				ctls.WithBeforeClientHello(func(h *tls.ClientHelloHookContext) error {
					if len(h.SessionID) != len(sessionID) || len(h.KeyShares) == 0 || h.Retry {
						return fmt.Errorf("unexpected ClientHello hook fields")
					}
					copy(h.SessionID, sessionID)
					return nil
				}),
				ctls.WithVerifyPeerCertificate(func(_ [][]byte, chains [][]*x509.Certificate) error {
					verifiedPeer = len(chains) > 0
					return nil
				}),
				ctls.WithVerifyConnection(func(state tls.ConnectionState) error {
					verifiedConn = state.ServerName == testHost
					return nil
				}),
			}
			var client ctls.TLSConn
			if dial {
				opts = append(opts, ctls.WithDialer(func(_ context.Context, network, addr string) (net.Conn, error) {
					if network != "tcp" || addr != testHost+":8443" {
						return nil, fmt.Errorf("dialed %s %s", network, addr)
					}
					return rawClient, nil
				}))
				client, err = ctls.DialContext(ctx, "tcp", testHost+":8443", opts...)
			} else {
				client, err = ctls.Client(rawClient, append(opts, ctls.WithServerName(testHost))...)
				check(t, err)
				check(t, client.HandshakeContext(ctx))
			}
			check(t, err)
			check(t, <-done)
			check(t, client.VerifyHostname(testHost))
			if client.NetConn() != rawClient || client.ConnectionState().NegotiatedProtocol != "http/1.1" ||
				server.ConnectionState().ServerName != testHost || !verifiedPeer || !verifiedConn {
				t.Fatal("TLS connection did not apply the requested options")
			}
			hello := server.HandshakeRaw().ClientHello
			const sessionIDOffset = 39
			if len(hello) < sessionIDOffset+32 || !bytes.Equal(hello[sessionIDOffset:sessionIDOffset+32], sessionID) ||
				!bytes.Equal(hello, client.HandshakeRaw().ClientHello) {
				t.Fatalf("wire ClientHello does not contain the hook's SessionID: %x", hello)
			}
		})
	}
}

func TestDialContextClosesOnHandshakeFailure(t *testing.T) {
	rawClient, rawServer := pipe(t)
	hookErr := errors.New("reject ClientHello")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := ctls.DialContext(ctx, "tcp", testHost+":443",
		ctls.WithDialer(func(context.Context, string, string) (net.Conn, error) { return rawClient, nil }),
		ctls.WithBeforeClientHello(func(*tls.ClientHelloHookContext) error { return hookErr }))
	if conn != nil || !errors.Is(err, hookErr) {
		t.Fatalf("DialContext returned %v, %v", conn, err)
	}
	if _, err := rawServer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("failed dial left its connection open: %v", err)
	}
}

func TestHTTPTransport(t *testing.T) {
	for _, tc := range []struct {
		name string
		alpn []string
		opts []ctls.Option
		want string
	}{
		{name: "HTTP2", alpn: []string{"h2", "http/1.1"}, want: "HTTP/2.0"},
		{name: "HTTP1Fallback", alpn: []string{"http/1.1"}, want: "HTTP/1.1"},
		{name: "HTTP1Forced", alpn: []string{"h2", "http/1.1"}, opts: []ctls.Option{ctls.WithALPN("http/1.1")}, want: "HTTP/1.1"},
		{name: "NoALPN", want: "HTTP/1.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, roots := certificate(t)
			var dials atomic.Int32
			var peers sync.WaitGroup
			defer peers.Wait()
			tr, err := ctls.NewTransport(append([]ctls.Option{
				ctls.WithProfile("chrome/133"), ctls.WithRootCAs(roots), ctls.WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
					dials.Add(1)
					client, server := pipe(t)
					peers.Go(func() { serveHTTP(server, cfg, tc.alpn, false) })
					return client, nil
				}),
			}, tc.opts...)...)
			check(t, err)
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			var requests sync.WaitGroup
			for i := range 8 {
				run := func() {
					method, payload := http.MethodGet, ""
					if i%2 == 0 {
						method, payload = http.MethodPost, fmt.Sprintf("body-%d", i)
					}
					path := fmt.Sprintf("/echo?i=%d", i)
					req, err := http.NewRequestWithContext(ctx, method, "https://"+testHost+path, strings.NewReader(payload))
					if err != nil {
						t.Error(err)
						return
					}
					req.Header.Set("X-Request", "request-value")
					resp, err := client.Do(req)
					if err != nil {
						t.Error(err)
						return
					}
					defer resp.Body.Close()
					body, err := io.ReadAll(resp.Body)
					if want := method + " " + path + " " + payload; err != nil || string(body) != want ||
						resp.Proto != tc.want || resp.StatusCode != http.StatusOK || resp.Header.Get("X-Echo") != "request-value" || resp.Request != req {
						t.Errorf("response = %s %s %q %v, err = %v; want %s %q", resp.Status, resp.Proto, body, resp.Header, err, tc.want, want)
					}
				}
				if tc.want == "HTTP/2.0" {
					requests.Go(run)
				} else {
					run()
				}
			}
			requests.Wait()
			if dials.Load() != 1 {
				t.Fatalf("dials = %d, want one reused connection", dials.Load())
			}
		})
	}
}

func TestHTTPTransportRenegotiatesOnNewConnection(t *testing.T) {
	cfg, roots := certificate(t)
	var dials atomic.Int32
	tr, err := ctls.NewTransport(
		ctls.WithProfile("chrome/133"), ctls.WithRootCAs(roots),
		ctls.WithDialer(func(context.Context, string, string) (net.Conn, error) {
			client, server := pipe(t)
			if dials.Add(1) == 1 {
				go serveHTTP(server, cfg, []string{"http/1.1"}, true)
			} else {
				go serveHTTP(server, cfg, []string{"h2"}, false)
			}
			return client, nil
		}),
	)
	check(t, err)
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0", "HTTP/2.0"} {
		req, err := http.NewRequest(http.MethodPost, "https://"+testHost+"/", strings.NewReader("one-shot body"))
		check(t, err)
		req.GetBody = nil
		resp, err := client.Do(req)
		check(t, err)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		check(t, err)
		if resp.Proto != proto || string(body) != "POST / one-shot body" {
			t.Fatalf("received %s %q, want %s and the original body", resp.Proto, body, proto)
		}
	}
	if dials.Load() != 2 {
		t.Fatalf("dials = %d, want exactly two", dials.Load())
	}
}

func serveHTTP(raw net.Conn, cfg *tls.Config, alpn []string, closeFirst bool) {
	defer raw.Close()
	server, err := ctls.TLSServer(raw, ctls.WithTLSConfig(cfg), ctls.WithALPN(alpn...))
	if err != nil || server.Handshake() != nil {
		return
	}
	if server.ConnectionState().NegotiatedProtocol == "h2" {
		(&http2.Server{}).ServeConn(server, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer r.Body.Close()
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("X-Echo", r.Header.Get("X-Request"))
			fmt.Fprintf(w, "%s %s %s", r.Method, r.URL.RequestURI(), body)
		})})
		return
	}
	reader := bufio.NewReader(server)
	for {
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		body, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return
		}
		payload := fmt.Sprintf("%s %s %s", req.Method, req.URL.RequestURI(), body)
		var connectionHeader string
		if closeFirst {
			connectionHeader = "Connection: close\r\n"
		}
		if _, err := fmt.Fprintf(server, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nX-Echo: %s\r\n%s\r\n%s",
			len(payload), req.Header.Get("X-Request"), connectionHeader, payload); err != nil || closeFirst {
			return
		}
	}
}

func TestDialContextFatalAlertClosesWithFIN(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("TCP loopback unavailable: %v", err)
	}
	_ = ln.Close()

	srvCfg, pool := certificate(t)

	runCase := func(t *testing.T, clientOpts ...ctls.Option) {
		t.Helper()
		srvLn, err := net.Listen("tcp", "127.0.0.1:0")
		check(t, err)
		defer srvLn.Close()

		eofCh := make(chan error, 1)
		go func() {
			raw, err := srvLn.Accept()
			if err != nil {
				eofCh <- err
				return
			}
			defer raw.Close()
			_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
			srv := tls.Server(raw, &tls.Config{
				Certificates: srvCfg.Certificates,
				NextProtos:   []string{"h2"},
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
			})
			_ = srv.Handshake()
			// Drain remaining client bytes on the underlying TCP socket to observe FIN (io.EOF) vs RST.
			_, err = io.Copy(io.Discard, raw)
			eofCh <- err
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		opts := append([]ctls.Option{
			ctls.WithProfile("chrome/133"),
		}, clientOpts...)
		conn, err := ctls.DialContext(ctx, "tcp", srvLn.Addr().String(), opts...)
		if err == nil {
			_ = conn.Close()
			t.Fatal("expected handshake failure")
		}
		if eofErr := <-eofCh; eofErr != nil {
			t.Fatalf("expected clean TCP FIN (nil from io.Copy), got: %v", eofErr)
		}
	}

	t.Run("unknown_ca_fin", func(t *testing.T) {
		runCase(t, ctls.WithServerName(testHost), ctls.WithRootCAs(x509.NewCertPool()))
	})

	t.Run("wrong_san_fin", func(t *testing.T) {
		runCase(t, ctls.WithServerName("wrong."+testHost), ctls.WithRootCAs(pool))
	})
}
