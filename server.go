package ctls

import (
	stdtls "crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"

	"ctls/h2"
	"ctls/http1"
	"ctls/profile"
	"ctls/tls"
)

// WithCertificates sets the certificate chains available to the TLS server.
func WithCertificates(certificates ...tls.Certificate) Option {
	certificates = slices.Clone(certificates)
	return tlsOption(func(c *tls.Config) { c.Certificates = slices.Clone(certificates) })
}

// WithH2ServerProfile overrides the HTTP/2 server profile.
func WithH2ServerProfile(p *profile.H2ServerProfile) Option {
	return func(o *options) error {
		o.h2Server = p.Clone()
		return nil
	}
}

// WithHTTP1ServerProfile overrides the HTTP/1 server profile.
func WithHTTP1ServerProfile(p *profile.HTTP1ServerProfile) Option {
	return func(o *options) error {
		o.http1Server = p.Clone()
		return nil
	}
}

// Server dispatches TLS connections to an HTTP handler using the negotiated protocol.
type Server struct {
	handler http.Handler
	config  *tls.Config
	h2      *profile.H2ServerProfile
	http1   *profile.HTTP1ServerProfile
}

// NewServer constructs an HTTPS server. A nil handler selects http.DefaultServeMux.
func NewServer(handler http.Handler, opts ...Option) (*Server, error) {
	o, err := resolve(opts)
	if err != nil {
		return nil, err
	}
	if len(o.config.Certificates) == 0 && o.config.GetCertificate == nil && o.config.GetConfigForClient == nil {
		return nil, fmt.Errorf("ctls: HTTPS server requires a certificate or TLS certificate callback")
	}
	if o.alpn == nil && o.config.NextProtos == nil && (o.config.ServerProfile == nil || o.config.ServerProfile.ALPN == nil) {
		protocols := []string{"http/1.1"}
		if o.h2Server != nil {
			protocols = append([]string{"h2"}, protocols...)
		}
		o.config.NextProtos = protocols
	}
	if handler == nil {
		handler = http.DefaultServeMux
	}
	return &Server{handler: handler, config: o.config, h2: o.h2Server, http1: o.http1Server}, nil
}

// Serve accepts connections until Accept returns an error. Closing the listener
// stops acceptance. Each accepted connection runs independently.
func (s *Server) Serve(ln net.Listener) error {
	if ln == nil {
		return fmt.Errorf("ctls: nil listener")
	}
	defer ln.Close()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.ServeConn(conn)
	}
}

// ServeConn takes ownership of raw and serves it until it closes.
func (s *Server) ServeConn(raw net.Conn) error {
	if raw == nil {
		return fmt.Errorf("ctls: nil server connection")
	}
	conn := tls.Server(raw, s.config)
	if err := conn.Handshake(); err != nil {
		defer conn.Close()
		var plain *tls.PlainHTTPOnTLSError
		if errors.As(err, &plain) {
			return http1.ServePlainOnTLS(raw, plain.Prefix, s.http1)
		}
		return err
	}
	state := conn.ConnectionState()
	wrapped := &serverHTTPConn{Conn: conn, state: &stdtls.ConnectionState{
		Version: state.Version, HandshakeComplete: state.HandshakeComplete,
		DidResume: state.DidResume, CipherSuite: state.CipherSuite,
		NegotiatedProtocol: state.NegotiatedProtocol, NegotiatedProtocolIsMutual: state.NegotiatedProtocolIsMutual,
		ServerName: state.ServerName, PeerCertificates: state.PeerCertificates, VerifiedChains: state.VerifiedChains,
	}}
	switch state.NegotiatedProtocol {
	case "h2":
		return h2.ServeConn(wrapped, s.handler, s.h2, s.http1)
	case "", "http/1.1":
		return http1.ServeConn(wrapped, s.handler, s.http1)
	default:
		_ = conn.Close()
		return fmt.Errorf("ctls: unsupported HTTP ALPN %q", state.NegotiatedProtocol)
	}
}

type serverHTTPConn struct {
	*tls.Conn
	state *stdtls.ConnectionState
}

func (c *serverHTTPConn) HTTPConnectionState() *stdtls.ConnectionState {
	state := *c.state
	return &state
}
