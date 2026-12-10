// Package ctls provides profile-driven TLS connections and HTTP transports.
package ctls

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"

	"ctls/profile"
	_ "ctls/profile/chrome"
	_ "ctls/profile/nginx"
	"ctls/tls"
)

// TLSConn is a TLS connection with access to its underlying connection and
// the raw Hello messages exchanged during its handshake.
type TLSConn interface {
	net.Conn
	HandshakeContext(context.Context) error
	ConnectionState() tls.ConnectionState
	VerifyHostname(string) error
	NetConn() net.Conn
	HandshakeRaw() tls.HandshakeRaw
}

var _ TLSConn = (*tls.Conn)(nil)

type dialFunc = func(context.Context, string, string) (net.Conn, error)

type options struct {
	config      *tls.Config
	h2          *profile.H2ClientProfile
	http1Client *profile.HTTP1ClientProfile
	h2Server    *profile.H2ServerProfile
	http1Server *profile.HTTP1ServerProfile
	dial        dialFunc
	alpn        []string
}

// Option configures a TLS connection or HTTP transport. Options are applied
// in order, except that WithALPN overrides the final profile selection.
type Option func(*options) error

// Profiles lists the built-in and custom profiles in the default registry.
func Profiles() []string { return profile.List() }

// WithProfile selects the TLS, HTTP/2 and HTTP/1 server or client profiles under id.
func WithProfile(id string) Option {
	return func(o *options) error {
		p, ok := profile.Get(id)
		if !ok {
			return fmt.Errorf("ctls: unknown profile %q", id)
		}
		o.config.ClientProfile, o.config.ServerProfile, o.h2 = p.Client, p.Server, p.H2Client
		o.http1Client = p.HTTP1Client
		o.h2Server, o.http1Server = p.H2Server, p.HTTP1Server
		return nil
	}
}

// WithClientProfile sets an explicit client TLS profile.
func WithClientProfile(p *profile.TLSClientProfile) Option {
	return tlsOption(func(c *tls.Config) { c.ClientProfile = p.Clone() })
}

// WithServerProfile sets an explicit server TLS profile.
func WithServerProfile(p *profile.TLSServerProfile) Option {
	return tlsOption(func(c *tls.Config) { c.ServerProfile = p.Clone() })
}

// WithH2Profile sets the HTTP/2 profile used by NewTransport.
func WithH2Profile(p *profile.H2ClientProfile) Option {
	return func(o *options) error {
		o.h2 = p.Clone()
		return nil
	}
}

// WithServerName sets the name used for SNI and certificate verification.
func WithServerName(host string) Option {
	return tlsOption(func(c *tls.Config) { c.ServerName = host })
}

// WithALPN overrides the advertised protocols. With no arguments, ALPN is disabled.
// It also removes ALPS entries for protocols no longer advertised.
func WithALPN(protos ...string) Option {
	protos = append([]string{}, protos...)
	return func(o *options) error {
		o.alpn = protos
		return nil
	}
}

func setALPN(c *tls.Config, protos []string) {
	c.NextProtos = slices.Clone(protos)
	if p := c.ClientProfile; p != nil {
		p.ALPN = slices.Clone(protos)
		p.ALPS.Protocols = slices.DeleteFunc(p.ALPS.Protocols, func(protocol string) bool {
			return !slices.Contains(protos, protocol)
		})
	}
	if p := c.ServerProfile; p != nil {
		p.ALPN = slices.Clone(protos)
	}
}

// WithSessionCache sets the client session cache. The cache may be shared.
func WithSessionCache(cache tls.ClientSessionCache) Option {
	return tlsOption(func(c *tls.Config) { c.ClientSessionCache = cache })
}

// WithDefaultSessionCache creates an LRU session cache for the resulting config
// or transport. A nonpositive capacity uses the TLS engine's default capacity.
func WithDefaultSessionCache(capacity int) Option {
	return tlsOption(func(c *tls.Config) { c.ClientSessionCache = tls.NewLRUClientSessionCache(capacity) })
}

// WithRootCAs sets the root certificate pool used to verify servers.
func WithRootCAs(roots *x509.CertPool) Option {
	return tlsOption(func(c *tls.Config) { c.RootCAs = roots })
}

// WithInsecureSkipVerify controls whether built-in server certificate and
// hostname verification is skipped.
func WithInsecureSkipVerify(skip bool) Option {
	return tlsOption(func(c *tls.Config) { c.InsecureSkipVerify = skip })
}

// WithVerifyPeerCertificate sets the TLS peer certificate callback.
func WithVerifyPeerCertificate(verify func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error) Option {
	return tlsOption(func(c *tls.Config) { c.VerifyPeerCertificate = verify })
}

// WithVerifyConnection sets the TLS connection verification callback.
func WithVerifyConnection(verify func(tls.ConnectionState) error) Option {
	return tlsOption(func(c *tls.Config) { c.VerifyConnection = verify })
}

// WithBeforeClientHello sets a callback that can update the fixed-length
// SessionID and Random and inspect the ClientHello and its ephemeral keys.
func WithBeforeClientHello(hook func(*tls.ClientHelloHookContext) error) Option {
	return tlsOption(func(c *tls.Config) { c.BeforeClientHelloMarshal = hook })
}

// WithKeyLogWriter sets the TLS key log destination.
func WithKeyLogWriter(w io.Writer) Option {
	return tlsOption(func(c *tls.Config) { c.KeyLogWriter = w })
}

// WithTLSConfig uses a clone of cfg as the TLS configuration at this point
// in the option list. A nil cfg selects an empty TLS configuration.
func WithTLSConfig(cfg *tls.Config) Option {
	return func(o *options) error {
		o.config = cfg.Clone()
		if o.config == nil {
			o.config = new(tls.Config)
		}
		return nil
	}
}

// WithDialer sets the raw connection dialer used by DialContext and NewTransport.
func WithDialer(dial func(ctx context.Context, network, addr string) (net.Conn, error)) Option {
	return func(o *options) error {
		if dial == nil {
			return fmt.Errorf("ctls: nil dialer")
		}
		o.dial = dial
		return nil
	}
}

func tlsOption(apply func(*tls.Config)) Option {
	return func(o *options) error {
		apply(o.config)
		return nil
	}
}

func resolve(opts []Option) (options, error) {
	o := options{config: new(tls.Config), dial: (&net.Dialer{}).DialContext}
	for _, opt := range opts {
		if opt == nil {
			return options{}, fmt.Errorf("ctls: nil option")
		}
		if err := opt(&o); err != nil {
			return options{}, err
		}
	}
	if o.alpn != nil {
		setALPN(o.config, o.alpn)
	}
	return o, nil
}

// NewTLSConfig builds a TLS configuration from opts.
func NewTLSConfig(opts ...Option) (*tls.Config, error) {
	o, err := resolve(opts)
	return o.config, err
}

// Client wraps raw as a TLS client. The handshake runs on the first I/O or
// when explicitly requested. On an option error, raw still belongs to the caller.
func Client(raw net.Conn, opts ...Option) (*tls.Conn, error) {
	cfg, err := NewTLSConfig(opts...)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, fmt.Errorf("ctls: nil client connection")
	}
	return tls.Client(raw, cfg), nil
}

// TLSServer wraps raw as a TLS server. The handshake runs on the first I/O or
// when explicitly requested. On an option error, raw still belongs to the caller.
func TLSServer(raw net.Conn, opts ...Option) (*tls.Conn, error) {
	cfg, err := NewTLSConfig(opts...)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, fmt.Errorf("ctls: nil server connection")
	}
	return tls.Server(raw, cfg), nil
}

// DialContext dials addr, uses its host as the default ServerName, and
// returns a fully handshaken TLS connection. It closes a failed connection.
func DialContext(ctx context.Context, network, addr string, opts ...Option) (*tls.Conn, error) {
	o, err := resolve(opts)
	if err != nil {
		return nil, err
	}
	return o.dialTLS(ctx, network, addr)
}

func (o options) dialTLS(ctx context.Context, network, addr string) (*tls.Conn, error) {
	cfg := o.config
	if cfg.ServerName == "" {
		if host, _, err := net.SplitHostPort(addr); err == nil {
			if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() != "" {
				host = addr.WithZone("").String()
			}
			cfg = cfg.Clone()
			cfg.ServerName = host
		}
	}
	raw, err := o.dial(ctx, network, addr)
	if err != nil {
		if raw != nil {
			_ = raw.Close()
		}
		return nil, err
	}
	if raw == nil {
		return nil, fmt.Errorf("ctls: dialer returned a nil connection")
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}
