package tls

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"errors"
	"slices"
)

// ClientHelloHookContext describes a ClientHello before it is sent. SessionID
// and Random are writable, fixed-length views into Raw. Raw includes the
// four-byte handshake header, without a TLS record header. The other bytes
// are read-only. A resumption binder is finalized after the hook returns.
type ClientHelloHookContext struct {
	SessionID []byte
	Random    []byte
	Raw       []byte
	KeyShares []ClientHelloKeyShare
	Retry     bool
}

// ClientHelloKeyShare exposes the ephemeral private keys for an advertised
// group. A hybrid group has both keys. GREASE has no private keys.
type ClientHelloKeyShare struct {
	Group CurveID
	ECDH  *ecdh.PrivateKey
	MLKEM crypto.Decapsulator
}

func (c *Conn) beforeClientHello(hello *clientHelloMsg, keys clientKeyShares, retry bool) error {
	if hello.profileWire != nil {
		hello.profileWire.retry = retry
	}
	hook := c.config.BeforeClientHelloMarshal
	if hook == nil {
		return nil
	}
	raw, err := hello.marshal()
	if err != nil {
		return err
	}
	const randomOffset = 6
	const sessionIDOffset = 39
	random := raw[randomOffset : randomOffset+32 : randomOffset+32]
	sessionID := raw[sessionIDOffset : sessionIDOffset+len(hello.sessionId) : sessionIDOffset+len(hello.sessionId)]
	ctx := &ClientHelloHookContext{SessionID: sessionID, Random: random, Raw: raw, Retry: retry}
	for _, share := range hello.keyShares {
		if key := keys[share.group]; key != nil {
			ctx.KeyShares = append(ctx.KeyShares, ClientHelloKeyShare{
				Group: share.group, ECDH: key.ecdhe, MLKEM: key.mlkem,
			})
		}
	}
	original := slices.Clone(raw)
	if err := hook(ctx); err != nil {
		return err
	}
	if !bytes.Equal(ctx.Raw, raw) || len(ctx.SessionID) != len(sessionID) || len(ctx.Random) != len(random) ||
		!bytes.Equal(raw[:randomOffset], original[:randomOffset]) ||
		raw[sessionIDOffset-1] != original[sessionIDOffset-1] ||
		!bytes.Equal(raw[sessionIDOffset+len(sessionID):], original[sessionIDOffset+len(sessionID):]) {
		return errors.New("tls: ClientHello hook changed bytes outside Random or SessionID")
	}
	if retry && (!bytes.Equal(ctx.SessionID, hello.sessionId) || !bytes.Equal(ctx.Random, hello.random)) {
		return errors.New("tls: retry ClientHello cannot change Random or SessionID")
	}
	hello.random = slices.Clone(ctx.Random)
	hello.sessionId = slices.Clone(ctx.SessionID)
	return nil
}

// HandshakeRaw holds Hello messages as sent or received, with the handshake
// header. The retry fields are empty when no HelloRetryRequest was exchanged.
type HandshakeRaw struct {
	ClientHello       []byte
	ServerHello       []byte
	ClientHelloRetry  []byte
	HelloRetryRequest []byte
}

func (h HandshakeRaw) clone() HandshakeRaw {
	return HandshakeRaw{
		ClientHello: slices.Clone(h.ClientHello), ServerHello: slices.Clone(h.ServerHello),
		ClientHelloRetry: slices.Clone(h.ClientHelloRetry), HelloRetryRequest: slices.Clone(h.HelloRetryRequest),
	}
}

// HandshakeRaw returns copies of the wire Hello messages available so far,
// including after a rejected handshake.
func (c *Conn) HandshakeRaw() HandshakeRaw {
	c.handshakeMutex.Lock()
	defer c.handshakeMutex.Unlock()
	return c.handshakeRaw.clone()
}

func (c *Conn) captureHello(msg handshakeMessage, data []byte) {
	if c.isHandshakeComplete.Load() {
		return
	}
	switch msg.(type) {
	case *clientHelloMsg:
		if c.handshakeRaw.ClientHello == nil {
			c.handshakeRaw.ClientHello = slices.Clone(data)
		} else {
			c.handshakeRaw.ClientHelloRetry = slices.Clone(data)
		}
	case *serverHelloMsg:
		if len(data) >= 38 && bytes.Equal(data[6:38], helloRetryRequestRandom) {
			c.handshakeRaw.HelloRetryRequest = slices.Clone(data)
		} else {
			c.handshakeRaw.ServerHello = slices.Clone(data)
		}
	}
}
