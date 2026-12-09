package tls

import (
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"ctls/profile"
)

func (c *Conn) alertPolicies() (profile.AlertPolicy, profile.ClosePolicy) {
	if c.config != nil {
		if p := c.config.ClientProfile; c.isClient && p != nil {
			return p.Alerts, p.Close
		}
		if p := c.config.ServerProfile; !c.isClient && p != nil {
			return p.Alerts, p.Close
		}
	}
	return nil, profile.ClosePolicy{}
}

func (c *Conn) sendProtocolAlert(kind profile.ErrorKind, fallback alert) error {
	c.out.Lock()
	defer c.out.Unlock()
	return c.sendProtocolAlertLocked(kind, fallback)
}

func (c *Conn) sendProtocolAlertLocked(kind profile.ErrorKind, code alert) error {
	alerts, closePolicy := c.alertPolicies()
	if override, ok := alerts[kind]; ok {
		code = alert(override)
	}
	if c.quic != nil {
		return c.out.setErrorLocked(&net.OpError{Op: "local error", Err: code})
	}
	if code == alertCloseNotify {
		return c.writeAlertLocked(code)
	}
	if c.fatalClosed.Load() {
		return c.out.err
	}
	action, ok := closePolicy.ByError[kind]
	if !ok {
		action = closePolicy.ByAlert[uint8(code)]
	}

	if action != profile.CloseDefault && c.out.err == nil {
		// A peer need not keep reading after an error. Bound alert delivery
		// and the transport shutdown even when no deadline was configured.
		_ = c.conn.SetWriteDeadline(time.Now().Add(time.Second))
	}
	writeErr := c.writeAlertLocked(code)
	if action != profile.CloseDefault {
		if action == profile.CloseNotify && writeErr == nil {
			_ = c.writeAlertLocked(alertCloseNotify)
		}
		_, _ = c.flush()
		c.fatalClosed.Store(true)
		c.closeAfterAlert(action)
	}
	return c.out.setErrorLocked(&net.OpError{Op: "local error", Err: code})
}

func (c *Conn) closeAfterAlert(action profile.CloseAction) {
	if action == profile.CloseRST {
		if tcp, ok := c.conn.(interface{ SetLinger(int) error }); ok {
			_ = tcp.SetLinger(0)
		}
	} else if tcp, ok := c.conn.(interface{ CloseWrite() error }); ok && tcp.CloseWrite() == nil {
		// Closing a TCP socket with unread flight data can send a reset.
		// Send FIN first, then discard the peer's queued bytes while it
		// closes its side. An uncooperative peer cannot hold the socket.
		_ = c.conn.SetReadDeadline(time.Now().Add(time.Second))
		go func() {
			c.in.Lock()
			defer c.in.Unlock()
			_, _ = io.Copy(io.Discard, c.conn)
			_ = c.conn.Close()
		}()
		return
	}
	_ = c.conn.Close()
}

func handshakeDecodeFailure(msg handshakeMessage) profile.ErrorKind {
	switch m := msg.(type) {
	case *clientHelloMsg:
		if m.duplicateExtension {
			return profile.DuplicateExtension
		}
	case *serverHelloMsg:
		if m.duplicateExtension {
			return profile.DuplicateExtension
		}
		return profile.MalformedServerHello
	case *encryptedExtensionsMsg:
		if m.duplicateExtension {
			return profile.DuplicateExtension
		}
	}
	return 0
}

func (c *Conn) handleTruncatedServerHello(err error) error {
	if !c.isClient || !(errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
		return err
	}
	alerts, _ := c.alertPolicies()
	if _, enabled := alerts[profile.MalformedServerHello]; !enabled {
		return err
	}
	handshake := c.hand.Bytes()
	record := c.rawInput.Bytes()
	if (len(handshake) > 0 && handshake[0] == typeServerHello) ||
		(len(record) > recordHeaderLen && record[0] == byte(recordTypeHandshake) &&
			record[recordHeaderLen] == typeServerHello) {
		_ = c.sendProtocolAlert(profile.MalformedServerHello, alertDecodeError)
		return fmt.Errorf("tls: truncated ServerHello: %w", io.ErrUnexpectedEOF)
	}
	return err
}
