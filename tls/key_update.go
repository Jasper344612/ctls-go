package tls

import (
	"errors"
	"net"
)

// SendKeyUpdate changes the TLS 1.3 write keys. If requestPeer is true, it
// also asks the peer to change its write keys. Read processes the reply.
func (c *Conn) SendKeyUpdate(requestPeer bool) error {
	if !c.beginWrite() {
		return net.ErrClosed
	}
	defer c.activeCall.Add(-2)
	if err := c.Handshake(); err != nil {
		return err
	}

	c.out.Lock()
	defer c.out.Unlock()
	if c.out.err != nil {
		return c.out.err
	}
	if c.closeNotifySent {
		return errShutdown
	}
	suite := cipherSuiteTLS13ByID(c.cipherSuite)
	if c.vers != VersionTLS13 || c.quic != nil || suite == nil {
		return errors.New("tls: KeyUpdate requires a TLS 1.3 stream connection")
	}
	c.keyUpdatePending = false
	return c.out.setErrorLocked(c.writeKeyUpdateLocked(suite, requestPeer))
}

func (c *Conn) deferKeyUpdateResponse() bool {
	return c.isClient && c.config != nil && c.config.ClientProfile != nil &&
		c.config.ClientProfile.KeyUpdate.DeferResponseUntilWrite
}

func (c *Conn) flushPendingKeyUpdateLocked() error {
	if !c.keyUpdatePending {
		return nil
	}
	c.keyUpdatePending = false
	suite := cipherSuiteTLS13ByID(c.cipherSuite)
	if c.vers != VersionTLS13 || c.quic != nil || suite == nil {
		return nil
	}
	return c.writeKeyUpdateLocked(suite, false)
}

func (c *Conn) writeKeyUpdateLocked(suite *cipherSuiteTLS13, requestPeer bool) error {
	msg := keyUpdateMsg{updateRequested: requestPeer}
	data, err := msg.marshal()
	if err != nil {
		return err
	}
	if _, err := c.writeRecordLocked(recordTypeHandshake, data); err != nil {
		return err
	}
	c.setWriteTrafficSecret(suite, QUICEncryptionLevelApplication, suite.nextTrafficSecret(c.out.trafficSecret))
	return nil
}
