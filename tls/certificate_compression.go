package tls

import (
	"bytes"
	"errors"
	"io"

	"ctls/profile"

	"github.com/andybalholm/brotli"
	"golang.org/x/crypto/cryptobyte"
)

const certificateCompressionBrotli = profile.CertificateCompressionBrotli

// compressedCertificateMsg implements RFC 8879. Its wire encoding, rather
// than the decompressed Certificate, enters the handshake transcript.
type compressedCertificateMsg struct {
	algorithm          uint16
	uncompressedLength uint32
	compressed         []byte
}

func (m *compressedCertificateMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(typeCompressedCertificate)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(m.algorithm)
		b.AddUint24(m.uncompressedLength)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(m.compressed)
		})
	})
	return b.Bytes()
}

func (m *compressedCertificateMsg) unmarshal(data []byte) bool {
	s := cryptobyte.String(data)
	return s.Skip(4) &&
		s.ReadUint16(&m.algorithm) &&
		s.ReadUint24(&m.uncompressedLength) &&
		readUint24LengthPrefixed(&s, &m.compressed) &&
		len(m.compressed) > 0 && s.Empty()
}

func (m *compressedCertificateMsg) decompress() (*certificateMsgTLS13, error) {
	if m.algorithm != certificateCompressionBrotli ||
		m.uncompressedLength == 0 || m.uncompressedLength > maxHandshakeCertificateMsg {
		return nil, errors.New("tls: invalid compressed certificate parameters")
	}

	reader := brotli.NewReader(bytes.NewReader(m.compressed))
	body, err := io.ReadAll(io.LimitReader(reader, int64(m.uncompressedLength)+1))
	if err != nil || len(body) != int(m.uncompressedLength) {
		return nil, errors.New("tls: invalid compressed certificate length or encoding")
	}

	data := []byte{typeCertificate, byte(m.uncompressedLength >> 16), byte(m.uncompressedLength >> 8), byte(m.uncompressedLength)}
	data = append(data, body...)
	cert := new(certificateMsgTLS13)
	if !cert.unmarshal(data) {
		return nil, errors.New("tls: malformed decompressed certificate")
	}
	return cert, nil
}

func compressCertificate(msg *certificateMsgTLS13) (handshakeMessage, error) {
	raw, err := msg.marshal()
	if err != nil {
		return nil, err
	}
	body := raw[4:]
	var compressed bytes.Buffer
	writer := brotli.NewWriter(&compressed)
	if _, err := writer.Write(body); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	// The CompressedCertificate body has eight bytes of framing.
	if compressed.Len()+8 >= len(body) {
		return msg, nil
	}
	return &compressedCertificateMsg{
		algorithm:          certificateCompressionBrotli,
		uncompressedLength: uint32(len(body)),
		compressed:         compressed.Bytes(),
	}, nil
}
