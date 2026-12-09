package tls

import (
	"bytes"
	"crypto/fips140"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"

	"ctls/profile"

	"golang.org/x/crypto/cryptobyte"
)

const extensionCompressCertificate = profile.ExtensionCompressCertificate

type clientKeyShares map[CurveID]*keySharePrivateKeys

// clientHelloProfileWire is generated once and reused for both ClientHellos.
// In particular a retry never reshuffles or changes existing GREASE values.
type clientHelloProfileWire struct {
	order             []uint16
	shuffle           bool
	shuffleSeed       [32]byte
	leading, trailing uint16
	alps              profile.ALPSConfig
}

func greaseValue(seed byte) uint16 {
	v := uint16(seed&0xf0) | 0x0a
	return v<<8 | v
}

func (c *Conn) applyClientProfile(hello *clientHelloMsg, maxVersion uint16) (clientKeyShares, error) {
	p := c.config.ClientProfile
	if p.Versions != nil {
		versions := hello.supportedVersions
		hello.supportedVersions = nil
		for _, version := range p.Versions {
			if slices.Contains(versions, version) && !slices.Contains(hello.supportedVersions, version) {
				hello.supportedVersions = append(hello.supportedVersions, version)
			}
		}
	}
	if p.CipherSuites != nil {
		hello.cipherSuites = slices.DeleteFunc(slices.Clone(p.CipherSuites), func(id uint16) bool {
			if cipherSuiteTLS13ByID(id) != nil {
				return maxVersion < VersionTLS13 || (fips140.Enabled() && !slices.Contains(allowedCipherSuitesTLS13FIPS, id))
			}
			suite := cipherSuiteByID(id)
			return suite == nil || (maxVersion < VersionTLS12 && suite.flags&suiteTLS12 != 0) ||
				(fips140.Enabled() && !slices.Contains(allowedCipherSuitesFIPS, id))
		})
	}
	if len(hello.cipherSuites) == 0 {
		return nil, errors.New("tls: client profile has no usable cipher suites")
	}
	if p.SupportedGroups != nil {
		hello.supportedCurves = nil
		for _, id := range p.SupportedGroups {
			group := CurveID(id)
			if !slices.Contains(curvePreferenceOrder(), group) ||
				(maxVersion < VersionTLS13 && isTLS13OnlyKeyExchange(group)) ||
				(fips140.Enabled() && !slices.Contains(allowedCurvePreferencesFIPS, group)) {
				continue
			}
			hello.supportedCurves = append(hello.supportedCurves, group)
		}
	}

	if p.SignatureSchemes != nil {
		hello.supportedSignatureAlgorithms = nil
		hello.supportedSignatureAlgorithmsCert = nil
		for _, id := range p.SignatureSchemes {
			scheme := SignatureScheme(id)
			if !fips140.Enabled() || slices.Contains(allowedSignatureAlgorithmsFIPS, scheme) {
				hello.supportedSignatureAlgorithms = append(hello.supportedSignatureAlgorithms, scheme)
			}
		}
	}
	hello.certificateCompression = slices.Clone(p.CertificateCompression)
	for _, algorithm := range hello.certificateCompression {
		if algorithm != profile.CertificateCompressionBrotli {
			return nil, fmt.Errorf("tls: unsupported certificate compression algorithm %d", algorithm)
		}
	}

	var keys clientKeyShares
	if maxVersion >= VersionTLS13 {
		var err error
		if p.KeyShareGroups == nil {
			keys, err = defaultClientKeyShares(hello, c.config.rand())
		} else {
			keys, err = profileClientKeyShares(hello, p.KeyShareGroups, c.config.rand())
		}
		if err != nil {
			return nil, err
		}
		hello.pskModes = slices.Clone(p.PSKModes)
	}
	if extensions := p.CompatibilityExtensions; extensions != nil {
		hello.ocspStapling = slices.Contains(extensions, extensionStatusRequest)
		hello.scts = slices.Contains(extensions, extensionSCT)
		hello.secureRenegotiationSupported = slices.Contains(extensions, extensionRenegotiationInfo)
		hello.extendedMasterSecret = slices.Contains(extensions, extensionExtendedMasterSecret)
		hello.ticketSupported = slices.Contains(extensions, extensionSessionTicket)
		if !slices.Contains(extensions, extensionSupportedPoints) {
			hello.supportedPoints = nil
		}
	}
	for _, proto := range p.ALPS.Protocols {
		if !slices.Contains(hello.alpnProtocols, proto) {
			return nil, fmt.Errorf("tls: ALPS protocol %q is missing from ALPN", proto)
		}
	}

	var seed [32]byte
	if _, err := io.ReadFull(c.config.rand(), seed[:]); err != nil {
		return nil, err
	}
	random := rand.New(rand.NewChaCha8(seed))
	wire := &clientHelloProfileWire{
		alps: p.ALPS, order: p.ExtensionOrder.Order,
		shuffle: p.ExtensionOrder.Shuffle, shuffleSeed: seed,
	}

	if p.GREASE.LeadingExtension {
		wire.leading = greaseValue(seed[0])
	}
	if p.GREASE.TrailingExtension {
		wire.trailing = greaseValue(seed[1])
		if wire.trailing == wire.leading {
			wire.trailing ^= 0x1010
		}
	}
	if p.GREASE.CipherSuite {
		hello.cipherSuites = append([]uint16{greaseValue(seed[2])}, hello.cipherSuites...)
	}
	if p.GREASE.SupportedGroup {
		hello.supportedCurves = append([]CurveID{CurveID(greaseValue(seed[3]))}, hello.supportedCurves...)
	}
	if p.GREASE.SupportedVersion {
		hello.supportedVersions = append([]uint16{greaseValue(seed[4])}, hello.supportedVersions...)
	}
	if p.GREASE.KeyShare && maxVersion >= VersionTLS13 {
		hello.keyShares = append([]keyShare{{CurveID(greaseValue(seed[3])), []byte{0}}}, hello.keyShares...)
	}
	hello.profileWire = wire
	if len(p.ECHGREASE.PayloadSizes) != 0 && maxVersion >= VersionTLS13 {
		ech, err := makeECHGREASE(c.config.rand(), p.ECHGREASE, random.IntN(len(p.ECHGREASE.PayloadSizes)))
		if err != nil {
			return nil, err
		}
		hello.encryptedClientHello = ech
	}
	return keys, nil
}

func defaultClientKeyShares(hello *clientHelloMsg, random io.Reader) (clientKeyShares, error) {
	if len(hello.supportedCurves) == 0 {
		return nil, errors.New("tls: no supported key exchange methods (CurveIDs)")
	}
	ke, err := keyExchangeForCurveID(hello.supportedCurves[0])
	if err != nil {
		return nil, err
	}
	priv, shares, err := ke.keyShares(random)
	if err != nil {
		return nil, err
	}
	keys := make(clientKeyShares, len(shares))
	for _, share := range shares {
		if slices.Contains(hello.supportedCurves, share.group) {
			hello.keyShares = append(hello.keyShares, share)
			keys[share.group] = priv
		}
	}
	return keys, nil
}

func profileClientKeyShares(hello *clientHelloMsg, groups []uint16, random io.Reader) (clientKeyShares, error) {
	keys := make(clientKeyShares)
	fallbackKeys := make(clientKeyShares)
	for _, id := range groups {
		group := CurveID(id)
		if !slices.Contains(hello.supportedCurves, group) {
			return nil, fmt.Errorf("tls: key share group %v is not enabled by the client profile", group)
		}
		if slices.ContainsFunc(hello.keyShares, func(share keyShare) bool { return share.group == group }) {
			return nil, fmt.Errorf("tls: duplicate key share group %v", group)
		}
		// A hybrid exchange can supply its classical share without
		// generating another key. Only emit it if declared by the profile.
		if priv := fallbackKeys[group]; priv != nil {
			hello.keyShares = append(hello.keyShares, keyShare{group, priv.ecdhe.PublicKey().Bytes()})
			keys[group] = priv
			continue
		}
		keyExchange, err := keyExchangeForCurveID(group)
		if err != nil {
			return nil, err
		}
		priv, shares, err := keyExchange.keyShares(random)
		if err != nil {
			return nil, err
		}
		hello.keyShares = append(hello.keyShares, shares[0])
		keys[group] = priv
		for _, share := range shares[1:] {
			fallbackKeys[share.group] = priv
		}
	}
	if len(hello.keyShares) == 0 {
		return nil, errors.New("tls: TLS 1.3 client profile has no key shares")
	}
	return keys, nil
}

func makeECHGREASE(r io.Reader, p profile.ECHGREASEPolicy, choice int) ([]byte, error) {
	payloadSize := p.PayloadSizes[choice]
	if p.EncapsulationSize <= 0 || payloadSize <= 0 ||
		p.EncapsulationSize > 0xffff-10 || payloadSize > 0xffff-10-p.EncapsulationSize {
		return nil, errors.New("tls: invalid ECH GREASE sizes")
	}
	entropy := make([]byte, 1+p.EncapsulationSize+payloadSize)
	if _, err := io.ReadFull(r, entropy); err != nil {
		return nil, err
	}
	var b cryptobyte.Builder
	b.AddUint8(uint8(outerECHExt))
	b.AddUint16(p.KDF)
	b.AddUint16(p.AEAD)
	b.AddUint8(entropy[0])
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(entropy[1 : 1+p.EncapsulationSize])
	})
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(entropy[1+p.EncapsulationSize:])
	})
	return b.Bytes()
}

func (w *clientHelloProfileWire) marshalExtensions(encoded []byte, algorithms []uint16) ([]byte, error) {
	type extension struct {
		id   uint16
		data []byte
		rank [sha256.Size]byte
	}

	var extensions []extension
	for input := cryptobyte.String(encoded); !input.Empty(); {
		var ext extension
		if !input.ReadUint16(&ext.id) || !readUint16LengthPrefixed(&input, &ext.data) {
			return nil, errors.New("tls: malformed local ClientHello extension")
		}
		extensions = append(extensions, ext)
	}
	if len(algorithms) > 0 {
		var b cryptobyte.Builder
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, algorithm := range algorithms {
				b.AddUint16(algorithm)
			}
		})
		encoded, err := b.Bytes()
		if err != nil {
			return nil, err
		}
		extensions = append(extensions, extension{id: extensionCompressCertificate, data: encoded})
	}
	if len(w.alps.Protocols) > 0 {
		if w.alps.CodePoint == 0 || w.alps.CodePoint == extensionPreSharedKey ||
			w.alps.CodePoint == w.leading || w.alps.CodePoint == w.trailing ||
			slices.ContainsFunc(extensions, func(e extension) bool { return e.id == w.alps.CodePoint }) {
			return nil, errors.New("tls: conflicting ALPS extension codepoint")
		}
		var b cryptobyte.Builder
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, protocol := range w.alps.Protocols {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddBytes([]byte(protocol))
				})
			}
		})
		encoded, err := b.Bytes()
		if err != nil {
			return nil, err
		}
		extensions = append(extensions, extension{id: w.alps.CodePoint, data: encoded})
	}

	var b cryptobyte.Builder
	write := func(id uint16, data []byte) {
		b.AddUint16(id)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(data) })
	}
	if w.leading != 0 {
		write(w.leading, nil)
	}
	if w.shuffle {
		// Assign a stable random rank to each extension. An HRR can add
		// Cookie or omit PSK without changing the relative order of the rest.
		var input [34]byte
		copy(input[:32], w.shuffleSeed[:])
		for i := range extensions {
			binary.BigEndian.PutUint16(input[32:], extensions[i].id)
			extensions[i].rank = sha256.Sum256(input[:])
		}
		slices.SortFunc(extensions, func(a, b extension) int { return bytes.Compare(a.rank[:], b.rank[:]) })
	} else {
		for _, id := range w.order {
			if id == extensionPreSharedKey {
				continue
			}
			for i, ext := range extensions {
				if ext.id == id {
					write(ext.id, ext.data)
					extensions = slices.Delete(extensions, i, i+1)
					break
				}
			}
		}
	}

	var psk []byte
	for _, ext := range extensions {
		if ext.id == extensionPreSharedKey {
			psk = ext.data
		} else {
			write(ext.id, ext.data)
		}
	}
	if w.trailing != 0 {
		write(w.trailing, []byte{0})
	}
	if psk != nil {
		write(extensionPreSharedKey, psk)
	}
	return b.Bytes()
}
