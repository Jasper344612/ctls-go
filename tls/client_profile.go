package tls

import (
	"crypto/ecdh"
	"crypto/fips140"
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
	order                []uint16
	shuffle              bool
	shuffleSeed          [32]byte
	permutation          []uint16
	leading, trailing    uint16
	alps                 profile.ALPSConfig
	rawExtensions        []profile.RawExtension
	padding              bool
	disableLegacyPadding bool
	retry                bool
}

func greaseValue(seed byte) uint16 {
	v := uint16(seed&0xf0) | 0x0a
	return v<<8 | v
}

// bsslExtensionIDs mirrors extensions.cc:kExtensions for the Chromium 133
// permutation domain. Unknown RawExtensions are added before shuffling.
var bsslExtensionIDs = []uint16{
	0, 0xfe0d, 23, 0xff01, 10, 11, 35, 16, 5, 13,
	13172, 18, 30032, 14, 51, 45, 42, 43, 44, 57,
	0xffa5, 27, 34, 17613, 17513, 47,
}

func extensionPermutation(seed [32]byte, raw []profile.RawExtension) []uint16 {
	ids := slices.Clone(bsslExtensionIDs)
	for _, ext := range raw {
		if !slices.Contains(ids, ext.Type) {
			ids = append(ids, ext.Type)
		}
	}
	rng := rand.New(rand.NewChaCha8(seed))
	for i := len(ids) - 1; i > 0; i-- {
		j := int(rng.Uint32() % uint32(i+1))
		ids[i], ids[j] = ids[j], ids[i]
	}
	return ids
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
			keys, err = profileClientKeyShares(hello, p.KeyShareGroups, p.IndependentKeyShares, c.config.rand())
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

	var seed, shuffleSeed [32]byte
	if _, err := io.ReadFull(c.config.rand(), seed[:]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(c.config.rand(), shuffleSeed[:]); err != nil {
		return nil, err
	}
	wire := &clientHelloProfileWire{
		alps: p.ALPS, order: slices.Clone(p.ExtensionOrder.Order),
		shuffle: p.ExtensionOrder.Shuffle, shuffleSeed: shuffleSeed,
		padding: c.quic == nil, rawExtensions: cloneProfileRawExtensions(p.RawExtensions),
		disableLegacyPadding: p.ExtensionOrder.DisableLegacyPadding,
	}
	if c.config.EncryptedClientHelloConfigList != nil {
		wire.rawExtensions = slices.DeleteFunc(wire.rawExtensions, func(ext profile.RawExtension) bool {
			return ext.Type == extensionEncryptedClientHello
		})
	}
	wire.permutation = extensionPermutation(shuffleSeed, wire.rawExtensions)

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
	if p.GREASE.SignatureScheme && len(hello.supportedSignatureAlgorithms) > 0 {
		hello.supportedSignatureAlgorithms = append(
			[]SignatureScheme{SignatureScheme(greaseValue(seed[5]))}, hello.supportedSignatureAlgorithms...)
	}
	if p.GREASE.KeyShare && maxVersion >= VersionTLS13 {
		hello.keyShares = append([]keyShare{{CurveID(greaseValue(seed[3])), []byte{0}}}, hello.keyShares...)
	}
	hello.profileWire = wire
	if c.config.EncryptedClientHelloConfigList == nil && len(p.ECHGREASE.PayloadSizes) != 0 && maxVersion >= VersionTLS13 {
		var choiceBytes [8]byte
		if _, err := io.ReadFull(c.config.rand(), choiceBytes[:]); err != nil {
			return nil, err
		}
		// BoringSSL encrypted_client_hello.cc:random_size uses a random
		// size_t modulo the inclusive four-bucket range.
		choice := int(binary.BigEndian.Uint64(choiceBytes[:]) % uint64(len(p.ECHGREASE.PayloadSizes)))
		ech, err := makeECHGREASE(c.config.rand(), p.ECHGREASE, choice)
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

func profileClientKeyShares(hello *clientHelloMsg, groups []uint16, independent bool, random io.Reader) (clientKeyShares, error) {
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
		if !independent {
			for _, share := range shares[1:] {
				fallbackKeys[share.group] = priv
			}
		}
	}
	if len(hello.keyShares) == 0 {
		return nil, errors.New("tls: TLS 1.3 client profile has no key shares")
	}
	return keys, nil
}

func makeECHGREASE(r io.Reader, p profile.ECHGREASEPolicy, choice int) ([]byte, error) {
	if choice < 0 || choice >= len(p.PayloadSizes) {
		return nil, errors.New("tls: invalid ECH GREASE size choice")
	}
	payloadSize := p.PayloadSizes[choice]
	if p.EncapsulationSize != 32 || payloadSize <= 0 ||
		payloadSize > 0xffff-10-p.EncapsulationSize {
		return nil, errors.New("tls: invalid ECH GREASE sizes")
	}
	var configID [1]byte
	if _, err := io.ReadFull(r, configID[:]); err != nil {
		return nil, err
	}
	// BoringSSL encrypted_client_hello.cc:setup_ech_grease emits an
	// X25519 public key, not arbitrary 32-byte payload data.
	encKey, err := ecdh.X25519().GenerateKey(r)
	if err != nil {
		return nil, err
	}
	payload := make([]byte, payloadSize)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	var b cryptobyte.Builder
	b.AddUint8(uint8(outerECHExt))
	b.AddUint16(p.KDF)
	b.AddUint16(p.AEAD)
	b.AddUint8(configID[0])
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(encKey.PublicKey().Bytes())
	})
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(payload)
	})
	return b.Bytes()
}

func cloneProfileRawExtensions(in []profile.RawExtension) []profile.RawExtension {
	out := make([]profile.RawExtension, len(in))
	for i, ext := range in {
		out[i] = profile.RawExtension{Type: ext.Type, Data: slices.Clone(ext.Data)}
	}
	return out
}

func (w *clientHelloProfileWire) marshalExtensions(encoded []byte, algorithms []uint16, headerLen int, echInner bool) ([]byte, error) {
	type extension struct {
		id   uint16
		data []byte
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
		data, err := b.Bytes()
		if err != nil {
			return nil, err
		}
		extensions = append(extensions, extension{id: extensionCompressCertificate, data: data})
	}
	for _, raw := range w.rawExtensions {
		extensions = append(extensions, extension{id: raw.Type, data: slices.Clone(raw.Data)})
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
		data, err := b.Bytes()
		if err != nil {
			return nil, err
		}
		extensions = append(extensions, extension{id: w.alps.CodePoint, data: data})
	}
	seen := make(map[uint16]bool, len(extensions)+2)
	for _, ext := range extensions {
		if seen[ext.id] {
			return nil, fmt.Errorf("tls: duplicate ClientHello extension %d", ext.id)
		}
		seen[ext.id] = true
	}
	if echInner && seen[extensionECHOuterExtensions] {
		return nil, errors.New("tls: profile extension conflicts with ech_outer_extensions")
	}
	if w.padding && seen[profile.ExtensionPadding] {
		return nil, errors.New("tls: raw padding extension conflicts with automatic padding")
	}
	if w.leading != 0 && (seen[w.leading] || w.leading == extensionPreSharedKey) {
		return nil, errors.New("tls: leading GREASE extension conflicts with another extension")
	}
	if w.trailing != 0 && (seen[w.trailing] || w.trailing == extensionPreSharedKey || w.trailing == w.leading) {
		return nil, errors.New("tls: trailing GREASE extension conflicts with another extension")
	}

	var b cryptobyte.Builder
	encodedLen := 0
	lastWasEmpty := false
	write := func(id uint16, data []byte) {
		b.AddUint16(id)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(data) })
		encodedLen += 4 + len(data)
		lastWasEmpty = len(data) == 0
	}
	if w.leading != 0 {
		write(w.leading, nil)
	}
	if w.shuffle {
		// Keep the full registry permutation across HRR, including extensions
		// only introduced by the retry (e.g. cookie).
		remaining := make(map[uint16]extension, len(extensions))
		for _, ext := range extensions {
			remaining[ext.id] = ext
		}
		ordered := make([]extension, 0, len(extensions))
		for _, id := range w.permutation {
			if ext, ok := remaining[id]; ok {
				ordered = append(ordered, ext)
				delete(remaining, id)
			}
		}
		for _, ext := range extensions {
			if _, ok := remaining[ext.id]; ok {
				ordered = append(ordered, ext)
				delete(remaining, ext.id)
			}
		}
		extensions = ordered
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

	if w.padding && !w.retry && !echInner {
		paddingLen := 0
		currentLen := headerLen + encodedLen + extensionWireLen(psk)
		// Match extensions.cc:ssl_add_clienthello_tlsext, including its
		// non-empty final-extension workaround when there is no PSK.
		if lastWasEmpty && len(psk) == 0 {
			paddingLen = 1
			currentLen += 5
		}
		if !w.disableLegacyPadding && currentLen > 0xff && currentLen < 0x200 {
			if paddingLen != 0 {
				currentLen -= 5
			}
			paddingLen = 0x200 - currentLen
			if paddingLen >= 5 {
				paddingLen -= 4
			} else {
				paddingLen = 1
			}
		}
		if paddingLen != 0 {
			write(profile.ExtensionPadding, make([]byte, paddingLen))
		}
	}
	if psk != nil {
		// BoringSSL extensions.cc:ssl_add_clienthello_tlsext always places
		// pre_shared_key after padding and every other extension.
		write(extensionPreSharedKey, psk)
	}
	return b.Bytes()
}

func extensionWireLen(data []byte) int {
	if data == nil {
		return 0
	}
	return 4 + len(data)
}
