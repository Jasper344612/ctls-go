package tls

import (
	"crypto/fips140"
	"slices"
	"time"
)

func (c *Config) serverALPN() []string {
	if c.ServerProfile != nil && c.ServerProfile.ALPN != nil {
		return c.ServerProfile.ALPN
	}
	return c.NextProtos
}

// PlainHTTPOnTLSError hands the bytes already consumed by TLS to the HTTP parser.
type PlainHTTPOnTLSError struct {
	Prefix []byte
}

func (*PlainHTTPOnTLSError) Error() string { return "tls: first record is not a TLS handshake" }

func (c *Config) serverCipherSuites(peer []uint16, aesPreferred bool) []uint16 {
	p := c.ServerProfile
	if p == nil {
		return c.cipherSuites(aesPreferred)
	}
	allowed := p.CipherSuites
	if allowed == nil {
		allowed = p.PreferredTLS12Ciphers
	}
	if allowed == nil {
		allowed = c.cipherSuites(aesPreferred)
	}
	return serverCipherOrder(allowed, peer, p.PreferClientTLS12Ciphers, func(id uint16) bool {
		return cipherSuiteByID(id) != nil && (!fips140.Enabled() || slices.Contains(allowedCipherSuitesFIPS, id))
	})
}

func (c *Config) serverTLS13CipherSuites(defaults, peer []uint16) []uint16 {
	p := c.ServerProfile
	if p == nil {
		return defaults
	}
	allowed := p.CipherSuites
	if allowed == nil {
		allowed = p.TLS13CipherSuites
	}
	if allowed == nil {
		allowed = defaults
	}
	return serverCipherOrder(allowed, peer, p.PreferClientTLS13Ciphers, func(id uint16) bool {
		return cipherSuiteTLS13ByID(id) != nil && (!fips140.Enabled() || slices.Contains(allowedCipherSuitesTLS13FIPS, id))
	})
}

func serverCipherOrder(allowed, peer []uint16, preferClient bool, supported func(uint16) bool) []uint16 {
	if !preferClient || peer == nil {
		return slices.DeleteFunc(slices.Clone(allowed), func(id uint16) bool { return !supported(id) })
	}
	var ordered []uint16
	for _, id := range peer {
		if slices.Contains(allowed, id) && supported(id) {
			ordered = append(ordered, id)
		}
	}
	return ordered
}

func (c *Config) serverCurvePreferences(version uint16) []CurveID {
	if c.ServerProfile == nil || c.ServerProfile.SupportedGroups == nil {
		return c.curvePreferences(version)
	}
	groups := make([]CurveID, 0, len(c.ServerProfile.SupportedGroups))
	for _, id := range c.ServerProfile.SupportedGroups {
		if group := CurveID(id); c.supportsServerCurve(version, group) {
			groups = append(groups, group)
		}
	}
	return groups
}

func (c *Config) supportsServerCurve(version uint16, group CurveID) bool {
	if c == nil || c.ServerProfile == nil || c.ServerProfile.SupportedGroups == nil {
		return c.supportsCurve(version, group)
	}
	return slices.Contains(c.ServerProfile.SupportedGroups, uint16(group)) &&
		slices.Contains(curvePreferenceOrder(), group) &&
		(!fips140.Enabled() || slices.Contains(allowedCurvePreferencesFIPS, group)) &&
		(version >= VersionTLS13 || !isTLS13OnlyKeyExchange(group))
}

func (c *Config) serverSignatureSchemes(peer []SignatureScheme) []SignatureScheme {
	if c.ServerProfile == nil || c.ServerProfile.SignatureSchemes == nil {
		return peer
	}
	schemes := make([]SignatureScheme, 0, len(peer))
	for _, scheme := range peer {
		if slices.Contains(c.ServerProfile.SignatureSchemes, uint16(scheme)) {
			schemes = append(schemes, scheme)
		}
	}
	return schemes
}

func (c *Config) serverAcceptsDHEPSK() bool {
	return c.ServerProfile == nil || c.ServerProfile.PSKModes == nil ||
		slices.Contains(c.ServerProfile.PSKModes, pskModeDHE)
}

func (c *Config) serverTicketLifetime() time.Duration {
	if c.ServerProfile != nil {
		return min(c.ServerProfile.Tickets.Lifetime.Truncate(time.Second), maxSessionTicketLifetime)
	}
	return maxSessionTicketLifetime
}
