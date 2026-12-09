// Package chrome provides TLS profiles for Chromium releases.
package chrome

import "ctls/profile"

func common() *profile.TLSClientProfile {
	return &profile.TLSClientProfile{
		Alerts: profile.AlertPolicy{
			profile.CertificateRejected:  profile.AlertCertificateUnknown,
			profile.MalformedServerHello: profile.AlertDecodeError,
			profile.UnsolicitedALPN:      profile.AlertIllegalParameter,
			profile.DuplicateExtension:   profile.AlertDecodeError,
			profile.BadCiphertext:        profile.AlertBadRecordMAC,
		},
		Close: profile.ClosePolicy{
			ByAlert: map[uint8]profile.CloseAction{
				profile.AlertBadRecordMAC:       profile.CloseFIN,
				profile.AlertCertificateUnknown: profile.CloseFIN,
				profile.AlertIllegalParameter:   profile.CloseFIN,
				profile.AlertDecodeError:        profile.CloseFIN,
			},
		},
		RecordSizing: profile.RecordSizingPolicy{
			InitialPayload: 1369, Step: 1369, MaxPayload: 16384,
			FinalFlight: profile.FlightCoalesced,
		},
		ExtensionOrder: profile.ExtensionOrderPolicy{Shuffle: true},
	}
}
