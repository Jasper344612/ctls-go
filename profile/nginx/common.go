// Package nginx provides TLS profiles for Nginx and its OpenSSL backend.
package nginx

import "ctls/profile"

func common() *profile.TLSServerProfile {
	return &profile.TLSServerProfile{
		Alerts: profile.AlertPolicy{
			profile.DuplicateExtension: profile.AlertIllegalParameter,
			profile.BadCiphertext:      profile.AlertBadRecordMAC,
		},
		Close: profile.ClosePolicy{
			ByAlert: map[uint8]profile.CloseAction{
				profile.AlertIllegalParameter: profile.CloseFIN,
				profile.AlertBadRecordMAC:     profile.CloseFIN,
			},
		},
	}
}
