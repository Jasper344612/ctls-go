// Package chrome provides protocol profiles for Chromium releases.
package chrome

import "ctls/profile"

func common() *profile.TLSClientProfile {
	return &profile.TLSClientProfile{
		// BoringSSL handshake_client.cc, tls13_client.cc, and tls_record.cc
		// provide the protocol-alert defaults; profile policy keeps these
		// mappings independent of engine version branches.
		Alerts: profile.AlertPolicy{
			profile.CertificateRejected:           profile.AlertCertificateUnknown,
			profile.MalformedServerHello:          profile.AlertDecodeError,
			profile.UnsolicitedALPN:               profile.AlertIllegalParameter,
			profile.DuplicateExtension:            profile.AlertDecodeError,
			profile.BadCiphertext:                 profile.AlertBadRecordMAC,
			profile.UnsupportedVersion:            profile.AlertProtocolVersion,
			profile.UnsupportedGroup:              profile.AlertIllegalParameter,
			profile.UnsupportedSignature:          profile.AlertIllegalParameter,
			profile.InvalidExtension:              profile.AlertUnsupportedExtension,
			profile.InvalidHelloRetryRequest:      profile.AlertIllegalParameter,
			profile.RepeatedHelloRetryRequest:     profile.AlertUnexpectedMessage,
			profile.MissingExtension:              profile.AlertMissingExtension,
			profile.GenericAlertIllegalParameter:  profile.AlertIllegalParameter,
			profile.GenericAlertDecodeError:       profile.AlertDecodeError,
			profile.GenericAlertUnexpectedMessage: profile.AlertUnexpectedMessage,
		},
		Close: profile.ClosePolicy{
			ByAlert: map[uint8]profile.CloseAction{
				profile.AlertBadRecordMAC:       profile.CloseFIN,
				profile.AlertCertificateUnknown: profile.CloseFIN,
				profile.AlertIllegalParameter:   profile.CloseFIN,
				profile.AlertDecodeError:        profile.CloseFIN,
			},
		},
		// Chromium ssl_client_socket_impl.cc:DoPayloadWrite calls SSL_write;
		// BoringSSL tls_record.cc:tls_seal_record caps plaintext at 16 KiB and
		// has no adaptive growth or idle-time decay state machine.
		RecordSizing: profile.RecordSizingPolicy{
			InitialPayload: 16384, MaxPayload: 16384,
			FinalFlight: profile.FlightCoalesced,
		},
		ExtensionOrder: profile.ExtensionOrderPolicy{Shuffle: true},
		// Ref: boringssl/ssl/tls13_both.cc:tls13_add_key_update and s3_pkt.cc:do_tls_write.
		KeyUpdate: profile.KeyUpdatePolicy{DeferResponseUntilWrite: true},
	}
}
