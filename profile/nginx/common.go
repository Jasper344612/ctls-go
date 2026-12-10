// Package nginx provides profiles for Nginx and its OpenSSL backend.
package nginx

import (
	"strings"
	"time"

	"ctls/profile"
)

func common() *profile.TLSServerProfile {
	return &profile.TLSServerProfile{
		Versions: []uint16{0x0304, 0x0303},
		// ngx_http_request.c:ngx_http_ssl_handshake selects the plaintext parser.
		PlainHTTPFallback: true,
		// ngx_event_openssl.c:ngx_ssl_handshake disables renegotiation.
		RejectClientRenegotiation: true,
		// ngx_event_openssl.c:ngx_ssl_ciphers enables server preference only
		// when configured. These are the HIGH suites supported by this engine.
		PreferredTLS12Ciphers: []uint16{
			0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc02b, 0xc02f,
			0xc023, 0xc027, 0xc00a, 0xc014, 0xc009, 0xc013,
			0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f,
		},
		PreferClientTLS12Ciphers: true,
		// ssl_sess.c:ssl_generate_session_id generates an ID when no ticket is expected.
		TLS12SessionIDSize: 32,
		// t1_lib.c:ecformats_default lists uncompressed and both compressed formats.
		TLS12PointFormats: []uint8{0, 1, 2},
		// statem_srvr.c:tls_early_post_process_client_hello delegates TLS 1.3
		// cipher selection to ssl3_choose_cipher.
		PreferClientTLS13Ciphers: true,
		TLS13CipherSuites:        []uint16{0x1302, 0x1303, 0x1301},
		// The groups supported by both this engine and OpenSSL's default list.
		SupportedGroups: []uint16{0x11ec, 0x001d, 0x0017, 0x0018, 0x0019},
		// ngx_http_request.c:ngx_http_ssl_handshake dispatches h2 when
		// negotiated. extensions.c:final_psk requires a usable PSK mode.
		ALPN:                         []string{"h2", "http/1.1"},
		PSKModes:                     []uint8{1},
		EncryptedExtensionOrder:      []uint16{0, 16},
		AckServerNameOnResume:        true,
		PreVersionAlertRecordVersion: 0x0303,
		// statem_srvr.c:ossl_statem_server13_write_transition emits tickets
		// after client Finished, with at most one on resumption.
		// ngx_event_openssl.c:ngx_ssl_session_cache sets the session timeout.
		Tickets: profile.TicketPolicy{
			Count: 2, Lifetime: 300 * time.Second, AfterClientFinished: true, Coalesce: true,
			LimitResumedTickets: true, ResumeCount: 1,
			SendWithoutPSKModes: true, NonceSize: 8, IdentitySize: 224,
		},
		Alerts: profile.AlertPolicy{
			// extensions.c:tls_collect_extensions rejects duplicate extensions.
			profile.DuplicateExtension: profile.AlertIllegalParameter,
			// rec_layer_s3.c:ssl3_read_bytes propagates fatal record-layer errors.
			profile.BadCiphertext: profile.AlertBadRecordMAC,
			// statem_srvr.c:tls_post_process_client_hello reports no shared cipher.
			profile.UnsupportedCipher: profile.AlertHandshakeFailure,
			profile.UnsupportedGroup:  profile.AlertHandshakeFailure,
		},
		Close: profile.ClosePolicy{
			// ngx_event_openssl.c:ngx_ssl_recv / ngx_ssl_shutdown suppress
			// close_notify on TLS errors and send it on a normal shutdown.
			OnServerClose: profile.CloseNotify,
			ByAlert: map[uint8]profile.CloseAction{
				profile.AlertIllegalParameter: profile.CloseFIN,
				profile.AlertBadRecordMAC:     profile.CloseFIN,
				profile.AlertHandshakeFailure: profile.CloseFIN,
			},
		},
		// ngx_event_openssl.c:ngx_ssl_create / ngx_ssl_send_chain use
		// NGX_SSL_BUFSIZE to coalesce writes; SSL_write can fill a TLS record.
		RecordSizing: profile.RecordSizingPolicy{
			InitialPayload: 16384, MaxPayload: 16384, FinalFlight: profile.FlightCoalesced,
		},
	}
}

func register(id, serverHeader string) {
	if err := profile.Register(profile.Profile{
		ID: id, Server: common(), H2Server: h2Server(), HTTP1Server: http1Server(serverHeader),
	}); err != nil {
		panic(err)
	}
}

func h2Server() *profile.H2ServerProfile {
	return &profile.H2ServerProfile{
		// ngx_http_v2.c:ngx_http_v2_send_settings and
		// ngx_http_v2_module.c:ngx_http_v2_merge_srv_conf.
		InitialSettings: []profile.H2Setting{
			{ID: 3, Value: 128},
			{ID: 4, Value: 65536},
			{ID: 5, Value: 16777215},
		},
		// ngx_http_v2.c:ngx_http_v2_init sends MAX_WINDOW - DEFAULT_WINDOW.
		InitialConnWindowUpdate: 2147418112,
		// ngx_http_v2_read_handler drains available reads before flushing.
		// A short window allows that ordering on a blocking net.Conn.
		InitialFlightReadWindow: 5 * time.Millisecond,
		// ngx_http_v2.c:ngx_http_v2_state_ping handles PING and skips ACK.
		AllowPingBeforeSettings: true, IgnoreUnsolicitedPingAck: true,
		// ngx_http_v2.c:ngx_http_v2_construct_request_line finalizes with 400.
		MissingMethodStatus: 400,
		// ngx_http_v2.c:ngx_http_v2_finalize_connection flushes GOAWAY.
		FastCloseOnError: true,
		// ngx_http_v2.c:ngx_http_v2_state_rst_stream ignores unknown non-zero stream IDs.
		IgnoreUnknownStreamRST: true,
		FlushHeadersBeforeData: true,
		// ngx_http_v2_header_filter uses static indexes and signals a zero
		// encoder table size after SETTINGS_HEADER_TABLE_SIZE.
		UseHPACKStaticTableOnly: true,
	}
}

func http1Server(server string) *profile.HTTP1ServerProfile {
	// ngx_http_special_response.c:ngx_http_send_special_response appends
	// ngx_http_error_full_tail to the selected page when server_tokens is on.
	tail := "<hr><center>" + server + "</center>\r\n</body>\r\n</html>\r\n"
	page := func(title, heading, extra string) string {
		return "<html>\r\n<head><title>" + title + "</title></head>\r\n<body>\r\n<center><h1>" +
			heading + "</h1></center>\r\n" + extra + tail
	}
	return &profile.HTTP1ServerProfile{
		// ngx_http_header_filter_module.c:ngx_http_header_filter.
		ServerHeader: server,
		HeaderOrder:  []string{"Server", "Date", "Content-Type", "Content-Length", "Connection"},
		ErrorPages: map[int]profile.HTTPErrorPage{
			400: {Status: 400, Body: page("400 Bad Request", "400 Bad Request", "")},
			404: {Status: 404, Body: page("404 Not Found", "404 Not Found", "")},
			// ngx_http_special_response_handler translates the internal 497 to 400.
			497: {Status: 400, Body: page("400 The plain HTTP request was sent to HTTPS port",
				"400 Bad Request", "<center>The plain HTTP request was sent to HTTPS port</center>\r\n")},
		},
		// ngx_http_special_response.c:ngx_http_send_special_response
		// appends ngx_http_msie_padding when the request's browser matches.
		BrowserErrorPagePadding: strings.Repeat("<!-- a padding to disable MSIE and Chrome friendly error page -->\r\n", 6),
		// ngx_http_request.c:ngx_http_process_request_header and
		// ngx_http_core_module.c:ngx_http_handler.
		RequireHost: true, RequireExplicitHTTP10KeepAlive: true,
	}
}
