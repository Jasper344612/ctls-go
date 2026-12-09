package chrome

import (
	"time"

	"ctls/profile"
)

func h2Common() *profile.H2ClientProfile {
	return &profile.H2ClientProfile{
		// http_network_session.cc:AddDefaultHttp2Settings and
		// http_network_session.h:kSpdyMaxHeader{Table,List}Size supply these
		// values. spdy_session.cc:SendInitialData omits protocol defaults.
		InitialSettings: []profile.H2Setting{
			{ID: 1, Value: 65536},
			{ID: 2, Value: 0},
			{ID: 4, Value: 6291456},
			{ID: 6, Value: 262144},
		},
		// spdy_session.cc:SendInitialData draws both high nibbles and a
		// uint32 value independently on each connection. The opt-in is
		// HttpNetworkSessionParams::enable_http2_settings_grease (.h).
		GREASESetting: profile.GREASESettingPolicy{
			IDBase: 0x0a0a, IDMask: 0xf0f0, RandomValue: true,
		},
		// http_network_session.cc:HttpNetworkSessionParams and
		// spdy_session.cc:SendInitialData: 15 MiB minus the initial 65535.
		InitialConnWindowUpdate: 15*1024*1024 - 65535,
		// spdy_session.cc:IncreaseRecvWindowSize and
		// spdy_stream.cc:IncreaseRecvWindowSize use strict > half. See
		// spdy_session.h:kDefaultTimeToBufferSmallWindowUpdates.
		FlowControl: profile.H2FlowControlPolicy{
			WindowUpdateThresholdRatio: 0.5,
			SmallUpdateInterval:        5 * time.Second,
		},
		// http_network_session.h:enable_spdy_ping_based_connection_checking
		// enables spdy_session.cc:MaybeSendPrefacePing and CheckPingStatus.
		Ping: profile.H2PingPolicy{IdleBeforeWrite: 10 * time.Second, HungInterval: 10 * time.Second},
		// spdy_http_utils.cc:CreateSpdyHeadersFromHttpRequest.
		PseudoHeaderOrder: []string{":method", ":authority", ":scheme", ":path"},
		// spdy_session.cc:CreateHeaders calls the priority dependency
		// state after spdy_http_utils.cc:ConvertRequestPriorityToSpdyPriority.
		// The pinned first navigation has weight 256 and an exclusive root.
		RequestPriority: &profile.H2Priority{StreamDep: 0, Exclusive: true, Weight: 255},
		// spdy_session.cc:SendInitialData enqueues one serialized write.
		CoalesceInitialFlight: true,
		// spdy_session.h:kInitialMaxConcurrentStreams and
		// spdy_session.cc:HandleSetting cap the peer's stream limit.
		InitialMaxConcurrentStreams: 100,
		MaxConcurrentStreams:        256,
		// spdy_session.cc:HandleSetting has no MAX_FRAME_SIZE case.
		// spdy_session.h:kMaxSpdyFrameChunkSize and
		// spdy_session.cc:CreateDataBuffer cap outgoing DATA at 16 KiB - 9.
		IgnorePeerMaxFrameSize: true,
		MaxDataFramePayload:    16*1024 - 9,
		Errors: profile.H2ErrorPolicy{
			// spdy_session.cc:OnPing, OnWindowUpdate and DoDrainSession.
			UnsolicitedPingAck: profile.H2GoAwayAndClose,
			ZeroWindowUpdate:   profile.H2GoAwayAndClose,
			// spdy_session.cc:OnSettings ACKs; HandleSetting ignores
			// MAX_FRAME_SIZE and returns early on an oversized initial window.
			InvalidSettings: map[uint16]profile.H2ErrorAction{
				2: profile.H2Ignore, // No ENABLE_PUSH case in HandleSetting.
				4: profile.H2Ignore,
				5: profile.H2Ignore,
			},
			// spdy_session.cc:OnGoAway, StartGoingAway, MaybeFinishGoingAway.
			OnGoAwayNoError: profile.H2DrainAcceptedStreams,
			// spdy_session.cc:OnRstStream closes the affected stream;
			// HTTP_1_1_REQUIRED is a connection-wide exception.
			OnStreamReset: profile.H2CloseOnHTTP11Required,
			// spdy_session.cc:DoDrainSession closes the socket after queued
			// writes. The local Chrome probes observe no TLS close_notify.
			Close: profile.CloseFIN,
		},
	}
}
