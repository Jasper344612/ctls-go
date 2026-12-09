package nginx

import (
	"ctls/profile"
	"time"
)

const V131OpenSSL35ID = "nginx/1.31-openssl3.5"

// V131OpenSSL35 returns a fresh seed profile for Nginx 1.31.10 / OpenSSL 3.5.9.
func V131OpenSSL35() *profile.TLSServerProfile {
	p := common()
	p.Versions = []uint16{0x0304, 0x0303}
	p.PSKModes = []uint8{1}
	p.Tickets = profile.TicketPolicy{Count: 2, Lifetime: 300 * time.Second}
	p.RecordSizing = profile.RecordSizingPolicy{
		InitialPayload: 1400, Step: 1400, MaxPayload: 16384,
		FinalFlight: profile.FlightCoalesced,
	}
	return p
}

func init() {
	if err := profile.Register(profile.Profile{ID: V131OpenSSL35ID, Server: V131OpenSSL35()}); err != nil {
		panic(err)
	}
}
