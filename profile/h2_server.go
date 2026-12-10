package profile

import "slices"

// H2ServerProfile describes the server's HTTP/2 preface and error handling.
type H2ServerProfile struct {
	InitialSettings          []H2Setting
	InitialConnWindowUpdate  uint32
	AllowPingBeforeSettings  bool
	IgnoreUnsolicitedPingAck bool
	MissingMethodStatus      int
	FastCloseOnError         bool
	IgnoreUnknownStreamRST   bool
}

func (p *H2ServerProfile) Clone() *H2ServerProfile {
	if p == nil {
		return nil
	}
	c := *p
	c.InitialSettings = slices.Clone(p.InitialSettings)
	return &c
}
