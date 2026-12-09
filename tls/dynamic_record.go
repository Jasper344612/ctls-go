package tls

import "ctls/profile"

type recordSizer struct {
	records   int64
	bytesSent int64
}

func (s *recordSizer) next(p profile.RecordSizingPolicy) int {
	limit := p.MaxPayload
	if limit <= 0 || limit > maxPlaintext {
		limit = maxPlaintext
	}
	if p.BoostAfterBytes > 0 && s.bytesSent >= p.BoostAfterBytes {
		return limit
	}
	size := min(p.InitialPayload, limit)
	step := min(p.Step, limit)
	if step <= 0 || size == limit {
		return size
	}
	steps := s.records / int64(max(1, p.RecordsPerStep))
	if steps > int64((limit-size)/step) {
		return limit
	}
	s.records++
	return size + int(steps)*step
}

func (c *Conn) recordSizingPolicy() profile.RecordSizingPolicy {
	if c.isClient && c.config.ClientProfile != nil {
		return c.config.ClientProfile.RecordSizing
	}
	if !c.isClient && c.config.ServerProfile != nil {
		return c.config.ServerProfile.RecordSizing
	}
	return profile.RecordSizingPolicy{}
}

func (c *Conn) startFinalFlight() {
	c.buffering = true
	c.separateFlight = c.recordSizingPolicy().FinalFlight == profile.FlightSeparate
}
