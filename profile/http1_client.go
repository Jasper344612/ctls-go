package profile

import "slices"

// HTTP1ClientProfile describes the wire order and spelling of HTTP/1.1
// request headers. Unlisted headers follow the listed headers.
type HTTP1ClientProfile struct {
	HeaderOrder []string
}

func (p *HTTP1ClientProfile) Clone() *HTTP1ClientProfile {
	if p == nil {
		return nil
	}
	return &HTTP1ClientProfile{HeaderOrder: slices.Clone(p.HeaderOrder)}
}
