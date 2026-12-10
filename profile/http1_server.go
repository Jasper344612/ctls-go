package profile

import (
	"maps"
	"slices"
)

// HTTPErrorPage is a pre-rendered special response. Status is the wire status.
type HTTPErrorPage struct {
	Status int
	Body   string
}

// HTTP1ServerProfile describes response serialization and request handling.
type HTTP1ServerProfile struct {
	ServerHeader                   string
	HeaderOrder                    []string
	ErrorPages                     map[int]HTTPErrorPage
	BrowserErrorPagePadding        string
	RequireHost                    bool
	RequireExplicitHTTP10KeepAlive bool
}

func (p *HTTP1ServerProfile) Clone() *HTTP1ServerProfile {
	if p == nil {
		return nil
	}
	c := *p
	c.HeaderOrder = slices.Clone(p.HeaderOrder)
	c.ErrorPages = maps.Clone(p.ErrorPages)
	return &c
}
