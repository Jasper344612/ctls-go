package h2

import (
	"fmt"
	"io"
	"net"
	"slices"
	"strings"

	"ctls/profile"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type OrderedHeader = profile.H2Header

// Request describes one HTTP/2 request. Authority is the host and optional
// port; Path includes the query string. CONNECT requires an explicit port.
// Body is sent as supplied and must remain immutable until the stream ends.
type Request struct {
	Method, Scheme, Authority, Path string
	Headers                         []OrderedHeader
	OmitDefaultHeaders              bool
	Body                            []byte
}

// Response is returned once final headers arrive. Read Body to EOF or close
// it when finished. Encoded content is delivered without decompression.
type Response struct {
	StatusCode int
	Headers    []OrderedHeader
	EarlyHints [][]OrderedHeader
	Body       io.ReadCloser
	stream     *stream
}

// Trailers returns the ordered trailers received so far. They are complete
// after Body returns EOF.
func (r *Response) Trailers() []OrderedHeader {
	s := r.stream
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()
	return slices.Clone(s.trailers)
}

var defaultPseudoOrder = [...]string{":method", ":authority", ":scheme", ":path"}

func requestHeaders(p *profile.H2ClientProfile, req *Request) ([]OrderedHeader, error) {
	if req == nil {
		return nil, fmt.Errorf("h2: nil request")
	}
	method, scheme, path := req.Method, req.Scheme, req.Path
	if method == "" {
		method = "GET"
	}
	if scheme == "" {
		scheme = "https"
	}
	if path == "" {
		path = "/"
	}
	if !validToken(method) || req.Authority == "" || !validHeaderValue(req.Authority) {
		return nil, fmt.Errorf("h2: invalid method or authority")
	}
	if method == "CONNECT" {
		if host, port, err := net.SplitHostPort(req.Authority); err != nil || host == "" || port == "" {
			return nil, fmt.Errorf("h2: CONNECT authority requires a host and port")
		}
	}
	if method != "CONNECT" && ((scheme != "http" && scheme != "https") || !validHeaderValue(path)) {
		return nil, fmt.Errorf("h2: invalid scheme or path")
	}

	order := p.PseudoHeaderOrder
	if len(order) == 0 {
		order = defaultPseudoOrder[:]
	}
	out := make([]OrderedHeader, 0, len(order)+len(p.DefaultHeaders)+len(req.Headers))
	// spdy_http_utils.cc:CreateSpdyHeadersFromHttpRequest puts the pseudo
	// fields first and emits only :method and :authority for plain CONNECT.
	for _, name := range order {
		var value string
		switch name {
		case ":method":
			value = method
		case ":authority":
			value = req.Authority
		case ":scheme":
			value = scheme
		case ":path":
			value = path
		}
		if method == "CONNECT" && (name == ":scheme" || name == ":path") {
			continue
		}
		out = append(out, OrderedHeader{Name: name, Value: value})
	}

	overrides := make(map[string]bool, len(req.Headers))
	var fields []OrderedHeader
	for _, field := range req.Headers {
		name := strings.ToLower(field.Name)
		// spdy_http_utils.cc:CreateSpdyHeadersFromHttpRequest lowercases
		// regular names and filters HTTP/1 connection and host fields.
		if name == "" || strings.HasPrefix(name, ":") || name == "host" || connectionHeader(name) {
			continue
		}
		if !validToken(name) || !validHeaderValue(field.Value) ||
			(name == "te" && !strings.EqualFold(strings.TrimSpace(field.Value), "trailers")) {
			return nil, fmt.Errorf("h2: invalid request header %q", name)
		}
		overrides[name] = true
		fields = append(fields, OrderedHeader{Name: name, Value: field.Value})
	}
	if !req.OmitDefaultHeaders {
		for _, field := range p.DefaultHeaders {
			if !overrides[field.Name] {
				out = append(out, field)
			}
		}
	}
	return append(out, fields...), nil
}

func connectionHeader(name string) bool {
	switch name {
	case "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade":
		return true
	}
	return false
}

func validToken(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' ||
			b >= '0' && b <= '9' || strings.IndexByte("!#$%&'*+-.^`_|~", b) >= 0) {
			return false
		}
	}
	return true
}

func validHeaderValue(s string) bool {
	for i := range len(s) {
		if b := s[i]; b < 32 && b != '\t' || b == 127 {
			return false
		}
	}
	return true
}

// writeHeaders is called in wire order so every stream shares one HPACK
// encoder. spdy_session.cc:CreateHeaders attaches priority and END_STREAM
// before handing the request block to the framer.
func (c *ClientConn) writeHeaders(f *http2.Framer, s *stream) error {
	c.headerBlock.Reset()
	for _, field := range s.requestHeaders {
		literal := slices.Contains(c.profile.LiteralHeaders, field.Name) &&
			!(field.Name == ":path" && (field.Value == "/" || field.Value == "/index.html"))
		hf := hpack.HeaderField{Name: field.Name, Value: field.Value, Sensitive: literal}
		start := c.headerBlock.Len()
		if err := c.encoder.WriteField(hf); err != nil {
			return err
		}
		if literal {
			withoutIndexing(c.headerBlock.Bytes()[start:])
		}
		normalizeStaticNameIndex(c.headerBlock.Bytes()[start:])
	}

	params := http2.HeadersFrameParam{StreamID: s.id, EndStream: s.localEnd}
	limit := c.maxFrameSize
	if p := c.profile.RequestPriority; p != nil {
		params.Priority = http2.PriorityParam{StreamDep: p.StreamDep, Exclusive: p.Exclusive, Weight: p.Weight}
		limit -= 5
	}
	block := c.headerBlock.Bytes()
	size := min(len(block), limit)
	params.BlockFragment, block = block[:size], block[size:]
	params.EndHeaders = len(block) == 0
	if err := writeHeaderFrame(f, params, c.profile.RequestPriority != nil); err != nil {
		return err
	}
	for len(block) > 0 {
		size = min(len(block), c.maxFrameSize)
		if err := f.WriteContinuation(s.id, size == len(block), block[:size]); err != nil {
			return err
		}
		block = block[size:]
	}
	return nil
}

func writeHeaderFrame(f *http2.Framer, params http2.HeadersFrameParam, priority bool) error {
	if !priority || !params.Priority.IsZero() {
		return f.WriteHeaders(params)
	}
	// Framer's zero PriorityParam omits the priority flag. The same wire
	// values are also a valid explicit priority (weight 1, root, shared).
	flags := http2.FlagHeadersPriority
	if params.EndHeaders {
		flags |= http2.FlagHeadersEndHeaders
	}
	if params.EndStream {
		flags |= http2.FlagHeadersEndStream
	}
	payload := append(make([]byte, 5, 5+len(params.BlockFragment)), params.BlockFragment...)
	return f.WriteRawFrame(http2.FrameHeaders, flags, params.StreamID, payload)
}

func skipTableSizeUpdates(encoded []byte) []byte {
	for len(encoded) > 0 && encoded[0]&0xe0 == 0x20 {
		size := encoded[0] & 0x1f
		encoded = encoded[1:]
		if size == 0x1f {
			for len(encoded) > 0 && encoded[0]&0x80 != 0 {
				encoded = encoded[1:]
			}
			if len(encoded) > 0 {
				encoded = encoded[1:]
			}
		}
	}
	return encoded
}

// hpack.Encoder exposes never-indexed literals. The without-indexing wire
// form differs by one bit and has identical table behavior. An optional
// leading table-size update uses an HPACK 5-bit prefix integer.
func withoutIndexing(encoded []byte) {
	encoded = skipTableSizeUpdates(encoded)
	if len(encoded) > 0 {
		encoded[0] &^= 0x10
	}
}

// normalizeStaticNameIndex rewrites RFC 7541 duplicate static-table name
// indices emitted by x/net/http2/hpack (which overwrites by name in ascending
// index order) to the first matching static-table index used by Chromium's
// QUICHE HPACK encoder (e.g. :path 5 -> 4).
func normalizeStaticNameIndex(encoded []byte) {
	encoded = skipTableSizeUpdates(encoded)
	if len(encoded) == 0 || encoded[0]&0x80 != 0 {
		return
	}
	mask := byte(0x0f)
	if encoded[0]&0x40 != 0 {
		mask = 0x3f
	}
	idx := encoded[0] & mask
	if idx == mask {
		return // multi-byte index (>14 or >62) cannot be a duplicate static entry 2..14
	}
	var canonical byte
	switch idx {
	case 3:
		canonical = 2 // :method
	case 5:
		canonical = 4 // :path
	case 7:
		canonical = 6 // :scheme
	case 9, 10, 11, 12, 13, 14:
		canonical = 8 // :status
	default:
		return
	}
	encoded[0] = (encoded[0] &^ mask) | canonical
}
