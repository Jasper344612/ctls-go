package ctls

import (
	"bytes"
	"net"
	"sort"
	"strings"
)

type h1HeaderField struct {
	name string
	rank int
}

// h1HeaderConn changes the serialization of the header block produced by
// net/http. GotConn arms it before each request, including pooled retries.
// The request line, framing headers, body and trailers still come from
// net/http, and writes after the header block pass through unchanged.
type h1HeaderConn struct {
	net.Conn
	order  map[string]h1HeaderField
	header []byte // nil once the header block has been written
}

func (c *h1HeaderConn) Write(p []byte) (int, error) {
	if c.header == nil {
		return c.Conn.Write(p)
	}
	buffered := len(c.header)
	c.header = append(c.header, p...)
	// The delimiter may span this write and the previous one.
	start := max(0, buffered-3)
	end := bytes.Index(c.header[start:], []byte("\r\n\r\n"))
	if end < 0 {
		return len(p), nil
	}
	end += start
	wire := c.reorderHeaders(c.header, end)
	c.header = nil
	n, err := c.Conn.Write(wire)
	return max(0, n-buffered), err
}

func (c *h1HeaderConn) reorderHeaders(raw []byte, end int) []byte {
	const crlf = "\r\n"
	requestLine, fields, _ := bytes.Cut(raw[:end], []byte(crlf))
	type headerLine struct {
		field h1HeaderField
		value []byte // includes the colon and original whitespace
	}
	var lines []headerLine
	for _, line := range bytes.Split(fields, []byte(crlf)) {
		name, rest, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			// net/http writes only complete field lines. If that changes,
			// forward its output as it was serialized.
			return raw
		}
		field, listed := c.order[strings.ToLower(string(name))]
		if !listed {
			field = h1HeaderField{name: string(name), rank: len(c.order)}
		}
		lines = append(lines, headerLine{field: field, value: rest})
	}
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].field.rank < lines[j].field.rank })
	wire := make([]byte, 0, len(raw))
	wire = append(wire, requestLine...)
	for _, line := range lines {
		wire = append(wire, crlf...)
		wire = append(wire, line.field.name...)
		wire = append(wire, ':')
		wire = append(wire, line.value...)
	}
	return append(wire, raw[end:]...)
}
