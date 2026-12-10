package h2

import (
	"bytes"
	"encoding/binary"
	"slices"

	"golang.org/x/net/http2/hpack"
)

// ngx_http_v2_header_filter uses HPACK static indexes for built-in
// response fields and literal names for other fields. It never references
// dynamic entries, even when a field uses incremental indexing.
func writeStaticHPACKField(block *bytes.Buffer, name, value string) {
	if name == ":status" {
		if index := slices.Index([]string{"200", "204", "206", "304", "400", "404", "500"}, value); index >= 0 {
			block.WriteByte(0x80 | byte(8+index))
			return
		}
	}
	switch name {
	case ":status":
		block.WriteByte(0x40 | 8)
	case "content-length":
		block.WriteByte(0x40 | 28)
	case "content-type":
		block.WriteByte(0x40 | 31)
	case "date":
		block.WriteByte(0x40 | 33)
	case "last-modified":
		block.WriteByte(0x40 | 44)
	case "location":
		block.WriteByte(0x40 | 46)
	case "server":
		block.WriteByte(0x40 | 54)
	default:
		block.WriteByte(0) // Literal name without indexing.
		writeHPACKString(block, name, true)
	}
	writeHPACKString(block, value, name != "content-length" && name != ":status")
}

func writeHPACKString(block *bytes.Buffer, value string, allowHuffman bool) {
	length, prefix := uint64(len(value)), byte(0)
	if allowHuffman {
		if encoded := hpack.HuffmanEncodeLength(value); encoded < length {
			length, prefix = encoded, 0x80
		}
	}
	block.WriteByte(prefix | byte(min(length, 127)))
	if length >= 127 {
		block.Write(binary.AppendUvarint(block.AvailableBuffer(), length-127))
	}
	if prefix != 0 {
		block.Write(hpack.AppendHuffmanString(block.AvailableBuffer(), value))
	} else {
		block.WriteString(value)
	}
}
