// Package http1 implements the profile-driven HTTP/1 server.
package http1

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"ctls/internal/httpserver"
	"ctls/profile"

	"golang.org/x/net/http/httpguts"
)

// ServeConn serves HTTP/1 requests until the peer or server closes the connection.
func ServeConn(conn net.Conn, handler http.Handler, p *profile.HTTP1ServerProfile) error {
	defer conn.Close()
	if p == nil {
		p = &profile.HTTP1ServerProfile{RequireHost: true, RequireExplicitHTTP10KeepAlive: true}
	}
	if handler == nil {
		handler = http.DefaultServeMux
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reader := bufio.NewReaderSize(conn, requestHeaderLimit)
	for {
		request, err := readRequest(reader, p)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return writeResponse(conn, p, httpserver.Error(http.StatusBadRequest), request, true)
		}
		request.RemoteAddr = conn.RemoteAddr().String()
		if tlsConn, ok := conn.(interface{ HTTPConnectionState() *tls.ConnectionState }); ok {
			request.TLS = tlsConn.HTTPConnectionState()
		}
		requestContext, cancelRequest := context.WithCancel(ctx)
		request = request.WithContext(requestContext)
		networkBody := request.Body
		body := &requestBody{reader: networkBody}
		if networkBody != http.NoBody {
			if hasToken(request.Header.Values("Expect"), "100-continue") {
				body.continueTo = conn
			}
			request.Body = body
		}
		response := httpserver.Run(handler, request)
		cancelRequest()

		// ngx_http_core_module.c:ngx_http_handler enables HTTP/1.0
		// persistence only for an explicit Connection: keep-alive.
		closeAfter := request.Close || hasToken(response.Header.Values("Connection"), "close")
		if request.ProtoMinor == 0 && !p.RequireExplicitHTTP10KeepAlive {
			closeAfter = hasToken(request.Header.Values("Connection"), "close") ||
				hasToken(response.Header.Values("Connection"), "close")
		}
		// ngx_http_special_response.c:ngx_http_special_response_handler.
		closeAfter = closeAfter || response.Status == http.StatusBadRequest || body.continueTo != nil
		if !closeAfter {
			// Finish consuming this request even when the handler closed its
			// view of the body, before parsing another request.
			if _, err := io.Copy(io.Discard, networkBody); err != nil {
				closeAfter = true
			}
		}
		if err := writeResponse(conn, p, response, request, closeAfter); err != nil {
			return err
		}
		if closeAfter {
			return nil
		}
	}
}

// ServePlainOnTLS sends an HTTP response for a connection rejected by TLS.
// Prefix contains bytes consumed during TLS record detection.
func ServePlainOnTLS(conn net.Conn, prefix []byte, p *profile.HTTP1ServerProfile) error {
	if p == nil {
		p = new(profile.HTTP1ServerProfile)
	}
	status := http.StatusBadRequest
	var request *http.Request
	// ngx_http_request.c:ngx_http_process_request selects 497 only
	// after the plaintext request has passed request-line and header parsing.
	if len(prefix) > 0 && (prefix[0] == '\r' || prefix[0] == '\n' || prefix[0] >= 'A' && prefix[0] <= 'Z') {
		reader := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(prefix), conn), requestHeaderLimit)
		var err error
		request, err = readRequest(reader, p)
		if err == nil {
			if _, ok := p.ErrorPages[497]; ok {
				status = 497
			}
		}
	}
	return writeResponse(conn, p, httpserver.Error(status), request, true)
}

func readRequest(reader *bufio.Reader, p *profile.HTTP1ServerProfile) (*http.Request, error) {
	// ngx_http_request.c:ngx_http_process_request_line and
	// ngx_http_process_request_headers finalize malformed requests with 400.
	host, err := peekRequestHeaders(reader)
	if err != nil {
		return nil, err
	}
	request, err := http.ReadRequest(reader)
	if err != nil {
		return nil, err
	}
	if request.ProtoMajor != 1 || request.ProtoMinor > 1 {
		return nil, errors.New("http1: unsupported request version")
	}

	// ngx_http_request.c:ngx_http_process_request_header requires a Host
	// field in HTTP/1.1. net/http also derives Host from absolute-form URLs.
	if p.RequireHost && request.ProtoMinor == 1 && (!host || request.Host == "" || !httpguts.ValidHostHeader(request.Host)) {
		return request, errors.New("http1: missing or invalid Host")
	}
	return request, nil
}

const requestHeaderLimit = 32 << 10

// Inspect the request before net/http removes Host or substitutes the URL's
// authority. Peek bounds header storage and leaves body bytes in the reader.
func peekRequestHeaders(reader *bufio.Reader) (hasHost bool, err error) {
	offset, requestLine := 0, true
	for {
		data, err := reader.Peek(max(offset+1, reader.Buffered()))
		if err != nil {
			if errors.Is(err, io.EOF) && (offset != 0 || len(data) != 0) {
				err = io.ErrUnexpectedEOF
			}
			return false, err
		}
		for offset < len(data) {
			line, rest, ok := bytes.Cut(data[offset:], []byte{'\n'})
			if !ok {
				if _, err := reader.Peek(len(data) + 1); err != nil {
					if errors.Is(err, io.EOF) {
						err = io.ErrUnexpectedEOF
					}
					return false, err
				}
				break
			}
			offset = len(data) - len(rest)
			line = bytes.TrimSuffix(line, []byte{'\r'})
			if requestLine {
				if len(line) == 0 {
					_, _ = reader.Discard(offset)
					offset = 0
					break
				}
				method, tail, ok := bytes.Cut(line, []byte{' '})
				if !ok || !httpguts.ValidHeaderFieldName(string(method)) || !bytes.Contains(tail, []byte(" HTTP/")) {
					return false, errors.New("http1: malformed request line")
				}
				requestLine = false
				continue
			}
			if len(line) == 0 {
				return hasHost, nil
			}
			name, value, ok := bytes.Cut(line, []byte{':'})
			if ok && bytes.EqualFold(name, []byte("Host")) {
				hasHost = len(bytes.TrimSpace(value)) != 0
			}
		}
	}
}

type requestBody struct {
	reader     io.Reader
	continueTo io.Writer
	closed     bool
}

func (b *requestBody) Read(p []byte) (int, error) {
	if b.closed {
		return 0, http.ErrBodyReadAfterClose
	}
	if b.continueTo != nil {
		if _, err := io.WriteString(b.continueTo, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return 0, err
		}
		b.continueTo = nil
	}
	return b.reader.Read(p)
}

func (b *requestBody) Close() error {
	b.closed = true
	return nil
}

func hasToken(values []string, token string) bool {
	for _, value := range values {
		for part := range strings.SplitSeq(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func writeResponse(conn io.Writer, p *profile.HTTP1ServerProfile, response httpserver.Response, request *http.Request, closeAfter bool) error {
	response.Prepare(p, request)
	response.Header.Del("Transfer-Encoding")
	response.Header.Del("Trailer")
	connection := "keep-alive"
	if closeAfter {
		connection = "close"
	}
	response.Header.Set("Connection", connection)

	// ngx_http_header_filter_module.c:ngx_http_header_filter writes the
	// HTTP/1.1 status line and visits built-in headers before extra headers.
	var output bytes.Buffer
	fmt.Fprintf(&output, "HTTP/1.1 %d %s\r\n", response.Status, http.StatusText(response.Status))
	order := p.HeaderOrder
	if order == nil {
		order = []string{"Server", "Date", "Content-Type", "Content-Length", "Connection"}
	}
	for _, name := range order {
		for _, value := range response.Header.Values(name) {
			if httpguts.ValidHeaderFieldValue(value) {
				fmt.Fprintf(&output, "%s: %s\r\n", name, value)
			}
		}
		response.Header.Del(name)
	}
	if err := response.Header.Write(&output); err != nil {
		return err
	}
	output.WriteString("\r\n")
	output.Write(response.Body)
	_, err := output.WriteTo(conn)
	return err
}
