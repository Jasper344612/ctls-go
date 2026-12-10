// Package httpserver contains response handling shared by the HTTP servers.
package httpserver

import (
	"bytes"
	"ctls/profile"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type Response struct {
	Header http.Header
	Status int
	Body   []byte
}

type responseWriter struct {
	header http.Header
	frozen http.Header
	status int
	body   bytes.Buffer
}

func (w *responseWriter) Header() http.Header { return w.header }

func (w *responseWriter) WriteHeader(status int) {
	if status < 100 || status > 999 {
		panic("invalid HTTP status code")
	}
	if w.status != 0 || status < 200 {
		return
	}
	w.status = status
	w.frozen = w.header.Clone()
}

func (w *responseWriter) Write(data []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	if !hasBody(w.status) {
		return 0, http.ErrBodyNotAllowed
	}
	return w.body.Write(data)
}

func Run(handler http.Handler, request *http.Request) (response Response) {
	defer func() {
		if recover() != nil {
			response = Response{Status: http.StatusInternalServerError, Header: make(http.Header)}
		}
	}()
	w := responseWriter{header: make(http.Header)}
	handler.ServeHTTP(&w, request)
	w.WriteHeader(http.StatusOK)
	return Response{Status: w.status, Header: w.frozen, Body: w.body.Bytes()}
}

func Error(status int) Response { return Response{Status: status, Header: make(http.Header)} }

// Prepare applies the configured special response, default headers and HEAD semantics.
func (r *Response) Prepare(p *profile.HTTP1ServerProfile, req *http.Request) {
	head := req != nil && req.Method == http.MethodHead
	if p != nil {
		if page, ok := p.ErrorPages[r.Status]; ok {
			r.Status, r.Body = page.Status, []byte(page.Body)
			if req != nil && page.Status >= 400 && p.BrowserErrorPagePadding != "" && needsErrorPadding(req.UserAgent()) {
				r.Body = append(r.Body, p.BrowserErrorPagePadding...)
			}
			r.Header.Set("Content-Type", "text/html")
			r.Header.Del("Content-Encoding")
			r.Header.Del("Content-Length")
		}
		if r.Header.Get("Server") == "" && p.ServerHeader != "" {
			r.Header.Set("Server", p.ServerHeader)
		}
	}
	if r.Header.Get("Date") == "" {
		r.Header.Set("Date", time.Now().UTC().Format(http.TimeFormat))
	}
	if !hasBody(r.Status) {
		r.Body = nil
		r.Header.Del("Content-Length")
		if r.Status == http.StatusNoContent {
			r.Header.Del("Content-Type")
		}
		return
	}
	if r.Header.Get("Content-Type") == "" && len(r.Body) > 0 {
		r.Header.Set("Content-Type", http.DetectContentType(r.Body))
	}
	if !head || len(r.Body) > 0 || r.Header.Get("Content-Length") == "" {
		r.Header.Set("Content-Length", strconv.Itoa(len(r.Body)))
	}
	if head {
		r.Body = nil
	}
}

// ngx_http_request.c:ngx_http_process_user_agent tests MSIE and Chrome for
// special-response padding, with Opera clearing the MSIE match.
func needsErrorPadding(agent string) bool {
	msie := strings.Index(agent, "MSIE ")
	return !strings.Contains(agent, "Opera") &&
		(msie >= 0 && msie+7 < len(agent) ||
			!strings.Contains(agent, "Gecko/") && strings.Contains(agent, "Chrome/"))
}

func hasBody(status int) bool {
	return status >= 200 && status != http.StatusNoContent && status != http.StatusNotModified
}
