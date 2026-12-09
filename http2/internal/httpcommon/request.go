// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package httpcommon

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/phuslu/chrometls/http2/hpack"
	"github.com/phuslu/chrometls/http2/internal/httpguts"
)

var (
	ErrRequestHeaderListSize = errors.New("request header list larger than peer's advertised limit")
)

// Request is a subset of http.Request.
// It'd be simpler to pass an *http.Request, of course, but we can't depend on net/http
// without creating a dependency cycle.
type Request struct {
	URL                 *url.URL
	Method              string
	Host                string
	Header              map[string][]string
	Trailer             map[string][]string
	ActualContentLength int64 // 0 means 0, -1 means unknown
}

// EncodeHeadersParam is parameters to EncodeHeaders.
type EncodeHeadersParam struct {
	Request Request

	// ChromeFingerprint selects Chromium's pseudo-header and regular-header
	// ordering.
	ChromeFingerprint bool

	// DefaultHeaders are added when the request does not already contain a
	// header with the same name. They are used only with ChromeFingerprint.
	DefaultHeaders map[string]string

	// HeaderOrder specifies the preferred normal-header order. Headers not
	// listed are emitted afterwards in stable case-insensitive order.
	HeaderOrder []string

	// AddGzipHeader indicates that an "accept-encoding: gzip" header should be
	// added to the request.
	AddGzipHeader bool

	// PeerMaxHeaderListSize, when non-zero, is the peer's MAX_HEADER_LIST_SIZE setting.
	PeerMaxHeaderListSize uint64

	// DefaultUserAgent is the User-Agent header to send when the request
	// neither contains a User-Agent nor disables it.
	DefaultUserAgent string

	// ConnectUserAgent is the User-Agent header to send for a regular CONNECT
	// tunnel when the request neither contains a User-Agent nor disables it.
	ConnectUserAgent string
}

// EncodeHeadersResult is the result of EncodeHeaders.
type EncodeHeadersResult struct {
	HasBody     bool
	HasTrailers bool
}

// EncodeHeaders constructs request headers common to HTTP/2 and HTTP/3.
// It validates a request and calls headerf with each pseudo-header and header
// for the request.
// The headerf function is called with the validated, canonicalized header name.
func EncodeHeaders(ctx context.Context, param EncodeHeadersParam, headerf func(name, value string)) (res EncodeHeadersResult, _ error) {
	req := param.Request

	// Check for invalid connection-level headers.
	if err := checkConnHeaders(req.Header); err != nil {
		return res, err
	}

	if req.URL == nil {
		return res, errors.New("Request.URL is nil")
	}

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	host, err := httpguts.PunycodeHostPort(host)
	if err != nil {
		return res, err
	}
	if !httpguts.ValidHostHeader(host) {
		return res, errors.New("invalid Host header")
	}

	// isNormalConnect is true if this is a non-extended CONNECT request.
	isNormalConnect := false
	var protocol string
	if vv := req.Header[":protocol"]; len(vv) > 0 {
		protocol = vv[0]
	}
	if req.Method == "CONNECT" && protocol == "" {
		isNormalConnect = true
	} else if protocol != "" && req.Method != "CONNECT" {
		return res, errors.New("invalid :protocol header in non-CONNECT request")
	}

	// Validate the path, except for non-extended CONNECT requests which have no path.
	var path string
	if !isNormalConnect {
		path = req.URL.RequestURI()
		if !validPseudoPath(path) {
			orig := path
			path = strings.TrimPrefix(path, req.URL.Scheme+"://"+host)
			if !validPseudoPath(path) {
				if req.URL.Opaque != "" {
					return res, fmt.Errorf("invalid request :path %q from URL.Opaque = %q", orig, req.URL.Opaque)
				} else {
					return res, fmt.Errorf("invalid request :path %q", orig)
				}
			}
		}
	}

	// Check for any invalid headers+trailers and return an error before we
	// potentially pollute our hpack state. (We want to be able to
	// continue to reuse the hpack encoder for future requests)
	if len(req.Header) > 0 {
		if err := validateHeaders(req.Header); err != "" {
			return res, fmt.Errorf("invalid HTTP header %s", err)
		}
	}
	if len(req.Trailer) > 0 {
		if err := validateHeaders(req.Trailer); err != "" {
			return res, fmt.Errorf("invalid HTTP trailer %s", err)
		}
	}

	var trailers string
	if len(req.Trailer) > 0 {
		trailers, err = commaSeparatedTrailers(req.Trailer)
		if err != nil {
			return res, err
		}
	}

	var orderedBuf [32]orderedHeaderEntry
	var orderedEntries []orderedHeaderEntry
	useOrdered := param.ChromeFingerprint || len(param.HeaderOrder) != 0
	if useOrdered {
		orderedEntries = buildOrderedHeaders(orderedBuf[:0], &param, trailers)
	}

	enumerateHeaders := func(f func(name, value string)) {
		// 8.1.2.3 Request Pseudo-Header Fields
		// The :path pseudo-header field includes the path and query parts of the
		// target URI (the path-absolute production and optionally a '?' character
		// followed by the query production, see Sections 3.3 and 3.4 of
		// [RFC3986]).
		m := req.Method
		if m == "" {
			m = "GET"
		}
		if param.ChromeFingerprint {
			if protocol != "" {
				if asciiEqualFold(protocol, "websocket") {
					// Mirror CreateSpdyHeadersFromHttpRequestForWebSocket().
					f(":method", m)
					f(":authority", host)
					f(":scheme", req.URL.Scheme)
					f(":path", path)
					f(":protocol", protocol)
				} else {
					// Mirror CreateSpdyHeadersFromHttpRequestForExtendedConnect():
					// Chromium inserts scheme, path, and protocol before delegating
					// to its regular request-header builder.
					f(":scheme", req.URL.Scheme)
					f(":path", path)
					f(":protocol", protocol)
					f(":method", m)
					f(":authority", host)
				}
			} else {
				f(":method", m)
				f(":authority", host)
				if !isNormalConnect {
					f(":scheme", req.URL.Scheme)
					f(":path", path)
				}
			}
		} else {
			f(":authority", host)
			f(":method", m)
			if !isNormalConnect {
				f(":path", path)
				f(":scheme", req.URL.Scheme)
			}
		}
		if protocol != "" && !param.ChromeFingerprint {
			f(":protocol", protocol)
		}
		if trailers != "" && !param.ChromeFingerprint {
			f("trailer", trailers)
		}

		var didUA bool
		visitHeader := func(k string, vv []string, single string, hasSingle bool) {
			if asciiEqualFold(k, "host") {
				// Host is :authority, already sent.
				return
			} else if asciiEqualFold(k, "content-length") {
				if !param.ChromeFingerprint {
					// Content-Length is added automatically below for the legacy
					// wire format.
					return
				}
			} else if asciiEqualFold(k, "connection") ||
				asciiEqualFold(k, "proxy-connection") ||
				asciiEqualFold(k, "transfer-encoding") ||
				asciiEqualFold(k, "upgrade") ||
				asciiEqualFold(k, "keep-alive") {
				// Per 8.1.2.2 Connection-Specific Header
				// Fields, don't send connection-specific
				// fields. We have already checked if any
				// are error-worthy so just ignore the rest.
				return
			} else if asciiEqualFold(k, "user-agent") {
				// Match Go's http1 behavior: at most one
				// User-Agent. If set to nil or empty string,
				// then omit it. Otherwise if not mentioned,
				// include the default (below).
				didUA = true
				if hasSingle {
					if single == "" {
						return
					}
					f(k, single)
					return
				}
				if len(vv) < 1 {
					return
				}
				vv = vv[:1]
				if vv[0] == "" {
					return
				}
			} else if asciiEqualFold(k, "accept-language") {
				// Match Chromium's User-Agent settings behavior: an explicit
				// empty value disables the default Accept-Language.
				if hasSingle {
					if single == "" {
						return
					}
					f(k, single)
					return
				}
				if len(vv) < 1 || vv[0] == "" {
					return
				}
				vv = vv[:1]
			} else if asciiEqualFold(k, "cookie") {
				// Per 8.1.2.5 To allow for better compression efficiency, the
				// Cookie header field MAY be split into separate header fields,
				// each with one or more cookie-pairs.
				emitCookie := func(v string) {
					if param.ChromeFingerprint {
						v = strings.Trim(v, " \t")
						for {
							p := strings.IndexByte(v, ';')
							if p < 0 {
								f("cookie", v)
								break
							}
							f("cookie", v[:p])
							v = v[p+1:]
							if len(v) > 0 && v[0] == ' ' {
								v = v[1:]
							}
						}
						return
					}
					for {
						p := strings.IndexByte(v, ';')
						if p < 0 {
							break
						}
						f("cookie", v[:p])
						p++
						// strip space after semicolon if any.
						for p+1 <= len(v) && v[p] == ' ' {
							p++
						}
						v = v[p:]
					}
					if len(v) > 0 {
						f("cookie", v)
					}
				}
				if hasSingle {
					emitCookie(single)
				} else {
					for _, v := range vv {
						emitCookie(v)
					}
				}
				return
			} else if k == ":protocol" {
				// :protocol pseudo-header was already sent above.
				return
			}

			if hasSingle {
				f(k, single)
				return
			}
			for _, v := range vv {
				f(k, v)
			}
		}
		if useOrdered {
			for i := range orderedEntries {
				e := &orderedEntries[i]
				visitHeader(e.name, e.values, e.single, e.hasSingle)
			}
		} else {
			for k, vv := range req.Header {
				visitHeader(k, vv, "", false)
			}
		}
		if !param.ChromeFingerprint && shouldSendReqContentLength(req.Method, req.ActualContentLength) {
			f("content-length", strconv.FormatInt(req.ActualContentLength, 10))
		}
		if !param.ChromeFingerprint && param.AddGzipHeader {
			f("accept-encoding", "gzip")
		}
		if !param.ChromeFingerprint && !didUA {
			f("user-agent", param.DefaultUserAgent)
		}
	}

	// Do a first pass over the headers counting bytes to ensure
	// we don't exceed cc.peerMaxHeaderListSize. This is done as a
	// separate pass before encoding the headers to prevent
	// modifying the hpack state.
	if param.PeerMaxHeaderListSize > 0 && param.PeerMaxHeaderListSize != math.MaxUint64 {
		hlSize := uint64(0)
		enumerateHeaders(func(name, value string) {
			hf := hpack.HeaderField{Name: name, Value: value}
			hlSize += uint64(hf.Size())
		})

		if hlSize > param.PeerMaxHeaderListSize {
			return res, ErrRequestHeaderListSize
		}
	}

	trace := httptrace.ContextClientTrace(ctx)

	// Header list size is ok. Write the headers.
	enumerateHeaders(func(name, value string) {
		name, ascii := LowerHeader(name)
		if !ascii {
			// Skip writing invalid headers. Per RFC 7540, Section 8.1.2, header
			// field names have to be ASCII characters (just as in HTTP/1.x).
			return
		}

		headerf(name, value)

		if trace != nil && trace.WroteHeaderField != nil {
			trace.WroteHeaderField(name, []string{value})
		}
	})

	res.HasBody = req.ActualContentLength != 0
	res.HasTrailers = trailers != ""
	return res, nil
}

type orderedHeaderEntry struct {
	name      string
	values    []string
	single    string
	hasSingle bool
	orderIdx  int
}

func hasEntryFold(entries []orderedHeaderEntry, name string) bool {
	for i := range entries {
		if asciiEqualFold(entries[i].name, name) {
			return true
		}
	}
	return false
}

func buildOrderedHeaders(dst []orderedHeaderEntry, param *EncodeHeadersParam, trailers string) []orderedHeaderEntry {
	req := &param.Request
	entries := dst[:0]
	for k, vv := range req.Header {
		if param.ChromeFingerprint {
			if asciiEqualFold(k, "content-length") {
				continue
			}
			if param.AddGzipHeader && asciiEqualFold(k, "accept-encoding") {
				continue
			}
			if trailers != "" && asciiEqualFold(k, "trailer") {
				continue
			}
		}
		entries = append(entries, orderedHeaderEntry{name: k, values: vv, orderIdx: -1})
	}
	if param.ChromeFingerprint {
		for name, value := range param.DefaultHeaders {
			if !hasEntryFold(entries, name) {
				entries = append(entries, orderedHeaderEntry{name: name, single: value, hasSingle: true, orderIdx: -1})
			}
		}
		if shouldSendReqContentLength(req.Method, req.ActualContentLength) {
			entries = append(entries, orderedHeaderEntry{
				name:      "content-length",
				single:    strconv.FormatInt(req.ActualContentLength, 10),
				hasSingle: true,
				orderIdx:  -1,
			})
		}
		if param.AddGzipHeader {
			entries = append(entries, orderedHeaderEntry{
				name:      "accept-encoding",
				single:    "gzip",
				hasSingle: true,
				orderIdx:  -1,
			})
		}
		if !hasEntryFold(entries, "user-agent") {
			userAgent := param.DefaultUserAgent
			if req.Method == "CONNECT" {
				userAgent = param.ConnectUserAgent
			}
			if userAgent != "" {
				entries = append(entries, orderedHeaderEntry{
					name:      "user-agent",
					single:    userAgent,
					hasSingle: true,
					orderIdx:  -1,
				})
			}
		}
		if trailers != "" {
			entries = append(entries, orderedHeaderEntry{
				name:      "trailer",
				single:    trailers,
				hasSingle: true,
				orderIdx:  -1,
			})
		}
	}

	// Assign order indices according to param.HeaderOrder (first matching entry per want).
	for wantIdx, want := range param.HeaderOrder {
		for i := range entries {
			if entries[i].orderIdx < 0 && asciiEqualFold(entries[i].name, want) {
				entries[i].orderIdx = wantIdx
				break
			}
		}
	}

	// Insertion sort is optimal for the small number of HTTP request headers (typically 4-20)
	// and avoids interface/closure allocation from sort.Slice.
	for i := 1; i < len(entries); i++ {
		cur := entries[i]
		j := i - 1
		for j >= 0 && orderedHeaderLess(&cur, &entries[j]) {
			entries[j+1] = entries[j]
			j--
		}
		entries[j+1] = cur
	}
	return entries
}

func orderedHeaderLess(a, b *orderedHeaderEntry) bool {
	if a.orderIdx >= 0 && b.orderIdx >= 0 {
		return a.orderIdx < b.orderIdx
	}
	if a.orderIdx >= 0 {
		return true
	}
	if b.orderIdx >= 0 {
		return false
	}
	if cmp := compareASCIILower(a.name, b.name); cmp != 0 {
		return cmp < 0
	}
	return a.name < b.name
}

func compareASCIILower(a, b string) int {
	n := min(len(a), len(b))
	for i := range n {
		ca := a[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		cb := b[i]
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			if ca < cb {
				return -1
			}
			return 1
		}
	}
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return 0
}

// IsRequestGzip reports whether we should add an Accept-Encoding: gzip header
// for a request.
func IsRequestGzip(method string, header map[string][]string, disableCompression bool) bool {
	// TODO(bradfitz): this is a copy of the logic in net/http. Unify somewhere?
	if !disableCompression &&
		len(header["Accept-Encoding"]) == 0 &&
		len(header["Range"]) == 0 &&
		method != "HEAD" &&
		method != "CONNECT" {
		// Request gzip only, not deflate. Deflate is ambiguous and
		// not as universally supported anyway.
		// See: https://zlib.net/zlib_faq.html#faq39
		//
		// Note that we don't request this for HEAD requests,
		// due to a bug in nginx:
		//   http://trac.nginx.org/nginx/ticket/358
		//   https://golang.org/issue/5522
		//
		// We don't request gzip if the request is for a range, since
		// auto-decoding a portion of a gzipped document will just fail
		// anyway. See https://golang.org/issue/8923
		return true
	}
	return false
}

// checkConnHeaders checks whether req has any invalid connection-level headers.
//
// https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2-3
// https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.2-1
//
// Certain headers are special-cased as okay but not transmitted later.
// For example, we allow "Transfer-Encoding: chunked", but drop the header when encoding.
func checkConnHeaders(h map[string][]string) error {
	if vv := h["Upgrade"]; len(vv) > 0 && (vv[0] != "" && vv[0] != "chunked") {
		return fmt.Errorf("invalid Upgrade request header: %q", vv)
	}
	if vv := h["Transfer-Encoding"]; len(vv) > 0 && (len(vv) > 1 || vv[0] != "" && vv[0] != "chunked") {
		return fmt.Errorf("invalid Transfer-Encoding request header: %q", vv)
	}
	if vv := h["Connection"]; len(vv) > 0 && (len(vv) > 1 || vv[0] != "" && !asciiEqualFold(vv[0], "close") && !asciiEqualFold(vv[0], "keep-alive")) {
		return fmt.Errorf("invalid Connection request header: %q", vv)
	}
	return nil
}

func commaSeparatedTrailers(trailer map[string][]string) (string, error) {
	keys := make([]string, 0, len(trailer))
	for k := range trailer {
		k = CanonicalHeader(k)
		switch k {
		case "Transfer-Encoding", "Trailer", "Content-Length":
			return "", fmt.Errorf("invalid Trailer key %q", k)
		}
		keys = append(keys, k)
	}
	if len(keys) > 0 {
		sort.Strings(keys)
		return strings.Join(keys, ","), nil
	}
	return "", nil
}

// validPseudoPath reports whether v is a valid :path pseudo-header
// value. It must be either:
//
//   - a non-empty string starting with '/'
//   - the string '*', for OPTIONS requests.
//
// For now this is only used a quick check for deciding when to clean
// up Opaque URLs before sending requests from the Transport.
// See golang.org/issue/16847
//
// We used to enforce that the path also didn't start with "//", but
// Google's GFE accepts such paths and Chrome sends them, so ignore
// that part of the spec. See golang.org/issue/19103.
func validPseudoPath(v string) bool {
	return (len(v) > 0 && v[0] == '/') || v == "*"
}

func validateHeaders(hdrs map[string][]string) string {
	for k, vv := range hdrs {
		if !httpguts.ValidHeaderFieldName(k) && k != ":protocol" {
			return fmt.Sprintf("name %q", k)
		}
		for _, v := range vv {
			if !httpguts.ValidHeaderFieldValue(v) {
				// Don't include the value in the error,
				// because it may be sensitive.
				return fmt.Sprintf("value for header %q", k)
			}
		}
	}
	return ""
}

// shouldSendReqContentLength reports whether we should send
// a "content-length" request header. This logic is basically a copy of the net/http
// transferWriter.shouldSendContentLength.
// The contentLength is the corrected contentLength (so 0 means actually 0, not unknown).
// -1 means unknown.
func shouldSendReqContentLength(method string, contentLength int64) bool {
	if contentLength > 0 {
		return true
	}
	if contentLength < 0 {
		return false
	}
	// For zero bodies, whether we send a content-length depends on the method.
	// It also kinda doesn't matter for http2 either way, with END_STREAM.
	switch method {
	case "POST", "PUT", "PATCH":
		return true
	default:
		return false
	}
}

// ServerRequestParam is parameters to NewServerRequest.
type ServerRequestParam struct {
	Method                  string
	Scheme, Authority, Path string
	Protocol                string
	Header                  map[string][]string
}

// ServerRequestResult is the result of NewServerRequest.
type ServerRequestResult struct {
	// Various http.Request fields.
	Host       string
	URL        *url.URL
	RequestURI string
	Trailer    map[string][]string

	NeedsContinue bool // client provided an "Expect: 100-continue" header

	// If the request should be rejected, this is a short string suitable for passing
	// to the http2 package's CountError function.
	// It might be a bit odd to return errors this way rather than returning an error,
	// but this ensures we don't forget to include a CountError reason.
	InvalidReason string
}

func NewServerRequest(rp ServerRequestParam) ServerRequestResult {
	needsContinue := httpguts.HeaderValuesContainsToken(rp.Header["Expect"], "100-continue")
	if needsContinue {
		delete(rp.Header, "Expect")
	}
	// Merge Cookie headers into one "; "-delimited value.
	if cookies := rp.Header["Cookie"]; len(cookies) > 1 {
		rp.Header["Cookie"] = []string{strings.Join(cookies, "; ")}
	}

	// Setup Trailers
	var trailer map[string][]string
	for _, v := range rp.Header["Trailer"] {
		for _, key := range strings.Split(v, ",") {
			key = textproto.CanonicalMIMEHeaderKey(textproto.TrimString(key))
			switch key {
			case "Transfer-Encoding", "Trailer", "Content-Length":
				// Bogus. (copy of http1 rules)
				// Ignore.
			default:
				if trailer == nil {
					trailer = make(map[string][]string)
				}
				trailer[key] = nil
			}
		}
	}
	delete(rp.Header, "Trailer")

	authority := rp.Authority
	if host := rp.Header["Host"]; len(host) == 1 {
		// HTTP/2 and HTTP/3 permit the Host header to be present,
		// but it must match the :authority pseudo-header.
		if authority == "" {
			authority = host[0]
		} else if host[0] != authority {
			return ServerRequestResult{
				InvalidReason: "authority_host_mismatch",
			}
		}
		delete(rp.Header, "Host")
	} else if len(host) > 1 {
		// HTTP/1.1 rejects any request containing more than one Host header.
		// HTTP/2 and HTTP/3 don't use the Host header, but reject multiple anyway.
		return ServerRequestResult{
			InvalidReason: "multiple_host_headers",
		}
	}

	// "':authority' MUST NOT include the deprecated userinfo subcomponent
	// for "http" or "https" schemed URIs."
	// https://www.rfc-editor.org/rfc/rfc9113.html#section-8.3.1-2.3.8
	if strings.IndexByte(authority, '@') != -1 && (rp.Scheme == "http" || rp.Scheme == "https") {
		return ServerRequestResult{
			InvalidReason: "userinfo_in_authority",
		}
	}

	if authority != "" && !httpguts.ValidHostHeader(authority) {
		return ServerRequestResult{
			InvalidReason: "invalid_authority",
		}
	}

	var url_ *url.URL
	var requestURI string
	if rp.Method == "CONNECT" && rp.Protocol == "" {
		url_ = &url.URL{Host: authority}
		requestURI = authority // mimic HTTP/1 server behavior
	} else {
		// "[The :path] pseudo-header field MUST NOT be empty [...]"
		// https://www.rfc-editor.org/rfc/rfc9113.html#section-8.3.1-2.4.2
		if rp.Path == "" || (rp.Path[0] != '/' && rp.Path != "*") {
			return ServerRequestResult{
				InvalidReason: "bad_path",
			}
		}

		var err error
		url_, err = url.ParseRequestURI(rp.Path)
		if err != nil {
			return ServerRequestResult{
				InvalidReason: "bad_path",
			}
		}
		requestURI = rp.Path
	}

	return ServerRequestResult{
		Host:          authority,
		URL:           url_,
		NeedsContinue: needsContinue,
		RequestURI:    requestURI,
		Trailer:       trailer,
	}
}
