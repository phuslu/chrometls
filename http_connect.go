package chrometls

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed CHROMIUM_VERSION
var embeddedChromiumVersion string

const maxHTTPConnectHeadSize = 64 << 10

var (
	errHTTPConnectHeadTooLarge = errors.New("chrometls: HTTP CONNECT header too large")
	errHTTPConnectMalformed    = errors.New("chrometls: malformed HTTP CONNECT response")
	errHTTPConnectNotTLS13     = errors.New("chrometls: HTTP CONNECT raw TLS switch requires TLS 1.3")

	defaultHTTPConnectUA = buildDefaultHTTPConnectUserAgent(embeddedChromiumVersion)
)

func buildDefaultHTTPConnectUserAgent(version string) string {
	major := "158"
	if m, _, ok := strings.Cut(strings.TrimSpace(version), "."); ok && m != "" {
		if n, err := strconv.Atoi(m); err == nil && n > 0 {
			major = strconv.Itoa(n)
		}
	}
	var platform string
	switch runtime.GOOS {
	case "darwin":
		platform = "Macintosh; Intel Mac OS X 10_15_7"
	case "windows":
		platform = "Windows NT 10.0; Win64; x64"
	default:
		platform = "X11; Linux x86_64"
	}
	return "Mozilla/5.0 (" + platform + ") AppleWebKit/537.36 " +
		"(KHTML, like Gecko) Chrome/" + major + ".0.0.0 Safari/537.36"
}

// HTTPConnectOptions configures an HTTP/1.1 CONNECT request.
type HTTPConnectOptions struct {
	// Authority is the CONNECT target in host:port form.
	Authority string

	// Header contains additional request fields. Host, Content-Length, and
	// Transfer-Encoding are controlled by the CONNECT implementation and may
	// not be supplied here.
	//
	// By default, Chrome-like Proxy-Connection and User-Agent headers are
	// emitted in Chromium's wire order unless overridden or explicitly omitted
	// with a nil/empty slice value (matching net/http).
	Header map[string][]string

	// Padding shapes the first framed inner-TLS writes and switch control
	// records. A nil value uses conservative browser-like defaults.
	Padding *HTTPConnectPaddingPolicy

	// SyncSwitch disables 2-RTT CONNECT pipelining and waits for SWITCH_ACK
	// before StartTLS, StartChromeTLS, DialHTTPConnectTLS, or
	// DialHTTPConnectChromeTLS returns.
	//
	// By default (false), DialHTTPConnectTLS and DialHTTPConnectChromeTLS
	// coalesce the CONNECT request with the first CTH1 DATA frame and switch
	// the write side to raw mode immediately after sending SWITCH_REQUEST
	// (2 RTT total). A pure Go standard library crypto/tls + net/http server
	// supports this without chrometls or unsafe by wrapping its net.Listener
	// with a ~40-line single-TLS-record net.Conn reader. Set SyncSwitch to
	// true only when talking to a plain tls.Listen server without a
	// single-record listener wrapper.
	SyncSwitch bool
}

// HTTPConnectPaddingPolicy controls framing-level traffic shaping while the
// inner TLS handshake is protected by the outer TLS connection.
//
// Zero values use browser-like defaults. Pass a negative value to explicitly
// disable InitialFrames, MaxPaddingSize, or ControlMinSize/ControlMaxSize.
type HTTPConnectPaddingPolicy struct {
	// InitialFrames is the number of initial DATA frames to shape.
	// Zero defaults to 8; negative disables DATA frame shaping.
	InitialFrames int

	// MinChunkSize and MaxChunkSize bound DATA payload chunks for shaped
	// frames. Zero values default to 1400 and 4096 bytes.
	MinChunkSize int
	MaxChunkSize int

	// MaxPaddingSize bounds random DATA padding per shaped frame (up to 65535).
	// Zero defaults to 1024; negative disables DATA padding.
	MaxPaddingSize int

	// ControlMinSize and ControlMaxSize bound the total plaintext size of
	// switch and error control frames (including the 18-byte header) as well
	// as the minimum padded size of small shaped DATA frames.
	// Zero values default to 256 and 1024; negative disables control padding.
	ControlMinSize int
	ControlMaxSize int
}

// HTTPConnectError reports a non-2xx HTTP/1.1 CONNECT response.
type HTTPConnectError struct {
	StatusCode int
	Header     map[string][]string
	Status     string
}

func (e *HTTPConnectError) Error() string {
	if e == nil {
		return "chrometls: HTTP CONNECT failed"
	}
	if e.Status != "" {
		return "chrometls: HTTP CONNECT failed: " + e.Status
	}
	return fmt.Sprintf("chrometls: HTTP CONNECT failed with status %d", e.StatusCode)
}

// HTTPConnectConn is an HTTP/1.1 CONNECT tunnel over an outer chrometls
// connection. It intentionally does not use net/http.Transport, so the caller
// retains exact control of request bytes, response parsing, buffering, and
// connection ownership.
type HTTPConnectConn struct {
	conn *Conn
	br   *bufio.Reader

	responseHeader map[string][]string
	padding        httpConnectPaddingPolicy
	syncSwitch     bool

	closed   atomic.Bool
	detachMu sync.Mutex
	readMu   sync.Mutex
	writeMu  sync.Mutex
}

var _ net.Conn = (*HTTPConnectConn)(nil)

// DialHTTPConnect establishes an outer TLS connection and performs a raw
// HTTP/1.1 CONNECT exchange. The outer TLS connection must negotiate http/1.1
// (or omit ALPN, which defaults to HTTP/1.1). To preserve Chrome's ClientHello
// ALPN/ALPS fingerprint, keep the default NextProtos (["h2", "http/1.1"]) on
// the client and configure the proxy server to select "http/1.1".
//
// The caller may use the returned connection as an opaque tunnel, call Detach
// after both peers coordinate a switch to raw bytes, or call
// StartTLS / StartChromeTLS for nested-TLS raw switching. ctx bounds the dial,
// TLS handshake, request write, and response-header read; it does not limit
// the returned tunnel's lifetime.
func (d *Dialer) dialHTTPConnectOuter(ctx context.Context, network, addr string, opts *HTTPConnectOptions) (*Conn, []byte, error) {
	if d == nil {
		return nil, nil, errors.New("chrometls: nil dialer")
	}
	if ctx == nil {
		return nil, nil, errors.New("chrometls: nil context")
	}
	request, err := buildHTTPConnectRequest(opts)
	if err != nil {
		return nil, nil, err
	}
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, nil, err
	}
	tlsConn, ok := conn.(*Conn)
	if !ok {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("chrometls: unexpected dial connection type %T", conn)
	}
	if got := tlsConn.NegotiatedProtocol(); got != "" && got != "http/1.1" {
		_ = tlsConn.Close()
		return nil, nil, fmt.Errorf("chrometls: HTTP CONNECT requires ALPN http/1.1, negotiated %q", got)
	}
	// Decrypt at most one outer TLS record per Read so post-switch raw bytes
	// arriving in the same TCP read are never decrypted or corrupted by outer
	// BoringSSL before Detach.
	tlsConn.setSingleRecordRead(true)
	return tlsConn, request, nil
}

func (d *Dialer) DialHTTPConnect(ctx context.Context, network, addr string, opts *HTTPConnectOptions) (*HTTPConnectConn, error) {
	tlsConn, request, err := d.dialHTTPConnectOuter(ctx, network, addr, opts)
	if err != nil {
		return nil, err
	}

	stopCancel, cancelDone := closeOnContext(ctx, tlsConn)
	finishCancel := func() error {
		if stopCancel != nil && !stopCancel() {
			<-cancelDone
			return ctx.Err()
		}
		return nil
	}

	if err := writeFull(tlsConn, request); err != nil {
		_ = tlsConn.Close()
		if cancelErr := finishCancel(); cancelErr != nil {
			return nil, cancelErr
		}
		return nil, err
	}
	br := bufio.NewReaderSize(tlsConn, 4<<10)
	statusCode, header, status, err := readHTTPConnectResponse(br)
	if err != nil {
		_ = tlsConn.Close()
		if cancelErr := finishCancel(); cancelErr != nil {
			return nil, cancelErr
		}
		return nil, err
	}
	if cancelErr := finishCancel(); cancelErr != nil {
		_ = tlsConn.Close()
		return nil, cancelErr
	}
	if statusCode < 200 || statusCode > 299 {
		_ = tlsConn.Close()
		return nil, &HTTPConnectError{
			StatusCode: statusCode,
			Header:     cloneHeader(header),
			Status:     status,
		}
	}
	return &HTTPConnectConn{
		conn:           tlsConn,
		br:             br,
		responseHeader: cloneHeader(header),
		padding:        normalizeHTTPConnectPadding(opts.Padding),
		syncSwitch:     opts.SyncSwitch,
	}, nil
}

// ResponseHeader returns the accepted CONNECT response header.
func (c *HTTPConnectConn) ResponseHeader() map[string][]string {
	if c == nil {
		return nil
	}
	return cloneHeader(c.responseHeader)
}

// ConnectionState returns the outer TLS connection state.
func (c *HTTPConnectConn) ConnectionState() ConnectionState {
	if c == nil || c.conn == nil {
		return ConnectionState{}
	}
	return c.conn.ConnectionState()
}

func (c *HTTPConnectConn) Read(p []byte) (int, error) {
	if c == nil || c.closed.Load() {
		return 0, net.ErrClosed
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return c.br.Read(p)
}

func (c *HTTPConnectConn) Write(p []byte) (int, error) {
	if c == nil || c.closed.Load() {
		return 0, net.ErrClosed
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return c.conn.Write(p)
}

func (c *HTTPConnectConn) Close() error {
	if c == nil {
		return nil
	}
	c.detachMu.Lock()
	defer c.detachMu.Unlock()
	if c.closed.Swap(true) {
		return nil
	}
	if c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

func (c *HTTPConnectConn) CloseWrite() error {
	if c == nil || c.closed.Load() {
		return net.ErrClosed
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.conn.CloseWrite()
}

// Detach switches the CONNECT stream from outer TLS mode to raw mode.
//
// The peer must already have agreed to switch at the same stream position.
// Detach does not send or receive an in-band marker itself. If response
// parsing buffered any decrypted outer-TLS tunnel bytes, Detach fails rather
// than risking data corruption; any untouched raw post-switch bytes already
// read from the network are preserved as the returned connection's prefix.
func (c *HTTPConnectConn) Detach() (net.Conn, error) {
	return c.detachAtBoundary()
}

func (c *HTTPConnectConn) detachWrite() (net.Conn, error) {
	if c == nil {
		return nil, net.ErrClosed
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() || c.conn == nil {
		return nil, net.ErrClosed
	}
	return c.conn.detachWrite()
}

func (c *HTTPConnectConn) detachAtBoundary() (net.Conn, error) {
	if c == nil {
		return nil, net.ErrClosed
	}
	c.detachMu.Lock()
	defer c.detachMu.Unlock()
	if c.closed.Load() || c.conn == nil {
		return nil, net.ErrClosed
	}
	if !c.readMu.TryLock() {
		return nil, errDetachBusy
	}
	defer c.readMu.Unlock()
	if !c.writeMu.TryLock() {
		return nil, errDetachBusy
	}
	defer c.writeMu.Unlock()
	if c.br.Buffered() != 0 {
		return nil, errDetachBuffered
	}

	rawConn, err := c.conn.Detach()
	if err != nil {
		return nil, err
	}
	c.closed.Store(true)
	return rawConn, nil
}

func (c *HTTPConnectConn) LocalAddr() net.Addr {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.LocalAddr()
}

func (c *HTTPConnectConn) RemoteAddr() net.Addr {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.RemoteAddr()
}

func (c *HTTPConnectConn) SetDeadline(t time.Time) error {
	if c == nil || c.conn == nil {
		return net.ErrClosed
	}
	return c.conn.SetDeadline(t)
}

func (c *HTTPConnectConn) SetReadDeadline(t time.Time) error {
	if c == nil || c.conn == nil {
		return net.ErrClosed
	}
	return c.conn.SetReadDeadline(t)
}

func (c *HTTPConnectConn) SetWriteDeadline(t time.Time) error {
	if c == nil || c.conn == nil {
		return net.ErrClosed
	}
	return c.conn.SetWriteDeadline(t)
}

func buildHTTPConnectRequest(opts *HTTPConnectOptions) ([]byte, error) {
	if opts == nil {
		return nil, errors.New("chrometls: nil HTTPConnectOptions")
	}
	if !validConnectAuthority(opts.Authority) {
		return nil, fmt.Errorf("chrometls: invalid CONNECT authority %q", opts.Authority)
	}

	type headerEntry struct {
		canonical string
		values    []string
	}
	byLower := make(map[string]headerEntry, len(opts.Header)+2)
	extraKeys := make([]string, 0, len(opts.Header))

	for name, values := range opts.Header {
		lowerName := strings.ToLower(name)
		switch {
		case strings.EqualFold(name, "Host"),
			strings.EqualFold(name, "Content-Length"),
			strings.EqualFold(name, "Transfer-Encoding"):
			return nil, fmt.Errorf("chrometls: CONNECT header %q is managed by chrometls", name)
		case !validHTTPHeaderName(name):
			return nil, fmt.Errorf("chrometls: invalid CONNECT header name %q", name)
		default:
			if _, ok := byLower[lowerName]; ok {
				return nil, fmt.Errorf("chrometls: duplicate CONNECT header %q", name)
			}
			for _, value := range values {
				if hasInvalidHeaderValue(value) {
					return nil, fmt.Errorf("chrometls: invalid value for CONNECT header %q", name)
				}
			}
			byLower[lowerName] = headerEntry{
				canonical: textproto.CanonicalMIMEHeaderKey(name),
				values:    values,
			}
			if lowerName != "proxy-connection" && lowerName != "user-agent" && lowerName != "proxy-authorization" {
				extraKeys = append(extraKeys, lowerName)
			}
		}
	}

	if _, ok := byLower["proxy-connection"]; !ok {
		byLower["proxy-connection"] = headerEntry{
			canonical: "Proxy-Connection",
			values:    []string{"keep-alive"},
		}
	}
	if _, ok := byLower["user-agent"]; !ok {
		byLower["user-agent"] = headerEntry{
			canonical: "User-Agent",
			values:    []string{defaultHTTPConnectUA},
		}
	}
	sort.Strings(extraKeys)

	var b strings.Builder
	b.Grow(384)
	b.WriteString("CONNECT ")
	b.WriteString(opts.Authority)
	b.WriteString(" HTTP/1.1\r\nHost: ")
	b.WriteString(opts.Authority)
	b.WriteString("\r\n")

	writeEntry := func(lower string) {
		entry, ok := byLower[lower]
		if !ok {
			return
		}
		for _, value := range entry.values {
			b.WriteString(entry.canonical)
			b.WriteString(": ")
			b.WriteString(value)
			b.WriteString("\r\n")
		}
	}

	// Emit headers in Chromium's HTTP/1.1 CONNECT order:
	// Host, Proxy-Connection, User-Agent, Proxy-Authorization, then extras.
	writeEntry("proxy-connection")
	writeEntry("user-agent")
	writeEntry("proxy-authorization")
	for _, lower := range extraKeys {
		writeEntry(lower)
	}
	b.WriteString("\r\n")
	if b.Len() > maxHTTPConnectHeadSize {
		return nil, errHTTPConnectHeadTooLarge
	}
	return []byte(b.String()), nil
}

func validConnectAuthority(authority string) bool {
	host, port, err := net.SplitHostPort(authority)
	if err != nil || host == "" || port == "" {
		return false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
		switch c {
		case '/', '?', '#', '@', '\\':
			return false
		}
	}
	return true
}

func readHTTPConnectResponse(br *bufio.Reader) (int, map[string][]string, string, error) {
	remaining := maxHTTPConnectHeadSize
	for {
		line, err := readHTTPConnectLine(br, &remaining)
		if err != nil {
			return 0, nil, "", err
		}
		parts := strings.SplitN(line, " ", 3)
		if len(parts) < 2 ||
			(parts[0] != "HTTP/1.0" && parts[0] != "HTTP/1.1") ||
			len(parts[1]) != 3 {
			return 0, nil, "", errHTTPConnectMalformed
		}
		statusCode, err := strconv.Atoi(parts[1])
		if err != nil || statusCode < 100 || statusCode > 999 {
			return 0, nil, "", errHTTPConnectMalformed
		}
		header := make(map[string][]string)
		for {
			line, err = readHTTPConnectLine(br, &remaining)
			if err != nil {
				return 0, nil, "", err
			}
			if line == "" {
				break
			}
			if line[0] == ' ' || line[0] == '\t' {
				return 0, nil, "", errHTTPConnectMalformed
			}
			colon := strings.IndexByte(line, ':')
			if colon <= 0 || !validHTTPHeaderName(line[:colon]) {
				return 0, nil, "", errHTTPConnectMalformed
			}
			value := strings.Trim(line[colon+1:], " \t")
			if hasInvalidHeaderValue(value) {
				return 0, nil, "", errHTTPConnectMalformed
			}
			name := textproto.CanonicalMIMEHeaderKey(line[:colon])
			header[name] = append(header[name], value)
		}
		status := strings.Join(parts, " ")
		if statusCode >= 100 && statusCode < 200 && statusCode != 101 {
			continue
		}
		return statusCode, header, status, nil
	}
}

func readHTTPConnectLine(br *bufio.Reader, remaining *int) (string, error) {
	var line []byte
	for {
		fragment, err := br.ReadSlice('\n')
		*remaining -= len(fragment)
		if *remaining < 0 {
			return "", errHTTPConnectHeadTooLarge
		}
		line = append(line, fragment...)
		switch {
		case err == nil:
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return "", err
		}
		break
	}
	if len(line) < 2 || line[len(line)-2] != '\r' {
		return "", errHTTPConnectMalformed
	}
	return string(line[:len(line)-2]), nil
}

func cloneHeader(header map[string][]string) map[string][]string {
	if header == nil {
		return nil
	}
	clone := make(map[string][]string, len(header))
	for name, values := range header {
		clone[name] = slices.Clone(values)
	}
	return clone
}

func validHTTPHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		switch c := name[i]; {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)):
		default:
			return false
		}
	}
	return true
}

func hasInvalidHeaderValue(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] == '\t' {
			continue
		}
		if value[i] < 0x20 || value[i] == 0x7f {
			return true
		}
	}
	return false
}

var (
	errDetachBeforeHandshake = errors.New("chrometls: detach before handshake completion")
	errDetachBusy            = errors.New("chrometls: detach while connection I/O is active")
	errDetachBuffered        = errors.New("chrometls: detach with buffered TLS application data")
	errDetachPending         = errors.New("chrometls: detach with pending TLS output")
)

// Detach leaves TLS mode and returns the underlying byte stream.
//
// Detach is intended for protocols that explicitly agree on an in-band switch
// to raw bytes. Both peers must stop exchanging TLS records before either side
// calls Detach. Any unconsumed input already buffered from the network is
// returned as the new connection's prefix; it is not decrypted again.
//
// Detach is irreversible. After a successful call, Conn rejects further I/O,
// Close does not close the returned connection, and no TLS close_notify is
// sent. The caller owns and must close the returned net.Conn.
func (c *Conn) Detach() (net.Conn, error) {
	if c == nil {
		return nil, errors.New("chrometls: nil connection")
	}
	if !c.handshakeDone.Load() || c.handshakeErr != nil {
		return nil, errDetachBeforeHandshake
	}
	if !c.readMu.TryLock() {
		return nil, errDetachBusy
	}
	defer c.readMu.Unlock()
	if !c.writeMu.TryLock() {
		return nil, errDetachBusy
	}
	defer c.writeMu.Unlock()

	c.sslMu.Lock()
	defer c.sslMu.Unlock()
	if c.closed || c.connHandle == 0 {
		return nil, net.ErrClosed
	}
	if c.plainOff < len(c.plainBuf) || c.sslPlain {
		return nil, errDetachBuffered
	}
	if c.werr != nil {
		return nil, c.werr
	}
	if c.closeNotifySent {
		return nil, errShutdown
	}
	if !c.writeDetached.Load() && c.lib.bsslConnBioPending(c.connHandle) > 0 {
		return nil, errDetachPending
	}

	var prefix []byte
	if c.rawInOff < len(c.rawInBuf) {
		prefix = append([]byte(nil), c.rawInBuf[c.rawInOff:]...)
	}
	c.releaseRawInBufLocked()
	c.releasePlainBufLocked()

	c.cleanup.Stop()
	c.cleanup = runtime.Cleanup{}
	c.lib.bsslConnFree(c.connHandle)
	c.connHandle = 0
	c.closed = true

	rawConn := c.rawConn
	if len(prefix) == 0 {
		return rawConn, nil
	}
	return &prefixedConn{Conn: rawConn, prefix: prefix}, nil
}

type prefixedConn struct {
	net.Conn

	mu     sync.Mutex
	prefix []byte
}

func (c *prefixedConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		if len(c.prefix) == 0 {
			c.prefix = nil
		}
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}

func (c *prefixedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("chrometls: underlying connection does not support CloseWrite")
}

func (c *prefixedConn) Unwrap() net.Conn {
	return c.Conn
}

var _ net.Conn = (*prefixedConn)(nil)

const (
	httpConnectFrameMagic      uint32 = 0x43544831 // "CTH1"
	httpConnectFrameVersion    uint8  = 2
	httpConnectFrameHeaderSize        = 18
	httpConnectMaxFramePayload        = 1<<16 - 1
	httpConnectMaxFramePadding        = 1<<16 - 1
	httpConnectMaxPendingData         = 64 << 20
)

// Tunnel frames use this 18-byte header:
//
//	magic u32 | version u8 | type u8 | payload length u16 |
//	padding length u16 | nonce u64
//
// DATA frames carry inner TLS bytes while the handshake remains protected by
// the outer TLS connection. SWITCH_REQUEST/ACK coordinate the irreversible
// transition to raw TCP.
type httpConnectFrameType uint8

const (
	httpConnectFrameData httpConnectFrameType = iota + 1
	httpConnectFrameSwitchRequest
	httpConnectFrameSwitchAck
	httpConnectFrameError
)

type httpConnectFrame struct {
	typ     httpConnectFrameType
	nonce   uint64
	payload []byte
}

type httpConnectPaddingPolicy struct {
	initialFrames int
	minChunk      int
	maxChunk      int
	maxPadding    int
	controlMin    int
	controlMax    int
}

func normalizeHTTPConnectPadding(p *HTTPConnectPaddingPolicy) httpConnectPaddingPolicy {
	policy := httpConnectPaddingPolicy{
		initialFrames: 8,
		minChunk:      1400,
		maxChunk:      4096,
		maxPadding:    1024,
		controlMin:    256,
		controlMax:    1024,
	}
	if p == nil {
		return policy
	}
	if p.InitialFrames < 0 {
		policy.initialFrames = 0
	} else if p.InitialFrames > 0 {
		policy.initialFrames = p.InitialFrames
	}
	if p.MinChunkSize > 0 {
		policy.minChunk = p.MinChunkSize
	}
	if p.MaxChunkSize > 0 {
		policy.maxChunk = p.MaxChunkSize
	}
	policy.minChunk = max(1, min(policy.minChunk, httpConnectMaxFramePayload))
	policy.maxChunk = max(1, min(policy.maxChunk, httpConnectMaxFramePayload))
	if policy.minChunk > policy.maxChunk {
		policy.minChunk, policy.maxChunk = policy.maxChunk, policy.minChunk
	}
	if p.MaxPaddingSize < 0 {
		policy.maxPadding = 0
	} else if p.MaxPaddingSize > 0 {
		policy.maxPadding = min(p.MaxPaddingSize, httpConnectMaxFramePadding)
	}
	const maxControlSize = httpConnectFrameHeaderSize + httpConnectMaxFramePadding
	if p.ControlMinSize < 0 {
		policy.controlMin = httpConnectFrameHeaderSize
	} else if p.ControlMinSize > 0 {
		policy.controlMin = p.ControlMinSize
	}
	if p.ControlMaxSize < 0 {
		policy.controlMax = httpConnectFrameHeaderSize
	} else if p.ControlMaxSize > 0 {
		policy.controlMax = p.ControlMaxSize
	}
	policy.controlMin = min(max(httpConnectFrameHeaderSize, policy.controlMin), maxControlSize)
	policy.controlMax = min(max(httpConnectFrameHeaderSize, policy.controlMax), maxControlSize)
	if policy.controlMin > policy.controlMax {
		policy.controlMin, policy.controlMax = policy.controlMax, policy.controlMin
	}
	return policy
}

func (p httpConnectPaddingPolicy) controlPadding() int {
	total := randomHTTPConnectSize(p.controlMin, p.controlMax)
	return max(0, total-httpConnectFrameHeaderSize)
}

func randomHTTPConnectSize(minSize, maxSize int) int {
	if maxSize <= minSize {
		return minSize
	}
	var value [8]byte
	if _, err := rand.Read(value[:]); err != nil {
		return minSize
	}
	return minSize + int(binary.BigEndian.Uint64(value[:])%uint64(maxSize-minSize+1))
}

// DialHTTPConnectTLS establishes an outer HTTP CONNECT tunnel and performs an
// inner TLS 1.3 handshake using Go's crypto/tls.
//
// By default (opts.SyncSwitch == false), the CONNECT request is coalesced with
// the first CTH1 DATA frame carrying the inner ClientHello, and the write side
// switches to raw inner TLS immediately after sending SWITCH_REQUEST (2 RTT
// total). Set opts.SyncSwitch to true when talking to a plain tls.Listen server
// without a single-TLS-record listener wrapper.
func (d *Dialer) DialHTTPConnectTLS(
	ctx context.Context,
	network, addr string,
	opts *HTTPConnectOptions,
	config *tls.Config,
) (*tls.Conn, error) {
	if config == nil {
		return nil, errors.New("chrometls: nil TLS config")
	}
	if config.MaxVersion != 0 && config.MaxVersion < tls.VersionTLS13 {
		return nil, errHTTPConnectNotTLS13
	}
	if opts != nil && opts.SyncSwitch {
		tunnel, err := d.DialHTTPConnect(ctx, network, addr, opts)
		if err != nil {
			return nil, err
		}
		inner, err := tunnel.StartTLS(ctx, config)
		if err != nil {
			_ = tunnel.Close()
			return nil, err
		}
		return inner, nil
	}
	tlsConn, request, err := d.dialHTTPConnectOuter(ctx, network, addr, opts)
	if err != nil {
		return nil, err
	}
	if tlsConn.ConnectionState().Version != tls.VersionTLS13 {
		_ = tlsConn.Close()
		return nil, errHTTPConnectNotTLS13
	}
	tunnel := &HTTPConnectConn{
		conn:    tlsConn,
		br:      bufio.NewReaderSize(tlsConn, 4<<10),
		padding: normalizeHTTPConnectPadding(opts.Padding),
	}
	inner, err := tunnel.startTLS(ctx, config, request)
	if err != nil {
		_ = tunnel.Close()
		return nil, err
	}
	return inner, nil
}

// DialHTTPConnectChromeTLS establishes an outer HTTP CONNECT tunnel and
// performs an inner Chrome-fingerprinted TLS 1.3 handshake via BoringSSL so
// both the proxy and the target server observe a Chrome TLS 1.3 client.
//
// Like DialHTTPConnectTLS, this uses 2-RTT pipelined CONNECT and 0-RTT switch
// by default unless opts.SyncSwitch is true.
func (d *Dialer) DialHTTPConnectChromeTLS(
	ctx context.Context,
	network, addr string,
	opts *HTTPConnectOptions,
	innerConfig *Config,
) (*Conn, error) {
	if opts != nil && opts.SyncSwitch {
		tunnel, err := d.DialHTTPConnect(ctx, network, addr, opts)
		if err != nil {
			return nil, err
		}
		inner, err := tunnel.StartChromeTLS(ctx, d, innerConfig)
		if err != nil {
			_ = tunnel.Close()
			return nil, err
		}
		return inner, nil
	}
	tlsConn, request, err := d.dialHTTPConnectOuter(ctx, network, addr, opts)
	if err != nil {
		return nil, err
	}
	if tlsConn.ConnectionState().Version != tls.VersionTLS13 {
		_ = tlsConn.Close()
		return nil, errHTTPConnectNotTLS13
	}
	tunnel := &HTTPConnectConn{
		conn:    tlsConn,
		br:      bufio.NewReaderSize(tlsConn, 4<<10),
		padding: normalizeHTTPConnectPadding(opts.Padding),
	}
	inner, err := tunnel.startChromeTLS(ctx, d, innerConfig, request)
	if err != nil {
		_ = tunnel.Close()
		return nil, err
	}
	return inner, nil
}

func writeHTTPConnectFrame(w io.Writer, typ httpConnectFrameType, nonce uint64, payload []byte, padding int) error {
	return writeHTTPConnectFrameWithPrefix(w, nil, typ, nonce, payload, padding)
}

func writeHTTPConnectFrameWithPrefix(w io.Writer, prefix []byte, typ httpConnectFrameType, nonce uint64, payload []byte, padding int) error {
	if len(payload) > httpConnectMaxFramePayload {
		return fmt.Errorf("chrometls: HTTP CONNECT frame payload too large: %d", len(payload))
	}
	padding = min(max(0, padding), httpConnectMaxFramePadding)
	buf := make([]byte, len(prefix)+httpConnectFrameHeaderSize+len(payload)+padding)
	copy(buf, prefix)
	frame := buf[len(prefix):]
	binary.BigEndian.PutUint32(frame[0:4], httpConnectFrameMagic)
	frame[4] = httpConnectFrameVersion
	frame[5] = byte(typ)
	binary.BigEndian.PutUint16(frame[6:8], uint16(len(payload)))
	binary.BigEndian.PutUint16(frame[8:10], uint16(padding))
	binary.BigEndian.PutUint64(frame[10:18], nonce)
	copy(frame[httpConnectFrameHeaderSize:], payload)
	if padding > 0 {
		if _, err := rand.Read(frame[httpConnectFrameHeaderSize+len(payload):]); err != nil {
			return err
		}
	}
	return writeFull(w, buf)
}

func writeHTTPConnectDataFrames(w io.Writer, p []byte, policy httpConnectPaddingPolicy, framesSent *int, prefix []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		chunk := p
		chunkSize := httpConnectMaxFramePayload
		padding := 0
		if *framesSent < policy.initialFrames {
			chunkSize = randomHTTPConnectSize(policy.minChunk, policy.maxChunk)
			if len(chunk) > chunkSize {
				chunk = chunk[:chunkSize]
			}
			if policy.maxPadding > 0 {
				minPad := 0
				if policy.controlMin > httpConnectFrameHeaderSize+len(chunk) {
					minPad = min(policy.controlMin-httpConnectFrameHeaderSize-len(chunk), policy.maxPadding)
				}
				padding = randomHTTPConnectSize(minPad, policy.maxPadding)
			}
		} else if len(chunk) > chunkSize {
			chunk = chunk[:chunkSize]
		}
		if err := writeHTTPConnectFrameWithPrefix(w, prefix, httpConnectFrameData, 0, chunk, padding); err != nil {
			return written, err
		}
		prefix = nil
		*framesSent++
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

func readHTTPConnectFrame(r io.Reader) (httpConnectFrame, error) {
	var header [httpConnectFrameHeaderSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return httpConnectFrame{}, err
	}
	if binary.BigEndian.Uint32(header[0:4]) != httpConnectFrameMagic {
		return httpConnectFrame{}, errors.New("chrometls: invalid HTTP CONNECT frame magic")
	}
	if header[4] != httpConnectFrameVersion {
		return httpConnectFrame{}, fmt.Errorf("chrometls: unsupported HTTP CONNECT frame version %d", header[4])
	}
	size := int(binary.BigEndian.Uint16(header[6:8]))
	padding := int(binary.BigEndian.Uint16(header[8:10]))
	payload := make([]byte, size)
	if size > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return httpConnectFrame{}, err
		}
	}
	if padding > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(padding)); err != nil {
			return httpConnectFrame{}, err
		}
	}
	return httpConnectFrame{
		typ:     httpConnectFrameType(header[5]),
		nonce:   binary.BigEndian.Uint64(header[10:18]),
		payload: payload,
	}, nil
}

// StartTLS performs an inner TLS 1.3 handshake through the outer CONNECT
// tunnel using Go's crypto/tls, then switches the same TCP connection from
// framed outer TLS mode to raw inner TLS mode. Both outer and inner TLS must
// negotiate TLS 1.3 so post-switch records remain wire-compatible with the
// outer session.
func (c *HTTPConnectConn) StartTLS(ctx context.Context, config *tls.Config) (*tls.Conn, error) {
	return c.startTLS(ctx, config, nil)
}

func (c *HTTPConnectConn) startTLS(ctx context.Context, config *tls.Config, pendingConnectReq []byte) (*tls.Conn, error) {
	if c == nil || c.closed.Load() || c.conn == nil {
		return nil, net.ErrClosed
	}
	if ctx == nil {
		return nil, errors.New("chrometls: nil context")
	}
	if config == nil {
		return nil, errors.New("chrometls: nil TLS config")
	}
	if c.ConnectionState().Version != tls.VersionTLS13 {
		return nil, errHTTPConnectNotTLS13
	}
	if config.MaxVersion != 0 && config.MaxVersion < tls.VersionTLS13 {
		return nil, errHTTPConnectNotTLS13
	}
	cfg := config.Clone()
	if cfg.MinVersion < tls.VersionTLS13 {
		cfg.MinVersion = tls.VersionTLS13
	}

	switching := newHTTPConnectSwitchingConn(c, pendingConnectReq)
	inner := tls.Client(switching, cfg)
	if err := inner.HandshakeContext(ctx); err != nil {
		_ = switching.Close()
		if connectErr := switching.httpConnectError(); connectErr != nil {
			return nil, connectErr
		}
		return nil, err
	}
	if inner.ConnectionState().Version != tls.VersionTLS13 {
		_ = switching.Close()
		return nil, errHTTPConnectNotTLS13
	}
	if err := switching.initiateSwitch(ctx, c.syncSwitch); err != nil {
		_ = switching.Close()
		return nil, err
	}
	return inner, nil
}

// StartChromeTLS performs an inner Chrome-fingerprinted TLS 1.3 handshake
// through the outer CONNECT tunnel using dialer's BoringSSL engine, then
// switches the same TCP connection from framed outer TLS mode to raw inner
// TLS 1.3 mode.
func (c *HTTPConnectConn) StartChromeTLS(ctx context.Context, dialer *Dialer, config *Config) (*Conn, error) {
	return c.startChromeTLS(ctx, dialer, config, nil)
}

func (c *HTTPConnectConn) startChromeTLS(ctx context.Context, dialer *Dialer, config *Config, pendingConnectReq []byte) (*Conn, error) {
	if c == nil || c.closed.Load() || c.conn == nil {
		return nil, net.ErrClosed
	}
	if ctx == nil {
		return nil, errors.New("chrometls: nil context")
	}
	if dialer == nil {
		return nil, errors.New("chrometls: nil dialer")
	}
	if c.ConnectionState().Version != tls.VersionTLS13 {
		return nil, errHTTPConnectNotTLS13
	}
	innerCfg := config.Clone()
	innerCfg.TLS13Only = true

	switching := newHTTPConnectSwitchingConn(c, pendingConnectReq)
	inner, err := dialer.Client(switching, innerCfg)
	if err != nil {
		_ = switching.Close()
		return nil, err
	}
	if err := inner.HandshakeContext(ctx); err != nil {
		_ = inner.Close()
		if connectErr := switching.httpConnectError(); connectErr != nil {
			return nil, connectErr
		}
		return nil, err
	}
	if inner.ConnectionState().Version != tls.VersionTLS13 {
		_ = inner.Close()
		return nil, errHTTPConnectNotTLS13
	}
	if err := switching.initiateSwitch(ctx, c.syncSwitch); err != nil {
		_ = inner.Close()
		return nil, err
	}
	return inner, nil
}

type httpConnectSwitchingConn struct {
	conn       *HTTPConnectConn
	underlying net.Conn

	writeRaw   atomic.Bool
	readRaw    atomic.Bool
	closed     atomic.Bool
	switchSent atomic.Bool

	rawWrite net.Conn
	rawRead  net.Conn

	readMu              sync.Mutex
	writeMu             sync.Mutex
	closeMu             sync.Mutex
	readPending         []byte
	pendingConnectReq   []byte
	awaitingConnectResp bool
	connectErr          *HTTPConnectError
	switchNonce         uint64
	padding             httpConnectPaddingPolicy
	dataFrames          int
	closeOnce           sync.Once
	closeErr            error
}

func newHTTPConnectSwitchingConn(conn *HTTPConnectConn, pendingConnectReq []byte) *httpConnectSwitchingConn {
	return &httpConnectSwitchingConn{
		conn:                conn,
		underlying:          conn.conn.NetConn(),
		padding:             conn.padding,
		pendingConnectReq:   pendingConnectReq,
		awaitingConnectResp: len(pendingConnectReq) > 0,
	}
}

func (c *httpConnectSwitchingConn) setConnectErr(err *HTTPConnectError) {
	c.closeMu.Lock()
	c.connectErr = err
	c.closeMu.Unlock()
}

func (c *httpConnectSwitchingConn) httpConnectError() *HTTPConnectError {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	return c.connectErr
}

var _ net.Conn = (*httpConnectSwitchingConn)(nil)

func (c *httpConnectSwitchingConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for {
		if c.closed.Load() {
			return 0, net.ErrClosed
		}
		if c.awaitingConnectResp {
			c.awaitingConnectResp = false
			statusCode, header, status, err := readHTTPConnectResponse(c.conn.br)
			if err != nil {
				_ = c.Close()
				return 0, err
			}
			if statusCode < 200 || statusCode > 299 {
				connectErr := &HTTPConnectError{
					StatusCode: statusCode,
					Header:     cloneHeader(header),
					Status:     status,
				}
				c.setConnectErr(connectErr)
				_ = c.Close()
				return 0, connectErr
			}
			c.conn.responseHeader = cloneHeader(header)
		}
		if len(c.readPending) > 0 {
			n := copy(p, c.readPending)
			c.readPending = c.readPending[n:]
			if len(c.readPending) == 0 {
				c.readPending = nil
			}
			return n, nil
		}
		if c.readRaw.Load() {
			return c.rawRead.Read(p)
		}

		frame, err := readHTTPConnectFrame(c.conn)
		if err != nil {
			return 0, err
		}
		switch frame.typ {
		case httpConnectFrameData:
			if len(frame.payload) == 0 {
				continue
			}
			c.readPending = frame.payload
		case httpConnectFrameSwitchAck:
			if !c.switchSent.Load() {
				_ = c.Close()
				return 0, errors.New("chrometls: unexpected HTTP CONNECT switch acknowledgement")
			}
			if err := c.completeReadSwitchLocked(frame); err != nil {
				_ = c.Close()
				return 0, err
			}
		case httpConnectFrameError:
			_ = c.Close()
			return 0, fmt.Errorf("chrometls: HTTP CONNECT tunnel error: %s", frame.payload)
		default:
			_ = c.Close()
			return 0, fmt.Errorf("chrometls: unexpected HTTP CONNECT frame type %d", frame.typ)
		}
	}
}

func (c *httpConnectSwitchingConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if c.writeRaw.Load() {
		return c.rawWrite.Write(p)
	}
	prefix := c.pendingConnectReq
	c.pendingConnectReq = nil
	return writeHTTPConnectDataFrames(c.conn, p, c.padding, &c.dataFrames, prefix)
}

func (c *httpConnectSwitchingConn) initiateSwitch(ctx context.Context, syncSwitch bool) error {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.closed.Load() {
		return net.ErrClosed
	}
	if c.switchSent.Load() {
		return errors.New("chrometls: HTTP CONNECT tunnel already switched")
	}

	var nonceBytes [8]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return err
	}
	nonce := binary.BigEndian.Uint64(nonceBytes[:])
	c.switchNonce = nonce

	stopCancel, cancelDone := closeOnContext(ctx, c.conn)
	finishCancel := func() error {
		if stopCancel != nil && !stopCancel() {
			<-cancelDone
			return ctx.Err()
		}
		return nil
	}

	if err := writeHTTPConnectFrame(c.conn, httpConnectFrameSwitchRequest, nonce, nil, c.padding.controlPadding()); err != nil {
		_ = c.conn.Close()
		if cancelErr := finishCancel(); cancelErr != nil {
			return cancelErr
		}
		return err
	}
	c.switchSent.Store(true)

	if !syncSwitch {
		if err := finishCancel(); err != nil {
			_ = c.conn.Close()
			return err
		}
		rawWrite, err := c.conn.detachWrite()
		if err != nil {
			_ = c.conn.Close()
			return err
		}
		c.rawWrite = rawWrite
		c.writeRaw.Store(true)
		return nil
	}

	for {
		frame, err := readHTTPConnectFrame(c.conn)
		if err != nil {
			_ = c.conn.Close()
			if cancelErr := finishCancel(); cancelErr != nil {
				return cancelErr
			}
			return err
		}
		switch frame.typ {
		case httpConnectFrameData:
			if err := c.appendPending(frame.payload); err != nil {
				_ = c.conn.Close()
				if cancelErr := finishCancel(); cancelErr != nil {
					return cancelErr
				}
				return err
			}
		case httpConnectFrameSwitchAck:
			if err := finishCancel(); err != nil {
				_ = c.conn.Close()
				return err
			}
			if err := c.completeReadSwitchLocked(frame); err != nil {
				_ = c.conn.Close()
				return err
			}
			c.rawWrite = c.rawRead
			c.writeRaw.Store(true)
			return nil
		case httpConnectFrameError:
			_ = c.conn.Close()
			if cancelErr := finishCancel(); cancelErr != nil {
				return cancelErr
			}
			return fmt.Errorf("chrometls: HTTP CONNECT switch rejected: %s", frame.payload)
		default:
			_ = c.conn.Close()
			if cancelErr := finishCancel(); cancelErr != nil {
				return cancelErr
			}
			return fmt.Errorf("chrometls: unexpected HTTP CONNECT frame type %d", frame.typ)
		}
	}
}

// completeReadSwitchLocked validates SWITCH_ACK and transitions the read side
// from outer TLS to raw mode. Caller must hold readMu.
func (c *httpConnectSwitchingConn) completeReadSwitchLocked(frame httpConnectFrame) error {
	if len(frame.payload) != 0 {
		return errors.New("chrometls: invalid HTTP CONNECT switch acknowledgement payload")
	}
	if frame.nonce != c.switchNonce {
		return errors.New("chrometls: HTTP CONNECT switch acknowledgement nonce mismatch")
	}
	rawConn, err := c.conn.detachAtBoundary()
	if err != nil {
		return err
	}
	c.closeMu.Lock()
	if c.closed.Load() {
		c.closeMu.Unlock()
		_ = rawConn.Close()
		return net.ErrClosed
	}
	c.rawRead = rawConn
	c.readRaw.Store(true)
	c.closeMu.Unlock()
	return nil
}

func (c *httpConnectSwitchingConn) appendPending(payload []byte) error {
	if len(payload) == 0 {
		return nil
	}
	if len(c.readPending)+len(payload) > httpConnectMaxPendingData {
		return errors.New("chrometls: too much pending HTTP CONNECT tunnel data")
	}
	c.readPending = append(c.readPending, payload...)
	return nil
}

func (c *httpConnectSwitchingConn) Close() error {
	c.closeOnce.Do(func() {
		c.closeMu.Lock()
		c.closed.Store(true)
		readRaw := c.readRaw.Load()
		rawRead := c.rawRead
		c.closeMu.Unlock()
		if readRaw {
			c.closeErr = rawRead.Close()
			return
		}
		c.closeErr = c.conn.Close()
	})
	return c.closeErr
}

func (c *httpConnectSwitchingConn) CloseWrite() error {
	if !c.writeRaw.Load() {
		return errors.New("chrometls: tunnel has not switched to raw mode")
	}
	if cw, ok := c.rawWrite.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("chrometls: raw connection does not support CloseWrite")
}

func (c *httpConnectSwitchingConn) LocalAddr() net.Addr {
	return c.underlying.LocalAddr()
}

func (c *httpConnectSwitchingConn) RemoteAddr() net.Addr {
	return c.underlying.RemoteAddr()
}

func (c *httpConnectSwitchingConn) SetDeadline(t time.Time) error {
	return c.underlying.SetDeadline(t)
}

func (c *httpConnectSwitchingConn) SetReadDeadline(t time.Time) error {
	return c.underlying.SetReadDeadline(t)
}

func (c *httpConnectSwitchingConn) SetWriteDeadline(t time.Time) error {
	return c.underlying.SetWriteDeadline(t)
}

func closeOnContext(ctx context.Context, conn net.Conn) (func() bool, <-chan struct{}) {
	if ctx.Done() == nil {
		return nil, nil
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
		close(done)
	})
	return stop, done
}
