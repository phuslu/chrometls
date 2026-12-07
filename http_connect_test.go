package chrometls

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestHTTPConnectDetachRaw(t *testing.T) {
	pki := newTestPKI(t, "proxy.example")
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()

	const (
		target   = "target.example:443"
		token    = "Bearer test-token"
		greeting = "server-first-raw-banner"
		marker   = "raw-echo"
	)
	serverErr := make(chan error, 1)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.ProtoMajor != 1 {
				serverErr <- errors.New("expected HTTP/1.1 CONNECT")
				http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
				return
			}
			if r.Host != target {
				serverErr <- errors.New("unexpected CONNECT authority")
				http.Error(w, "bad target", http.StatusBadRequest)
				return
			}
			if got := r.Header.Get("Proxy-Authorization"); got != token {
				serverErr <- errors.New("unexpected CONNECT authorization")
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if got := r.Header.Get("Proxy-Connection"); got != "keep-alive" {
				serverErr <- errors.New("missing default Proxy-Connection header")
				http.Error(w, "bad header", http.StatusBadRequest)
				return
			}
			if !strings.Contains(r.Header.Get("User-Agent"), "Chrome/") {
				serverErr <- errors.New("missing default Chrome User-Agent")
				http.Error(w, "bad ua", http.StatusBadRequest)
				return
			}

			conn, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				serverErr <- err
				return
			}
			if rw.Reader.Buffered() != 0 {
				serverErr <- errors.New("client sent bytes before CONNECT response")
				_ = conn.Close()
				return
			}
			if err := writeStdlibConnectResponse(rw, "X-Tunnel: raw\r\n"); err != nil {
				serverErr <- err
				_ = conn.Close()
				return
			}
			if err := rw.Flush(); err != nil {
				serverErr <- err
				_ = conn.Close()
				return
			}

			tlsConn, ok := conn.(*tls.Conn)
			if !ok {
				serverErr <- errors.New("hijacked connection is not *tls.Conn")
				_ = conn.Close()
				return
			}
			rawConn := tlsConn.NetConn()
			defer rawConn.Close()
			// Immediately send raw non-TLS bytes right behind the outer TLS 200
			// response so the client's read buffer receives them coalesced.
			if _, err := rawConn.Write([]byte(greeting)); err != nil {
				serverErr <- err
				return
			}
			got := make([]byte, len(marker))
			if _, err := io.ReadFull(rawConn, got); err != nil {
				serverErr <- err
				return
			}
			if string(got) != marker {
				serverErr <- errors.New("raw marker mismatch")
				return
			}
			if _, err := rawConn.Write(got); err != nil {
				serverErr <- err
				return
			}
			serverErr <- nil
		}),
	}
	go func() {
		_ = srv.Serve(tlsLn)
	}()
	defer srv.Close()

	dialer := &Dialer{Config: &Config{
		ServerName: "proxy.example",
		RootCAs:    pki.caPool,
		NextProtos: []string{"h2", "http/1.1"},
	}}
	defer dialer.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	tunnel, err := dialer.DialHTTPConnect(ctx, "tcp", tlsLn.Addr().String(), &HTTPConnectOptions{
		Authority: target,
		Header: map[string][]string{
			"Proxy-Authorization": {token},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := tunnel.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		t.Fatalf("ALPN = %q, want http/1.1", got)
	}
	if got := http.Header(tunnel.ResponseHeader()).Get("X-Tunnel"); got != "raw" {
		t.Fatalf("X-Tunnel = %q, want raw", got)
	}
	if got := http.Header(tunnel.ResponseHeader()).Get("Date"); got == "" {
		t.Fatal("missing Date response header")
	}

	rawConn, err := tunnel.Detach()
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()

	gotGreeting := make([]byte, len(greeting))
	if _, err := io.ReadFull(rawConn, gotGreeting); err != nil {
		t.Fatal(err)
	}
	if string(gotGreeting) != greeting {
		t.Fatalf("raw greeting = %q, want %q", gotGreeting, greeting)
	}
	if _, err := rawConn.Write([]byte(marker)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(marker))
	if _, err := io.ReadFull(rawConn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != marker {
		t.Fatalf("raw echo = %q, want %q", got, marker)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestBuildHTTPConnectRequest(t *testing.T) {
	// Default Chrome-ordered headers: Host, Proxy-Connection, User-Agent,
	// Proxy-Authorization, then extra headers sorted.
	request, err := buildHTTPConnectRequest(&HTTPConnectOptions{
		Authority: "example.com:443",
		Header: map[string][]string{
			"X-Beta":              {"2"},
			"Proxy-Authorization": {"Bearer token"},
			"X-Alpha":             {"1"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "CONNECT example.com:443 HTTP/1.1\r\n" +
		"Host: example.com:443\r\n" +
		"Proxy-Connection: keep-alive\r\n" +
		"User-Agent: " + defaultHTTPConnectUA + "\r\n" +
		"Proxy-Authorization: Bearer token\r\n" +
		"X-Alpha: 1\r\n" +
		"X-Beta: 2\r\n\r\n"
	if string(request) != want {
		t.Fatalf("request = %q, want %q", request, want)
	}

	// Explicit override and nil omission.
	customReq, err := buildHTTPConnectRequest(&HTTPConnectOptions{
		Authority: "[::1]:443",
		Header: map[string][]string{
			"Proxy-Connection":    nil,
			"User-Agent":          {"CustomUA/1.0"},
			"Proxy-Authorization": {"Bearer token"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	wantCustom := "CONNECT [::1]:443 HTTP/1.1\r\n" +
		"Host: [::1]:443\r\n" +
		"User-Agent: CustomUA/1.0\r\n" +
		"Proxy-Authorization: Bearer token\r\n\r\n"
	if string(customReq) != wantCustom {
		t.Fatalf("custom request = %q, want %q", customReq, wantCustom)
	}

	for _, opts := range []*HTTPConnectOptions{
		nil,
		{Authority: "example.com"},
		{Authority: "example.com:70000"},
		{Authority: "example.com:+443"},
		{Authority: "example.com/path:443"},
		{Authority: "user@example.com:443"},
		{Authority: "example.com:443", Header: map[string][]string{"Host": {"other:443"}}},
		{Authority: "example.com:443", Header: map[string][]string{"Content-Length": {"1"}}},
		{Authority: "example.com:443", Header: map[string][]string{"Transfer-Encoding": {"chunked"}}},
		{Authority: "example.com:443", Header: map[string][]string{"Bad Name": {"value"}}},
		{Authority: "example.com:443", Header: map[string][]string{"X-Test": {"bad\r\nvalue"}}},
		{Authority: "example.com:443", Header: map[string][]string{"x-dup": {"1"}, "X-Dup": {"2"}}},
	} {
		if _, err := buildHTTPConnectRequest(opts); err == nil {
			t.Fatalf("buildHTTPConnectRequest(%#v) succeeded", opts)
		}
	}
}

func TestDialHTTPConnectRejectsNon2xxAndAllowsOmittedALPN(t *testing.T) {
	pki := newTestPKI(t, "proxy.example")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		// No NextProtos: server omits ALPN (defaults to HTTP/1.1).
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serverErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			serverErr <- err
			return
		}
		if req.Method != http.MethodConnect || req.Host != "target.example:443" {
			serverErr <- errors.New("unexpected CONNECT request")
			return
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n"); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	dialer := &Dialer{Config: &Config{
		ServerName: "proxy.example",
		RootCAs:    pki.caPool,
		NextProtos: []string{"h2", "http/1.1"},
	}}
	defer dialer.Close()
	_, err = dialer.DialHTTPConnect(t.Context(), "tcp", ln.Addr().String(), &HTTPConnectOptions{
		Authority: "target.example:443",
	})
	var connectErr *HTTPConnectError
	if !errors.As(err, &connectErr) {
		t.Fatalf("DialHTTPConnect error = %v, want *HTTPConnectError", err)
	}
	if connectErr.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("status = %d, want 407", connectErr.StatusCode)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestReadHTTPConnectResponsePreservesTunnelBytes(t *testing.T) {
	const head = "HTTP/1.1 200 Connection Established\r\nX-Test: yes\r\n\r\n"
	const tail = "tunnel-bytes"
	br := bufio.NewReaderSize(strings.NewReader(head+tail), 16)
	status, header, _, err := readHTTPConnectResponse(br)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || http.Header(header).Get("X-Test") != "yes" {
		t.Fatalf("status=%d header=%v", status, header)
	}
	got, err := io.ReadAll(br)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte(tail)) {
		t.Fatalf("remaining bytes = %q, want %q", got, tail)
	}
}

func TestReadHTTPConnectResponseErrors(t *testing.T) {
	tests := []string{
		"HTTP/2.0 200 OK\r\n\r\n",
		"HTTP/1.1 200 OK\n\n",
		"HTTP/1.1 200 OK\r\n folded\r\n\r\n",
		"HTTP/1.1 200 OK\r\nBad Name: value\r\n\r\n",
	}
	for _, input := range tests {
		if _, _, _, err := readHTTPConnectResponse(bufio.NewReader(strings.NewReader(input))); err == nil {
			t.Fatalf("readHTTPConnectResponse(%q) succeeded", input)
		}
	}
}

type countingWriter struct {
	bytes.Buffer
	writes int
}

func (w *countingWriter) Write(p []byte) (int, error) {
	w.writes++
	return w.Buffer.Write(p)
}

func TestHTTPConnectFrameSingleWriteAndPadding(t *testing.T) {
	payload := []byte("inner-tls-handshake")
	var out countingWriter
	if err := writeHTTPConnectFrame(&out, httpConnectFrameData, 0, payload, 300); err != nil {
		t.Fatal(err)
	}
	if out.writes != 1 {
		t.Fatalf("write count = %d, want 1", out.writes)
	}
	frame, err := readHTTPConnectFrame(bytes.NewReader(out.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if frame.typ != httpConnectFrameData || !bytes.Equal(frame.payload, payload) {
		t.Fatalf("frame = %#v", frame)
	}
	if got, want := out.Len(), httpConnectFrameHeaderSize+len(payload)+300; got != want {
		t.Fatalf("frame size = %d, want %d", got, want)
	}

	policy := normalizeHTTPConnectPadding(nil)
	for range 32 {
		size := httpConnectFrameHeaderSize + policy.controlPadding()
		if size < policy.controlMin || size > policy.controlMax {
			t.Fatalf("control frame size = %d, want [%d,%d]", size, policy.controlMin, policy.controlMax)
		}
	}

	// Partial policy must preserve defaults for omitted zero-value fields.
	partial := normalizeHTTPConnectPadding(&HTTPConnectPaddingPolicy{ControlMaxSize: 512})
	if partial.initialFrames != 8 || partial.maxPadding != 1024 || partial.minChunk != 1400 || partial.maxChunk != 4096 {
		t.Fatalf("partial policy clobbered defaults: %+v", partial)
	}
	if partial.controlMin != 256 || partial.controlMax != 512 {
		t.Fatalf("partial control range = [%d,%d], want [256,512]", partial.controlMin, partial.controlMax)
	}

	// Negative values disable shaping cleanly.
	disabled := normalizeHTTPConnectPadding(&HTTPConnectPaddingPolicy{
		InitialFrames:  -1,
		MaxPaddingSize: -1,
		ControlMinSize: -1,
		ControlMaxSize: -1,
	})
	if disabled.initialFrames != 0 || disabled.maxPadding != 0 ||
		disabled.controlMin != httpConnectFrameHeaderSize || disabled.controlMax != httpConnectFrameHeaderSize {
		t.Fatalf("disabled policy = %+v", disabled)
	}

	// Out-of-range ControlMinSize/ControlMaxSize must clamp cleanly with min <= max.
	clamped := normalizeHTTPConnectPadding(&HTTPConnectPaddingPolicy{
		ControlMinSize: 100000,
		ControlMaxSize: 200000,
	})
	const maxCtrl = httpConnectFrameHeaderSize + httpConnectMaxFramePadding
	if clamped.controlMin != maxCtrl || clamped.controlMax != maxCtrl {
		t.Fatalf("clamped control range = [%d,%d], want [%d,%d]", clamped.controlMin, clamped.controlMax, maxCtrl, maxCtrl)
	}
}

func TestPrefixedConnRead(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()

	conn := &prefixedConn{Conn: local, prefix: []byte("prefix")}
	got := make([]byte, len("prefix"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "prefix" {
		t.Fatalf("prefix = %q", got)
	}

	writeErr := make(chan error, 1)
	go func() {
		_, err := remote.Write([]byte("tail"))
		writeErr <- err
	}()
	got = make([]byte, len("tail"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "tail" {
		t.Fatalf("tail = %q", got)
	}
	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}
}

func TestHTTPConnectTLSRawSwitchEndToEnd(t *testing.T) {
	for _, tc := range []struct {
		name       string
		chromeTLS  bool
		syncSwitch bool
	}{
		{name: "2rtt_stdlib_inner_tls", chromeTLS: false, syncSwitch: false},
		{name: "2rtt_chrome_inner_tls", chromeTLS: true, syncSwitch: false},
		{name: "sync_stdlib_inner_tls", chromeTLS: false, syncSwitch: true},
		{name: "sync_chrome_inner_tls", chromeTLS: true, syncSwitch: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runHTTPConnectRawSwitchE2E(t, tc.chromeTLS, tc.syncSwitch)
		})
	}
}

func runHTTPConnectRawSwitchE2E(t *testing.T, useChromeInner bool, syncSwitch bool) {
	t.Helper()
	proxyPKI := newTestPKI(t, "proxy.example")
	targetPKI := newTestPKI(t, "target.example")

	targetLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{targetPKI.serverCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	targetDone := make(chan struct{})
	go func() {
		defer close(targetDone)
		conn, err := targetLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		target := conn.(*tls.Conn)
		if err := target.Handshake(); err != nil {
			return
		}
		_, _ = io.Copy(target, target)
	}()

	proxyTLSConfig := &tls.Config{
		Certificates: []tls.Certificate{proxyPKI.serverCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	}
	var proxyLn net.Listener
	if syncSwitch {
		// Legacy plain tls.Listen without single-record listener wrapper.
		proxyLn, err = tls.Listen("tcp", "127.0.0.1:0", proxyTLSConfig)
	} else {
		// Pure Go stdlib single-TLS-record listener wrapper supporting 2-RTT
		// pipelined CONNECT and 0-RTT raw switch with zero chrometls/unsafe.
		var rawLn net.Listener
		rawLn, err = net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			proxyLn = tls.NewListener(&tlsSingleRecordListener{Listener: rawLn}, proxyTLSConfig)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()

	const token = "Bearer e2e"
	serverErr := make(chan error, 1)
	proxySrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.ProtoMajor != 1 {
				http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
				serverErr <- errors.New("expected HTTP/1.1 CONNECT")
				return
			}
			if r.Header.Get("Proxy-Authorization") != token {
				http.Error(w, "forbidden", http.StatusForbidden)
				serverErr <- errors.New("bad authorization")
				return
			}
			target, err := net.Dial("tcp", r.Host)
			if err != nil {
				http.Error(w, "bad target", http.StatusBadGateway)
				serverErr <- err
				return
			}
			defer target.Close()

			conn, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				serverErr <- err
				return
			}
			defer conn.Close()
			if syncSwitch && rw.Reader.Buffered() != 0 {
				serverErr <- errors.New("unexpected pre-CONNECT tunnel bytes")
				return
			}
			if err := writeStdlibConnectResponse(rw, ""); err != nil {
				serverErr <- err
				return
			}
			if err := rw.Flush(); err != nil {
				serverErr <- err
				return
			}
			outer, ok := conn.(*tls.Conn)
			if !ok {
				serverErr <- errors.New("hijacked connection is not *tls.Conn")
				return
			}
			serverErr <- serveStdlibHTTPConnectBridge(outer, rw.Reader, target)
		}),
	}
	go func() {
		_ = proxySrv.Serve(proxyLn)
	}()
	defer proxySrv.Close()

	outerDialer := &Dialer{Config: &Config{
		ServerName: "proxy.example",
		RootCAs:    proxyPKI.caPool,
		NextProtos: []string{"h2", "http/1.1"},
	}}
	defer outerDialer.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	opts := &HTTPConnectOptions{
		Authority: targetLn.Addr().String(),
		Header: map[string][]string{
			"Proxy-Authorization": {token},
		},
		SyncSwitch: syncSwitch,
	}

	var inner net.Conn
	if useChromeInner {
		c, err := outerDialer.DialHTTPConnectChromeTLS(ctx, "tcp", proxyLn.Addr().String(), opts, &Config{
			ServerName: "target.example",
			RootCAs:    targetPKI.caPool,
			NextProtos: []string{"http/1.1"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if st := c.ConnectionState(); !st.HandshakeComplete || st.Version != tls.VersionTLS13 {
			t.Fatalf("inner chrome TLS state = %+v", st)
		}
		inner = c
	} else {
		c, err := outerDialer.DialHTTPConnectTLS(ctx, "tcp", proxyLn.Addr().String(), opts, &tls.Config{
			ServerName: "target.example",
			RootCAs:    targetPKI.caPool,
			NextProtos: []string{"http/1.1"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if st := c.ConnectionState(); !st.HandshakeComplete || st.Version != tls.VersionTLS13 {
			t.Fatalf("inner stdlib TLS state = %+v", st)
		}
		inner = c
	}
	defer inner.Close()

	payload := bytes.Repeat([]byte("inner-tls-over-raw-switch\n"), 1<<15)
	writeErr := make(chan error, 1)
	go func() {
		_, err := inner.Write(payload)
		writeErr <- err
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(inner, got); err != nil {
		t.Fatal(err)
	}
	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echo payload mismatch")
	}

	_ = inner.Close()
	_ = targetLn.Close()
	select {
	case err := <-serverErr:
		if err != nil && !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("proxy bridge did not exit")
	}
	select {
	case <-targetDone:
	case <-time.After(5 * time.Second):
		t.Fatal("target server did not exit")
	}
}

// coalescingConn batches writes sent during the switch transition into a single
// network write so the peer's single Read() receives [outer SWITCH_ACK] +
// [raw inner TLS record] together, reproducing real WAN TCP coalescing.
type coalescingConn struct {
	net.Conn
	mu     sync.Mutex
	buf    bytes.Buffer
	buffer bool
}

func (c *coalescingConn) setBuffering(on bool) {
	c.mu.Lock()
	c.buffer = on
	c.mu.Unlock()
}

func (c *coalescingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.buffer {
		n, err := c.buf.Write(p)
		c.mu.Unlock()
		return n, err
	}
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *coalescingConn) flush() error {
	c.mu.Lock()
	c.buffer = false
	data := bytes.Clone(c.buf.Bytes())
	c.buf.Reset()
	c.mu.Unlock()
	if len(data) == 0 {
		return nil
	}
	return writeFull(c.Conn, data)
}

// TestHTTPConnectSwitchCoalescedInnerTLSRecord verifies the P0 boundary fix:
// when the server sends [outer TLS SWITCH_ACK] + [raw inner TLS NewSessionTicket
// + server-first application record] in a single TCP segment, outer BoringSSL
// must decrypt only SWITCH_ACK, emit zero outer TLS alerts, and deliver the
// untouched raw inner TLS records to the inner TLS connection.
func TestHTTPConnectSwitchCoalescedInnerTLSRecord(t *testing.T) {
	proxyPKI := newTestPKI(t, "proxy.example")
	targetPKI := newTestPKI(t, "target.example")

	const serverGreeting = "hello-immediately-after-switch"

	targetLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{targetPKI.serverCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()

	targetReady := make(chan struct{})
	targetDone := make(chan struct{})
	go func() {
		defer close(targetDone)
		conn, err := targetLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		target := conn.(*tls.Conn)
		if err := target.Handshake(); err != nil {
			return
		}
		<-targetReady
		_, _ = target.Write([]byte(serverGreeting))
		_, _ = io.Copy(target, target)
	}()

	proxyTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyTCP.Close()

	serverErr := make(chan error, 1)
	go func() {
		rawAccepted, err := proxyTCP.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		coal := &coalescingConn{Conn: rawAccepted}
		outer := tls.Server(&tlsSingleRecordConn{Conn: coal}, &tls.Config{
			Certificates: []tls.Certificate{proxyPKI.serverCert},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"http/1.1"},
		})
		defer outer.Close()
		if err := outer.Handshake(); err != nil {
			serverErr <- err
			return
		}
		br := bufio.NewReader(outer)
		req, err := http.ReadRequest(br)
		if err != nil {
			serverErr <- err
			return
		}
		target, err := net.Dial("tcp", req.Host)
		if err != nil {
			serverErr <- err
			return
		}
		defer target.Close()
		if err := writeStdlibConnectResponse(outer, ""); err != nil {
			serverErr <- err
			return
		}

		// Relay handshake frames until SWITCH_REQUEST.
		targetStop := make(chan struct{})
		targetCopyDone := make(chan struct{})
		var writeMu sync.Mutex
		go func() {
			defer close(targetCopyDone)
			buf := make([]byte, 32<<10)
			for {
				n, rerr := target.Read(buf)
				if n > 0 {
					writeMu.Lock()
					werr := writeHTTPConnectFrame(outer, httpConnectFrameData, 0, buf[:n], 64)
					writeMu.Unlock()
					if werr != nil {
						return
					}
				}
				if rerr != nil {
					select {
					case <-targetStop:
					default:
					}
					return
				}
			}
		}()

		for {
			frame, err := readHTTPConnectFrame(br)
			if err != nil {
				close(targetStop)
				_ = target.SetReadDeadline(time.Now())
				<-targetCopyDone
				serverErr <- err
				return
			}
			switch frame.typ {
			case httpConnectFrameData:
				if err := writeFull(target, frame.payload); err != nil {
					close(targetStop)
					_ = target.SetReadDeadline(time.Now())
					<-targetCopyDone
					serverErr <- err
					return
				}
			case httpConnectFrameSwitchRequest:
				close(targetStop)
				_ = target.SetReadDeadline(time.Now())
				<-targetCopyDone
				_ = target.SetReadDeadline(time.Time{})

				// Buffer SWITCH_ACK + target's raw inner TLS greeting into ONE
				// TCP write so the client receives both in a single Read().
				coal.setBuffering(true)
				if err := writeHTTPConnectFrame(outer, httpConnectFrameSwitchAck, frame.nonce, nil, 300); err != nil {
					serverErr <- err
					return
				}
				rawConn := detachStdlibRaw(outer)
				defer rawConn.Close()

				// Signal target to write its inner TLS greeting now, copy that
				// raw inner TLS record into coal.buf right behind SWITCH_ACK,
				// then flush both together in a single TCP segment.
				close(targetReady)
				greetingRec := make([]byte, 4096)
				n, err := target.Read(greetingRec)
				if err != nil {
					serverErr <- err
					return
				}
				if err := writeFull(rawConn, greetingRec[:n]); err != nil {
					serverErr <- err
					return
				}
				if err := coal.flush(); err != nil {
					serverErr <- err
					return
				}

				done := make(chan struct{})
				go func() {
					defer close(done)
					_, _ = io.Copy(rawConn, target)
				}()
				_, copyErr := io.Copy(target, rawConn)
				_ = target.SetReadDeadline(time.Now())
				<-done
				if errors.Is(copyErr, syscall.ECONNRESET) || errors.Is(copyErr, syscall.EPIPE) || errors.Is(copyErr, net.ErrClosed) {
					copyErr = nil
				}
				serverErr <- copyErr
				return
			}
		}
	}()

	outerDialer := &Dialer{Config: &Config{
		ServerName: "proxy.example",
		RootCAs:    proxyPKI.caPool,
		NextProtos: []string{"h2", "http/1.1"},
	}}
	defer outerDialer.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	inner, err := outerDialer.DialHTTPConnectTLS(ctx, "tcp", proxyTCP.Addr().String(), &HTTPConnectOptions{
		Authority: targetLn.Addr().String(),
	}, &tls.Config{
		ServerName: "target.example",
		RootCAs:    targetPKI.caPool,
		NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("DialHTTPConnectTLS failed with coalesced post-switch record: %v", err)
	}
	defer inner.Close()

	gotGreeting := make([]byte, len(serverGreeting))
	if _, err := io.ReadFull(inner, gotGreeting); err != nil {
		t.Fatalf("read coalesced inner greeting: %v", err)
	}
	if string(gotGreeting) != serverGreeting {
		t.Fatalf("greeting = %q, want %q", gotGreeting, serverGreeting)
	}

	const ping = "post-coalesced-echo"
	if _, err := inner.Write([]byte(ping)); err != nil {
		t.Fatal(err)
	}
	gotPing := make([]byte, len(ping))
	if _, err := io.ReadFull(inner, gotPing); err != nil {
		t.Fatal(err)
	}
	if string(gotPing) != ping {
		t.Fatalf("echo = %q, want %q", gotPing, ping)
	}

	_ = inner.Close()
	_ = targetLn.Close()
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	<-targetDone
}

func TestHTTPConnectRawSwitchRequiresTLS13(t *testing.T) {
	pki := newTestPKI(t, "proxy.example")

	// Case 1: Outer TLS 1.2 must be rejected by StartTLS.
	ln12, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln12.Close()
	go func() {
		conn, err := ln12.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = http.ReadRequest(bufio.NewReader(conn))
		_ = writeStdlibConnectResponse(conn, "")
		_, _ = io.Copy(io.Discard, conn)
	}()

	dialer := &Dialer{Config: &Config{
		ServerName: "proxy.example",
		RootCAs:    pki.caPool,
		NextProtos: []string{"h2", "http/1.1"},
	}}
	defer dialer.Close()
	tunnel, err := dialer.DialHTTPConnect(t.Context(), "tcp", ln12.Addr().String(), &HTTPConnectOptions{
		Authority: "target.example:443",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	if _, err := tunnel.StartTLS(t.Context(), &tls.Config{ServerName: "target.example"}); !errors.Is(err, errHTTPConnectNotTLS13) {
		t.Fatalf("StartTLS over outer TLS 1.2 error = %v, want %v", err, errHTTPConnectNotTLS13)
	}
	if _, err := tunnel.StartChromeTLS(t.Context(), dialer, &Config{ServerName: "target.example"}); !errors.Is(err, errHTTPConnectNotTLS13) {
		t.Fatalf("StartChromeTLS over outer TLS 1.2 error = %v, want %v", err, errHTTPConnectNotTLS13)
	}

	// Case 2: Inner MaxVersion TLS 1.2 over outer TLS 1.3 must be rejected.
	ln13, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln13.Close()
	go func() {
		conn, err := ln13.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = http.ReadRequest(bufio.NewReader(conn))
		_ = writeStdlibConnectResponse(conn, "")
		_, _ = io.Copy(io.Discard, conn)
	}()
	tunnel13, err := dialer.DialHTTPConnect(t.Context(), "tcp", ln13.Addr().String(), &HTTPConnectOptions{
		Authority: "target.example:443",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel13.Close()
	if _, err := tunnel13.StartTLS(t.Context(), &tls.Config{
		ServerName: "target.example",
		MaxVersion: tls.VersionTLS12,
	}); !errors.Is(err, errHTTPConnectNotTLS13) {
		t.Fatalf("StartTLS with inner MaxVersion TLS 1.2 error = %v, want %v", err, errHTTPConnectNotTLS13)
	}
}

func TestHTTPConnectSwitchContextCancelReturnsContextErr(t *testing.T) {
	proxyPKI := newTestPKI(t, "proxy.example")
	targetPKI := newTestPKI(t, "target.example")

	targetLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{targetPKI.serverCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		conn, err := targetLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.(*tls.Conn).Handshake()
		_, _ = io.Copy(io.Discard, conn)
	}()

	proxyLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{proxyPKI.serverCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()

	// Stall on SWITCH_REQUEST without sending SWITCH_ACK.
	go func() {
		conn, err := proxyLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		target, err := net.Dial("tcp", req.Host)
		if err != nil {
			return
		}
		defer target.Close()
		_ = writeStdlibConnectResponse(conn, "")
		go func() {
			buf := make([]byte, 32<<10)
			for {
				n, rerr := target.Read(buf)
				if n > 0 {
					if writeHTTPConnectFrame(conn, httpConnectFrameData, 0, buf[:n], 0) != nil {
						return
					}
				}
				if rerr != nil {
					return
				}
			}
		}()
		for {
			frame, err := readHTTPConnectFrame(br)
			if err != nil {
				return
			}
			if frame.typ == httpConnectFrameData {
				_ = writeFull(target, frame.payload)
			} else if frame.typ == httpConnectFrameSwitchRequest {
				// Intentionally hang until client cancels context.
				_, _ = io.Copy(io.Discard, br)
				return
			}
		}
	}()

	dialer := &Dialer{Config: &Config{
		ServerName: "proxy.example",
		RootCAs:    proxyPKI.caPool,
		NextProtos: []string{"h2", "http/1.1"},
	}}
	defer dialer.Close()
	tunnel, err := dialer.DialHTTPConnect(t.Context(), "tcp", proxyLn.Addr().String(), &HTTPConnectOptions{
		Authority:  targetLn.Addr().String(),
		SyncSwitch: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	_, err = tunnel.StartTLS(ctx, &tls.Config{
		ServerName: "target.example",
		RootCAs:    targetPKI.caPool,
		NextProtos: []string{"http/1.1"},
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("StartTLS timeout error = %v, want context.DeadlineExceeded", err)
	}
}

// TestHTTPConnectPipelinedNon2xxReturnsConnectError verifies that 2-RTT
// pipelined DialHTTPConnectTLS and DialHTTPConnectChromeTLS still surface
// *HTTPConnectError cleanly when the proxy rejects CONNECT with non-2xx.
func TestHTTPConnectPipelinedNon2xxReturnsConnectError(t *testing.T) {
	proxyPKI := newTestPKI(t, "proxy.example")
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyLn := tls.NewListener(&tlsSingleRecordListener{Listener: rawLn}, &tls.Config{
		Certificates: []tls.Certificate{proxyPKI.serverCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	})
	defer proxyLn.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Proxy-Authenticate", "Bearer")
			http.Error(w, "auth required", http.StatusProxyAuthRequired)
		}),
	}
	go func() {
		_ = srv.Serve(proxyLn)
	}()
	defer srv.Close()

	dialer := &Dialer{Config: &Config{
		ServerName: "proxy.example",
		RootCAs:    proxyPKI.caPool,
		NextProtos: []string{"h2", "http/1.1"},
	}}
	defer dialer.Close()
	opts := &HTTPConnectOptions{Authority: "target.example:443"}

	_, err = dialer.DialHTTPConnectTLS(t.Context(), "tcp", proxyLn.Addr().String(), opts, &tls.Config{
		ServerName: "target.example",
	})
	var connectErr *HTTPConnectError
	if !errors.As(err, &connectErr) || connectErr.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("DialHTTPConnectTLS error = %v, want *HTTPConnectError(407)", err)
	}

	_, err = dialer.DialHTTPConnectChromeTLS(t.Context(), "tcp", proxyLn.Addr().String(), opts, &Config{
		ServerName: "target.example",
	})
	connectErr = nil
	if !errors.As(err, &connectErr) || connectErr.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("DialHTTPConnectChromeTLS error = %v, want *HTTPConnectError(407)", err)
	}
}

// TestHTTPConnectWireShapeCamouflage captures post-handshake wire TLS records
// during a full 2-RTT DialHTTPConnectChromeTLS session against a pure stdlib
// crypto/tls server wrapped in tlsSingleRecordListener and verifies:
//   - CONNECT and first CTH1 DATA(ClientHello) coalesce into one realistic
//     record (> 1500 B, eliminating the separate small CONNECT round trip),
//   - proxy 200 response is realistic size (no bare 61 B reply),
//   - all post-handshake records (before, during, and after raw switch,
//     including close_notify) use TLS 1.3 Application Data type 0x17 only.
func TestHTTPConnectWireShapeCamouflage(t *testing.T) {
	proxyPKI := newTestPKI(t, "proxy.example")
	targetPKI := newTestPKI(t, "target.example")

	targetLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{targetPKI.serverCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		conn, err := targetLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		target := conn.(*tls.Conn)
		if err := target.Handshake(); err != nil {
			return
		}
		_, _ = io.Copy(target, target)
	}()

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyLn := tls.NewListener(&tlsSingleRecordListener{Listener: rawLn}, &tls.Config{
		Certificates: []tls.Certificate{proxyPKI.serverCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	})
	defer proxyLn.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			target, err := net.Dial("tcp", r.Host)
			if err != nil {
				http.Error(w, "bad target", http.StatusBadGateway)
				return
			}
			defer target.Close()
			conn, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			if err := writeStdlibConnectResponse(rw, ""); err != nil {
				return
			}
			if err := rw.Flush(); err != nil {
				return
			}
			_ = serveStdlibHTTPConnectBridge(conn.(*tls.Conn), rw.Reader, target)
		}),
	}
	go func() {
		_ = srv.Serve(proxyLn)
	}()
	defer srv.Close()

	rawTCP, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	capture := &recordCaptureConn{Conn: rawTCP}

	dialer := &Dialer{Config: &Config{
		ServerName: "proxy.example",
		RootCAs:    proxyPKI.caPool,
		NextProtos: []string{"h2", "http/1.1"},
	}}
	defer dialer.Close()

	outerConn, err := dialer.Client(capture, nil)
	if err != nil {
		_ = rawTCP.Close()
		t.Fatal(err)
	}
	if err := outerConn.HandshakeContext(t.Context()); err != nil {
		_ = outerConn.Close()
		t.Fatal(err)
	}
	capture.enabled = true
	outerConn.setSingleRecordRead(true)

	reqBytes, err := buildHTTPConnectRequest(&HTTPConnectOptions{
		Authority: targetLn.Addr().String(),
		Header:    map[string][]string{"Proxy-Authorization": {"Bearer camouflage-test"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	tunnel := &HTTPConnectConn{
		conn:    outerConn,
		br:      bufio.NewReaderSize(outerConn, 4<<10),
		padding: normalizeHTTPConnectPadding(nil),
	}

	inner, err := tunnel.startChromeTLS(t.Context(), dialer, &Config{
		ServerName: "target.example",
		RootCAs:    targetPKI.caPool,
		NextProtos: []string{"http/1.1"},
	}, reqBytes)
	if err != nil {
		t.Fatal(err)
	}

	msg := []byte("GET / HTTP/1.1\r\nHost: target.example\r\n\r\n")
	if _, err := inner.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(inner, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo = %q, want %q", got, msg)
	}
	if err := inner.Close(); err != nil {
		t.Fatal(err)
	}

	writes := capture.snapshotWrites()
	reads := capture.snapshotReads()
	if len(writes) < 4 {
		t.Fatalf("unexpectedly few write records: %v", writes)
	}
	if len(reads) < 3 {
		t.Fatalf("unexpectedly few read records: %v", reads)
	}
	// First post-handshake write coalesces CONNECT + CTH1 DATA(ClientHello)
	// into a single record (> 1500 B), hiding the CONNECT request length.
	if writes[0].length < 1500 {
		t.Fatalf("coalesced CONNECT+ClientHello record too small (%d B): %v", writes[0].length, writes)
	}
	for _, r := range reads {
		if r.typ != 0x17 {
			t.Fatalf("non-0x17 record leaked on read wire: %+v", r)
		}
	}
	for _, w := range writes {
		if w.typ != 0x17 {
			t.Fatalf("non-0x17 record leaked on write wire: %+v", w)
		}
	}
	if reads[0].length < 90 {
		t.Fatalf("first server response record too small (%d B): %v", reads[0].length, reads)
	}
	t.Logf("2-RTT wire writes=%v reads=%v", writes, reads)
}

// tlsSingleRecordListener and tlsSingleRecordConn are a ~40-line pure Go
// standard library wrapper (no chrometls, no unsafe) that feeds at most one
// TLS record at a time into crypto/tls.Conn. After reading SWITCH_REQUEST,
// tls.Conn's internal rawInput buffer is guaranteed empty, so DetachRaw()
// returns the bare *net.TCPConn with any 0-RTT pipelined inner TLS bytes
// intact in the kernel receive buffer (enabling Linux splice(2) via io.Copy).
type tlsSingleRecordListener struct {
	net.Listener
}

func (l *tlsSingleRecordListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &tlsSingleRecordConn{Conn: c}, nil
}

type tlsSingleRecordConn struct {
	net.Conn
	raw  atomic.Bool
	mu   sync.Mutex
	hdr  [5]byte
	hOff int
	hLen int
	rem  int
}

func (c *tlsSingleRecordConn) Read(p []byte) (int, error) {
	if c.raw.Load() {
		return c.Conn.Read(p)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.raw.Load() {
		return c.Conn.Read(p)
	}
	if c.hOff > 0 {
		n := copy(p, c.hdr[c.hOff:])
		c.hOff += n
		if c.hOff == len(c.hdr) {
			c.hOff = 0
			c.hLen = 0
		}
		return n, nil
	}
	if c.rem == 0 {
		for c.hLen < len(c.hdr) {
			n, err := c.Conn.Read(c.hdr[c.hLen:])
			c.hLen += n
			if err != nil {
				return 0, err
			}
		}
		c.rem = int(c.hdr[3])<<8 | int(c.hdr[4])
		n := copy(p, c.hdr[:])
		if n < len(c.hdr) {
			c.hOff = n
		} else {
			c.hLen = 0
		}
		return n, nil
	}
	if len(p) > c.rem {
		p = p[:c.rem]
	}
	n, err := c.Conn.Read(p)
	c.rem -= n
	return n, err
}

func (c *tlsSingleRecordConn) DetachRaw() net.Conn {
	c.raw.Store(true)
	return c.Conn
}

func detachStdlibRaw(outer *tls.Conn) net.Conn {
	raw := outer.NetConn()
	if sc, ok := raw.(*tlsSingleRecordConn); ok {
		return sc.DetachRaw()
	}
	return raw
}

func writeStdlibConnectResponse(w io.Writer, extraHeaders string) error {
	resp := "HTTP/1.1 200 Connection Established\r\n" +
		"Date: " + time.Now().UTC().Format(http.TimeFormat) + "\r\n" +
		"Connection: keep-alive\r\n" +
		extraHeaders + "\r\n"
	_, err := io.WriteString(w, resp)
	return err
}

// serveStdlibHTTPConnectBridge demonstrates a pure Go standard library proxy
// server that strips outer TLS via crypto/tls.(*Conn).NetConn() with zero
// server-side dependency on chrometls.
func serveStdlibHTTPConnectBridge(outer *tls.Conn, clientReader *bufio.Reader, target net.Conn) error {
	padding := normalizeHTTPConnectPadding(nil)
	var frameWriteMu sync.Mutex
	dataFrames := 0
	writeFrame := func(typ httpConnectFrameType, nonce uint64, payload []byte) error {
		frameWriteMu.Lock()
		defer frameWriteMu.Unlock()
		if typ != httpConnectFrameData {
			return writeHTTPConnectFrame(outer, typ, nonce, payload, padding.controlPadding())
		}
		_, err := writeHTTPConnectDataFrames(outer, payload, padding, &dataFrames, nil)
		return err
	}

	targetDone := make(chan struct{})
	var targetErr error
	var stopTargetOnce sync.Once
	stopTargetReader := func() {
		stopTargetOnce.Do(func() {
			_ = target.SetReadDeadline(time.Now())
			<-targetDone
			_ = target.SetReadDeadline(time.Time{})
		})
	}
	defer stopTargetReader()

	go func() {
		defer close(targetDone)
		buf := make([]byte, 32<<10)
		for {
			n, err := target.Read(buf)
			if n > 0 {
				if writeErr := writeFrame(httpConnectFrameData, 0, buf[:n]); writeErr != nil {
					targetErr = writeErr
					return
				}
			}
			if err != nil {
				targetErr = err
				return
			}
		}
	}()

	for {
		frame, err := readHTTPConnectFrame(clientReader)
		if err != nil {
			return err
		}
		switch frame.typ {
		case httpConnectFrameData:
			if err := writeFull(target, frame.payload); err != nil {
				return err
			}
		case httpConnectFrameSwitchRequest:
			if len(frame.payload) != 0 {
				_ = writeFrame(httpConnectFrameError, frame.nonce, []byte("invalid switch request payload"))
				return errors.New("invalid switch request payload")
			}
			if outer.ConnectionState().Version != tls.VersionTLS13 {
				_ = writeFrame(httpConnectFrameError, frame.nonce, []byte("TLS 1.3 required for raw switch"))
				return errHTTPConnectNotTLS13
			}
			stopTargetReader()
			if targetErr != nil && !isTimeout(targetErr) && !errors.Is(targetErr, io.EOF) {
				return targetErr
			}
			if clientReader.Buffered() != 0 {
				return errors.New("unexpected buffered data after switch request")
			}
			if err := writeFrame(httpConnectFrameSwitchAck, frame.nonce, nil); err != nil {
				return err
			}
			rawConn := detachStdlibRaw(outer)
			defer rawConn.Close()

			targetToRawDone := make(chan struct{})
			go func() {
				defer close(targetToRawDone)
				if !errors.Is(targetErr, io.EOF) {
					_, _ = io.Copy(rawConn, target)
				}
				if cw, ok := rawConn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}()
			_, copyErr := io.Copy(target, rawConn)
			if cw, ok := target.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			if copyErr != nil {
				_ = target.SetReadDeadline(time.Now())
			}
			<-targetToRawDone
			if errors.Is(copyErr, syscall.ECONNRESET) || errors.Is(copyErr, syscall.EPIPE) || errors.Is(copyErr, net.ErrClosed) {
				copyErr = nil
			}
			return copyErr
		case httpConnectFrameError:
			return errors.New(string(frame.payload))
		default:
			return errors.New("unexpected client frame")
		}
	}
}
