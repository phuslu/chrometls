// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package http2

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phuslu/chrometls/http2/hpack"
)

type chromeCaptureConn struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	closed chan struct{}
	once   sync.Once
}

func newChromeCaptureConn() *chromeCaptureConn {
	return &chromeCaptureConn{closed: make(chan struct{})}
}

func (c *chromeCaptureConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, io.EOF
}

func (c *chromeCaptureConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}

func (c *chromeCaptureConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *chromeCaptureConn) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...)
}

func (c *chromeCaptureConn) LocalAddr() net.Addr              { return chromeCaptureAddr{} }
func (c *chromeCaptureConn) RemoteAddr() net.Addr             { return chromeCaptureAddr{} }
func (c *chromeCaptureConn) SetDeadline(time.Time) error      { return nil }
func (c *chromeCaptureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *chromeCaptureConn) SetWriteDeadline(time.Time) error { return nil }

type chromeCaptureAddr struct{}

func (chromeCaptureAddr) Network() string { return "capture" }
func (chromeCaptureAddr) String() string  { return "capture" }

type negotiatedCaptureConn struct {
	*chromeCaptureConn
	protocol string
}

func (c *negotiatedCaptureConn) NegotiatedProtocol() string { return c.protocol }

func TestDialTLSValidatesCustomALPN(t *testing.T) {
	raw := &negotiatedCaptureConn{
		chromeCaptureConn: newChromeCaptureConn(),
		protocol:          "http/1.1",
	}
	tr := &Transport{
		DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
			return raw, nil
		},
	}
	_, err := tr.dialTLS(context.Background(), "tcp", "example.com:443", &tls.Config{})
	if err == nil || !strings.Contains(err.Error(), `unexpected ALPN protocol "http/1.1"`) {
		t.Fatalf("dialTLS error = %v, want ALPN mismatch", err)
	}
	select {
	case <-raw.closed:
	default:
		t.Fatal("ALPN mismatch did not close the underlying connection")
	}
}

func TestChromeInitialFrames(t *testing.T) {
	conn := newChromeCaptureConn()
	tr := new(Transport)
	cc, err := tr.newClientConn(conn, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.close()

	got := conn.Bytes()
	if !bytes.HasPrefix(got, []byte(ClientPreface)) {
		t.Fatalf("initial bytes do not contain client preface: %q", got[:min(len(got), len(ClientPreface))])
	}

	fr := NewFramer(io.Discard, bytes.NewReader(got[len(ClientPreface):]))
	first, err := fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	settings, ok := first.(*SettingsFrame)
	if !ok {
		t.Fatalf("first frame = %T, want SETTINGS", first)
	}
	want := []Setting{
		{ID: SettingHeaderTableSize, Val: 64 << 10},
		{ID: SettingEnablePush, Val: 0},
		{ID: SettingInitialWindowSize, Val: 6 << 20},
		{ID: SettingMaxHeaderListSize, Val: 256 << 10},
	}
	if n := settings.NumSettings(); n != len(want) {
		t.Fatalf("settings count = %d, want %d", n, len(want))
	}
	for i, expected := range want {
		if actual := settings.Setting(i); actual != expected {
			t.Fatalf("setting %d = %+v, want %+v", i, actual, expected)
		}
	}

	second, err := fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	windowUpdate, ok := second.(*WindowUpdateFrame)
	if !ok {
		t.Fatalf("second frame = %T, want WINDOW_UPDATE", second)
	}
	if got, want := windowUpdate.Increment, uint32(15<<20-65535); got != want {
		t.Fatalf("connection window update = %d, want %d", got, want)
	}
	if _, err := fr.ReadFrame(); err != io.EOF {
		t.Fatalf("extra initial frame error = %v, want EOF", err)
	}
}

func TestChromeFingerprintCanBeDisabled(t *testing.T) {
	conn := newChromeCaptureConn()
	tr := &Transport{DisableChromeFingerprint: true}
	cc, err := tr.newClientConn(conn, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.close()

	fr := NewFramer(io.Discard, bytes.NewReader(conn.Bytes()[len(ClientPreface):]))
	first, err := fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	settings := first.(*SettingsFrame)
	if got, want := settings.Setting(0).ID, SettingEnablePush; got != want {
		t.Fatalf("first setting ID = %v, want %v", got, want)
	}
	if got, want := settings.Setting(1).Val, uint32(4<<20); got != want {
		t.Fatalf("initial stream window = %d, want %d", got, want)
	}
	if got, want := settings.Setting(2).ID, SettingMaxFrameSize; got != want {
		t.Fatalf("third setting ID = %v, want %v", got, want)
	}
}

func TestChromeRequestHeaderOrder(t *testing.T) {
	req := &http.Request{
		Method: "GET",
		URL:    &url.URL{Scheme: "https", Host: "example.com", Path: "/"},
		Header: http.Header{
			"User-Agent":      {"test-agent"},
			"Accept":          {"text/html"},
			"Accept-Language": {"en-US"},
			"X-Test":          {"value"},
		},
	}
	req = req.WithContext(WithRequestOptions(context.Background(), RequestOptions{
		ChromeProfile: ChromeRequestProfileNavigation,
	}))

	var names []string
	if _, err := encodeRequestHeaders(req, false, 0, true, defaultChromeConnectUserAgent(), func(name, _ string) {
		names = append(names, name)
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		":method",
		":authority",
		":scheme",
		":path",
		"sec-ch-ua",
		"sec-ch-ua-mobile",
		"sec-ch-ua-platform",
		"upgrade-insecure-requests",
		"user-agent",
		"accept",
		"sec-fetch-site",
		"sec-fetch-mode",
		"sec-fetch-user",
		"sec-fetch-dest",
		"accept-language",
		"priority",
		"x-test",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("header order = %v, want %v", names, want)
	}
}

func TestChromeCustomRequestHeaderOrder(t *testing.T) {
	req := &http.Request{
		Method: "GET",
		URL:    &url.URL{Scheme: "https", Host: "example.com", Path: "/"},
		Header: http.Header{
			"User-Agent": {"test-agent"},
			"Accept":     {"text/html"},
			"X-Test":     {"value"},
		},
	}
	req = req.WithContext(WithRequestOptions(context.Background(), RequestOptions{
		HeaderOrder: []string{"X-Test", "User-Agent"},
	}))

	var names []string
	if _, err := encodeRequestHeaders(req, false, 0, true, defaultChromeConnectUserAgent(), func(name, _ string) {
		names = append(names, name)
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		":method",
		":authority",
		":scheme",
		":path",
		"x-test",
		"user-agent",
		"accept",
		"accept-language",
		"sec-ch-ua",
		"sec-ch-ua-mobile",
		"sec-ch-ua-platform",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("header order = %v, want %v", names, want)
	}
}

func TestChromeSecCHUAGrease(t *testing.T) {
	tests := []struct {
		major int
		want  string
	}{
		{154, `"Not A(Brand";v="99", "Chromium";v="154"`},
		{155, `"Chromium";v="155", "Not(A:Brand";v="24"`},
		{156, `"Not:A-Brand";v="8", "Chromium";v="156"`},
		{157, `"Chromium";v="157", "Not-A.Brand";v="99"`},
		{158, `"Not.A/Brand";v="24", "Chromium";v="158"`},
	}
	for _, tt := range tests {
		if got := chromeSecCHUA(tt.major); got != tt.want {
			t.Errorf("chromeSecCHUA(%d) = %q, want %q", tt.major, got, tt.want)
		}
	}
}

func TestChromeNavigationHeaders(t *testing.T) {
	got := ChromeNavigationHeaders()
	want := map[string]string{
		"Sec-Ch-Ua":                 `"Not.A/Brand";v="24", "Chromium";v="158"`,
		"Sec-Ch-Ua-Mobile":          "?0",
		"Sec-Ch-Ua-Platform":        `"` + chromeNavigationPlatform() + `"`,
		"Upgrade-Insecure-Requests": "1",
		"Sec-Fetch-Site":            "none",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-User":            "?1",
		"Sec-Fetch-Dest":            "document",
		"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
		"Accept-Language":           "en-US,en;q=0.9",
		"Priority":                  "u=0, i",
	}
	if len(got) != len(want) {
		t.Fatalf("navigation header count = %d, want %d: %v", len(got), len(want), got)
	}
	for name, value := range want {
		if got := got.Get(name); got != value {
			t.Errorf("%s = %q, want %q", name, got, value)
		}
	}

	got.Set("Accept", "application/json")
	if next := ChromeNavigationHeaders(); next.Get("Accept") == "application/json" {
		t.Fatal("ChromeNavigationHeaders returned shared mutable header state")
	}
}

func TestChromeDefaultNavigationHeaders(t *testing.T) {
	tests := []struct {
		method     string
		navigation bool
	}{
		{method: http.MethodGet},
		{method: http.MethodPost, navigation: true},
		{method: http.MethodConnect, navigation: true},
	}
	for _, tt := range tests {
		t.Run(tt.method, func(t *testing.T) {
			req := &http.Request{
				Method: tt.method,
				URL:    &url.URL{Scheme: "https", Host: "example.com", Path: "/"},
				Header: http.Header{},
			}

			headers := make(http.Header)
			if _, err := encodeRequestHeaders(req, false, 0, true, defaultChromeConnectUserAgent(), func(name, value string) {
				headers.Add(name, value)
			}); err != nil {
				t.Fatal(err)
			}
			want := make(http.Header)
			want.Set("Sec-Ch-Ua", `"Not.A/Brand";v="24", "Chromium";v="158"`)
			want.Set("Sec-Ch-Ua-Mobile", "?0")
			want.Set("Sec-Ch-Ua-Platform", `"`+chromeNavigationPlatform()+`"`)
			want.Set("Accept-Language", "en-US,en;q=0.9")
			if tt.navigation {
				for name, values := range ChromeNavigationHeaders() {
					want[name] = values
				}
			}
			for name, values := range want {
				if got := headers.Values(name); !slices.Equal(got, values) {
					t.Errorf("%s = %q, want %q", name, got, values)
				}
			}
			for _, name := range []string{
				"upgrade-insecure-requests",
				"sec-fetch-site",
				"sec-fetch-mode",
				"sec-fetch-user",
				"sec-fetch-dest",
				"accept",
				"priority",
			} {
				has := headers.Get(name) != ""
				if has != tt.navigation {
					t.Errorf("%s presence = %v, want navigation %v", name, has, tt.navigation)
				}
			}
			if len(req.Header) != 0 {
				t.Fatalf("request headers were mutated: %v", req.Header)
			}
		})
	}
}

func TestChromeConnectNavigationHeadersMatchPost(t *testing.T) {
	encode := func(method string) http.Header {
		req := &http.Request{
			Method: method,
			URL:    &url.URL{Scheme: "https", Host: "example.com", Path: "/"},
			Header: http.Header{},
		}
		headers := make(http.Header)
		if _, err := encodeRequestHeaders(req, false, 0, true, defaultChromeConnectUserAgent(), func(name, value string) {
			if !strings.HasPrefix(name, ":") && name != "content-length" {
				headers.Add(name, value)
			}
		}); err != nil {
			t.Fatal(err)
		}
		return headers
	}

	post := encode(http.MethodPost)
	connect := encode(http.MethodConnect)
	if !reflect.DeepEqual(connect, post) {
		t.Fatalf("CONNECT navigation headers = %v, want POST navigation headers %v", connect, post)
	}
}

func TestChromeAcceptLanguage(t *testing.T) {
	encode := func(header http.Header, custom string) http.Header {
		req := &http.Request{
			Method: http.MethodGet,
			URL:    &url.URL{Scheme: "https", Host: "example.com", Path: "/"},
			Header: header,
		}
		headers := make(http.Header)
		if _, err := encodeRequestHeadersWithAcceptLanguage(req, false, 0, true, defaultChromeConnectUserAgent(), custom, func(name, value string) {
			headers.Add(name, value)
		}); err != nil {
			t.Fatal(err)
		}
		return headers
	}

	if got, want := encode(nil, "fr-FR,fr;q=0.9").Get("accept-language"), "fr-FR,fr;q=0.9"; got != want {
		t.Fatalf("custom Accept-Language = %q, want %q", got, want)
	}
	if got, want := encode(http.Header{"Accept-Language": {"ja-JP"}}, "fr-FR,fr;q=0.9").Get("accept-language"), "ja-JP"; got != want {
		t.Fatalf("explicit Accept-Language = %q, want %q", got, want)
	}
	if got := encode(http.Header{"Accept-Language": {""}}, "fr-FR,fr;q=0.9").Get("accept-language"); got != "" {
		t.Fatalf("disabled Accept-Language = %q, want omitted", got)
	}
}

func TestChromeNavigationHeaderOverrides(t *testing.T) {
	req := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Scheme: "https", Host: "example.com", Path: "/"},
		Header: http.Header{
			"Accept":           {"application/json"},
			"Sec-Fetch-Site":   {"same-origin"},
			"Sec-Fetch-Mode":   {"cors"},
			"Sec-Fetch-Dest":   {"empty"},
			"X-Not-Navigation": {"preserved"},
		},
	}
	req = req.WithContext(WithRequestOptions(context.Background(), RequestOptions{
		ChromeProfile: ChromeRequestProfileNavigation,
	}))

	headers := make(http.Header)
	if _, err := encodeRequestHeaders(req, false, 0, true, defaultChromeConnectUserAgent(), func(name, value string) {
		headers.Add(name, value)
	}); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"upgrade-insecure-requests": "1",
		"accept":                    "application/json",
		"sec-fetch-site":            "same-origin",
		"sec-fetch-mode":            "cors",
		"sec-fetch-dest":            "empty",
		"x-not-navigation":          "preserved",
		"sec-ch-ua-mobile":          "?0",
		"sec-fetch-user":            "?1",
		"priority":                  "u=0, i",
		"sec-ch-ua-platform":        `"` + chromeNavigationPlatform() + `"`,
		"accept-language":           "en-US,en;q=0.9",
	} {
		if got := headers.Get(name); got != value {
			t.Errorf("%s = %q, want %q", name, got, value)
		}
	}
}

func TestChromeNavigationHeadersProfile(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		chrome     bool
		profile    ChromeRequestProfile
		navigation bool
	}{
		{name: "HEAD default", method: http.MethodHead, chrome: true},
		{name: "GET default", method: http.MethodGet, chrome: true},
		{name: "GET navigation", method: http.MethodGet, chrome: true, profile: ChromeRequestProfileNavigation, navigation: true},
		{name: "POST default", method: http.MethodPost, chrome: true, navigation: true},
		{name: "POST disabled", method: http.MethodPost, chrome: true, profile: ChromeRequestProfileNone},
		{name: "CONNECT default", method: http.MethodConnect, chrome: true, navigation: true},
		{name: "CONNECT disabled", method: http.MethodConnect, chrome: true, profile: ChromeRequestProfileNone},
		{name: "legacy GET", method: http.MethodGet, chrome: false},
		{name: "legacy POST", method: http.MethodPost, chrome: false},
		{name: "legacy CONNECT", method: http.MethodConnect, chrome: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := &http.Request{
				Method: tt.method,
				URL:    &url.URL{Scheme: "https", Host: "example.com", Path: "/"},
				Header: http.Header{},
			}
			req = req.WithContext(WithRequestOptions(context.Background(), RequestOptions{
				ChromeProfile: tt.profile,
			}))
			var found bool
			if _, err := encodeRequestHeaders(req, false, 0, tt.chrome, defaultChromeConnectUserAgent(), func(name, _ string) {
				if name == "sec-fetch-site" {
					found = true
				}
			}); err != nil {
				t.Fatal(err)
			}
			if found != tt.navigation {
				t.Fatalf("sec-fetch-site presence = %v, want %v", found, tt.navigation)
			}
		})
	}
}

func TestChromeGeneratedHeaderOrder(t *testing.T) {
	req := &http.Request{
		Method:        "POST",
		URL:           &url.URL{Scheme: "https", Host: "example.com", Path: "/submit"},
		Header:        http.Header{"Accept": {"text/html"}},
		Body:          io.NopCloser(strings.NewReader("hello")),
		ContentLength: 5,
	}

	var names []string
	if _, err := encodeRequestHeaders(req, true, 0, true, defaultChromeConnectUserAgent(), func(name, _ string) {
		names = append(names, name)
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		":method",
		":authority",
		":scheme",
		":path",
		"sec-ch-ua",
		"sec-ch-ua-mobile",
		"sec-ch-ua-platform",
		"upgrade-insecure-requests",
		"user-agent",
		"accept",
		"sec-fetch-site",
		"sec-fetch-mode",
		"sec-fetch-user",
		"sec-fetch-dest",
		"accept-encoding",
		"accept-language",
		"priority",
		"content-length",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("header order = %v, want %v", names, want)
	}
}

func TestChromeConnectPseudoHeaderOrder(t *testing.T) {
	req := &http.Request{
		Method: "CONNECT",
		URL:    &url.URL{Host: "example.com:443"},
		Header: http.Header{"User-Agent": {"test-agent"}},
	}

	var names []string
	if _, err := encodeRequestHeaders(req, false, 0, true, defaultChromeConnectUserAgent(), func(name, _ string) {
		names = append(names, name)
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		":method",
		":authority",
		"sec-ch-ua",
		"sec-ch-ua-mobile",
		"sec-ch-ua-platform",
		"upgrade-insecure-requests",
		"user-agent",
		"accept",
		"sec-fetch-site",
		"sec-fetch-mode",
		"sec-fetch-user",
		"sec-fetch-dest",
		"accept-language",
		"priority",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("CONNECT header order = %v, want %v", names, want)
	}
}

func TestChromeExtendedConnectPseudoHeaderOrder(t *testing.T) {
	req := &http.Request{
		Method: "CONNECT",
		URL:    &url.URL{Scheme: "https", Host: "example.com", Path: "/wt"},
		Header: http.Header{
			":protocol":  {"webtransport"},
			"User-Agent": {"test-agent"},
		},
	}

	var names []string
	if _, err := encodeRequestHeaders(req, false, 0, true, defaultChromeConnectUserAgent(), func(name, _ string) {
		names = append(names, name)
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		":scheme",
		":path",
		":protocol",
		":method",
		":authority",
		"sec-ch-ua",
		"sec-ch-ua-mobile",
		"sec-ch-ua-platform",
		"upgrade-insecure-requests",
		"user-agent",
		"accept",
		"sec-fetch-site",
		"sec-fetch-mode",
		"sec-fetch-user",
		"sec-fetch-dest",
		"accept-language",
		"priority",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("extended CONNECT header order = %v, want %v", names, want)
	}
}

func TestChromeWebSocketConnectPseudoHeaderOrder(t *testing.T) {
	req := &http.Request{
		Method: "CONNECT",
		URL:    &url.URL{Scheme: "https", Host: "example.com", Path: "/chat"},
		Header: http.Header{
			":protocol":  {"websocket"},
			"User-Agent": {"test-agent"},
		},
	}

	var names []string
	if _, err := encodeRequestHeaders(req, false, 0, true, defaultChromeConnectUserAgent(), func(name, _ string) {
		names = append(names, name)
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		":method",
		":authority",
		":scheme",
		":path",
		":protocol",
		"sec-ch-ua",
		"sec-ch-ua-mobile",
		"sec-ch-ua-platform",
		"upgrade-insecure-requests",
		"user-agent",
		"accept",
		"sec-fetch-site",
		"sec-fetch-mode",
		"sec-fetch-user",
		"sec-fetch-dest",
		"accept-language",
		"priority",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("websocket CONNECT header order = %v, want %v", names, want)
	}
}

func TestChromeConnectDefaultUserAgent(t *testing.T) {
	req := &http.Request{
		Method: "CONNECT",
		URL:    &url.URL{Host: "example.com:443"},
		Header: http.Header{},
	}

	headers := make(map[string][]string)
	if _, err := encodeRequestHeaders(req, false, 0, true, defaultChromeConnectUserAgent(), func(name, value string) {
		headers[name] = append(headers[name], value)
	}); err != nil {
		t.Fatal(err)
	}
	if got := headers["user-agent"]; len(got) != 1 || !strings.Contains(got[0], "Chrome/158.0.0.0") {
		t.Fatalf("CONNECT user-agent = %q, want Chrome 158", got)
	}
	if got := headers["accept-encoding"]; len(got) != 0 {
		t.Fatalf("CONNECT accept-encoding = %q, want none", got)
	}
}

func TestChromeConnectCanDisableUserAgent(t *testing.T) {
	req := &http.Request{
		Method: "CONNECT",
		URL:    &url.URL{Host: "example.com:443"},
		Header: http.Header{"User-Agent": {""}},
	}

	var userAgent []string
	if _, err := encodeRequestHeaders(req, false, 0, true, defaultChromeConnectUserAgent(), func(name, value string) {
		if name == "user-agent" {
			userAgent = append(userAgent, value)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if len(userAgent) != 0 {
		t.Fatalf("CONNECT user-agent = %q, want omitted", userAgent)
	}
}

func TestChromeConnectCustomUserAgent(t *testing.T) {
	req := &http.Request{
		Method: "CONNECT",
		URL:    &url.URL{Host: "example.com:443"},
		Header: http.Header{},
	}

	var userAgent string
	if _, err := encodeRequestHeaders(req, false, 0, true, "Chrome/158 custom", func(name, value string) {
		if name == "user-agent" {
			userAgent = value
		}
	}); err != nil {
		t.Fatal(err)
	}
	if got, want := userAgent, "Chrome/158 custom"; got != want {
		t.Fatalf("CONNECT user-agent = %q, want %q", got, want)
	}
}

func TestChromeConnectPreservesExplicitUserAgent(t *testing.T) {
	req := &http.Request{
		Method: "CONNECT",
		URL:    &url.URL{Host: "example.com:443"},
		Header: http.Header{"User-Agent": {"Chrome/158.0.0.0"}},
	}

	var userAgent string
	if _, err := encodeRequestHeaders(req, false, 0, true, defaultChromeConnectUserAgent(), func(name, value string) {
		if name == "user-agent" {
			userAgent = value
		}
	}); err != nil {
		t.Fatal(err)
	}
	if got, want := userAgent, "Chrome/158.0.0.0"; got != want {
		t.Fatalf("CONNECT user-agent = %q, want %q", got, want)
	}
}

func TestChromeExtendedConnectGetsDefaultUserAgent(t *testing.T) {
	req := &http.Request{
		Method: "CONNECT",
		URL:    &url.URL{Scheme: "https", Host: "example.com", Path: "/chat"},
		Header: http.Header{":protocol": {"websocket"}},
	}

	var userAgent string
	if _, err := encodeRequestHeaders(req, false, 0, true, defaultChromeConnectUserAgent(), func(name, value string) {
		if name == "user-agent" {
			userAgent = value
		}
	}); err != nil {
		t.Fatal(err)
	}
	if got, want := userAgent, defaultChromeConnectUserAgent(); got != want {
		t.Fatalf("extended CONNECT user-agent = %q, want %q", got, want)
	}
}

func TestChromeCookieCrumbs(t *testing.T) {
	req := &http.Request{
		Method: "GET",
		URL:    &url.URL{Scheme: "https", Host: "example.com", Path: "/"},
		Header: http.Header{"Cookie": {" a=1; b=2; "}},
	}

	var fields []string
	if _, err := encodeRequestHeaders(req, false, 0, true, defaultChromeConnectUserAgent(), func(name, value string) {
		if name == "cookie" {
			fields = append(fields, name+"="+value)
		}
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{"cookie=a=1", "cookie=b=2", "cookie="}
	if !slices.Equal(fields, want) {
		t.Fatalf("cookie crumbs = %v, want %v", fields, want)
	}
}

func TestChromePriorityDependencies(t *testing.T) {
	var deps chromePriorityDependencies
	first := deps.onStreamCreation(1, RequestPriorityDefault)
	if first.StreamDep != 0 || !first.Exclusive || first.Weight != 146 {
		t.Fatalf("first priority = %+v, want parent 0, exclusive, weight byte 146", first)
	}
	second := deps.onStreamCreation(3, RequestPriorityDefault)
	if second.StreamDep != 1 || !second.Exclusive || second.Weight != 146 {
		t.Fatalf("second priority = %+v, want parent 1, exclusive, weight byte 146", second)
	}
	high := deps.onStreamCreation(5, RequestPriorityHighest)
	if high.StreamDep != 0 || high.Weight != 255 {
		t.Fatalf("highest priority = %+v, want parent 0, weight byte 255", high)
	}
}

func TestChromeHeadersFramePriority(t *testing.T) {
	conn := newChromeCaptureConn()
	tr := new(Transport)
	cc, err := tr.newClientConn(conn, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.close()

	initialLen := len(conn.Bytes())
	priority := cc.priorityDeps.onStreamCreation(1, RequestPriorityDefault)
	cc.wmu.Lock()
	err = cc.writeHeaders(1, true, int(cc.maxFrameSize), []byte{0x82}, priority)
	cc.wmu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	fr := NewFramer(io.Discard, bytes.NewReader(conn.Bytes()[initialLen:]))
	frame, err := fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	headers, ok := frame.(*HeadersFrame)
	if !ok {
		t.Fatalf("frame = %T, want HEADERS", frame)
	}
	if !headers.Flags.Has(FlagHeadersPriority) {
		t.Fatal("HEADERS frame does not have PRIORITY flag")
	}
	if got, want := headers.Priority.StreamDep, uint32(0); got != want {
		t.Fatalf("priority dependency = %d, want %d", got, want)
	}
	if !headers.Priority.Exclusive {
		t.Fatal("priority dependency is not exclusive")
	}
	if got, want := headers.Priority.Weight, uint8(146); got != want {
		t.Fatalf("priority weight = %d, want %d", got, want)
	}
}

func TestTransportRequestPriorityPrecedence(t *testing.T) {
	highTransport := &Transport{DefaultRequestPriority: RequestPriorityHighest}
	if got, want := highTransport.requestPriority(context.Background()), RequestPriorityHighest; got != want {
		t.Fatalf("transport priority = %v, want %v", got, want)
	}

	ctx := WithRequestOptions(context.Background(), RequestOptions{Priority: RequestPriorityLowest})
	if got, want := highTransport.requestPriority(ctx), RequestPriorityLowest; got != want {
		t.Fatalf("request priority = %v, want %v", got, want)
	}

	if got, want := new(Transport).requestPriority(context.Background()), RequestPriorityDefault; got != want {
		t.Fatalf("default transport priority = %v, want %v", got, want)
	}
}

func TestChromeConfiguredDefaultHeaderPriority(t *testing.T) {
	conn := newChromeCaptureConn()
	tr := &Transport{DefaultRequestPriority: RequestPriorityHighest}
	cc, err := tr.newClientConn(conn, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.close()

	initialLen := len(conn.Bytes())
	priority := cc.priorityDeps.onStreamCreation(1, tr.requestPriority(context.Background()))
	cc.wmu.Lock()
	err = cc.writeHeaders(1, true, int(cc.maxFrameSize), []byte{0x82}, priority)
	cc.wmu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	fr := NewFramer(io.Discard, bytes.NewReader(conn.Bytes()[initialLen:]))
	frame, err := fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	headers := frame.(*HeadersFrame)
	if got, want := headers.Priority.Weight, uint8(255); got != want {
		t.Fatalf("configured priority weight = %d, want %d", got, want)
	}
}

func TestChromeMaxDataFrameSize(t *testing.T) {
	tests := []struct {
		name        string
		disable     bool
		peerMax     uint32
		wantPayload int
	}{
		{
			name:        "chrome default",
			peerMax:     16 << 10,
			wantPayload: chromeMaxDataFramePayload,
		},
		{
			name:        "chrome caps larger peer setting",
			peerMax:     64 << 10,
			wantPayload: chromeMaxDataFramePayload,
		},
		{
			name:        "chrome honors smaller peer setting",
			peerMax:     8 << 10,
			wantPayload: 8 << 10,
		},
		{
			name:        "legacy uses peer setting",
			disable:     true,
			peerMax:     64 << 10,
			wantPayload: 64 << 10,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cc := &ClientConn{
				t:            &Transport{DisableChromeFingerprint: tt.disable},
				maxFrameSize: tt.peerMax,
			}
			if got := cc.maxDataFrameSize(); got != tt.wantPayload {
				t.Fatalf("maxDataFrameSize() = %d, want %d", got, tt.wantPayload)
			}
		})
	}
}

func TestChromeAwaitFlowControlCapsDataFrame(t *testing.T) {
	tr := new(Transport)
	cc := &ClientConn{
		t:            tr,
		maxFrameSize: 64 << 10,
	}
	cc.cond = sync.NewCond(&cc.mu)
	cs := &clientStream{
		cc:        cc,
		ctx:       context.Background(),
		abort:     make(chan struct{}),
		reqCancel: make(chan struct{}),
	}
	got, err := cs.awaitFlowControl(64<<10, cc.maxDataFrameSize())
	if err != nil {
		t.Fatal(err)
	}
	if got != chromeMaxDataFramePayload {
		t.Fatalf("flow control grant = %d, want %d", got, chromeMaxDataFramePayload)
	}
}

func TestChromeUploadDataFrameSize(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	body := bytes.Repeat([]byte("x"), 2*chromeMaxDataFramePayload+10)
	serverErr := make(chan error, 1)
	var dataSizes []int
	go func() {
		defer close(serverErr)
		serverConn, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer serverConn.Close()
		preface := make([]byte, len(ClientPreface))
		if _, err := io.ReadFull(serverConn, preface); err != nil {
			serverErr <- err
			return
		}
		if !bytes.Equal(preface, []byte(ClientPreface)) {
			serverErr <- fmt.Errorf("invalid client preface")
			return
		}
		fr := NewFramer(serverConn, serverConn)
		first, err := fr.ReadFrame()
		if err != nil {
			serverErr <- err
			return
		}
		if _, ok := first.(*SettingsFrame); !ok {
			serverErr <- fmt.Errorf("first frame = %T, want SETTINGS", first)
			return
		}
		if err := fr.WriteSettings(
			Setting{ID: SettingInitialWindowSize, Val: 1 << 20},
			Setting{ID: SettingMaxFrameSize, Val: 64 << 10},
		); err != nil {
			serverErr <- err
			return
		}

		var streamID uint32
		for {
			frame, err := fr.ReadFrame()
			if err != nil {
				serverErr <- err
				return
			}
			switch frame := frame.(type) {
			case *HeadersFrame:
				streamID = frame.StreamID
			case *DataFrame:
				if frame.StreamID != streamID {
					continue
				}
				dataSizes = append(dataSizes, len(frame.Data()))
				if frame.StreamEnded() {
					var hbuf bytes.Buffer
					enc := hpack.NewEncoder(&hbuf)
					if err := enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"}); err != nil {
						serverErr <- err
						return
					}
					if err := fr.WriteHeaders(HeadersFrameParam{
						StreamID:      streamID,
						BlockFragment: hbuf.Bytes(),
						EndStream:     true,
						EndHeaders:    true,
					}); err != nil {
						serverErr <- err
						return
					}
					serverErr <- nil
					return
				}
			}
		}
	}()

	tr := &Transport{
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", ln.Addr().String())
		},
	}
	req, err := http.NewRequest(http.MethodPost, "https://example.com/upload", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	tr.CloseIdleConnections()
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	if len(dataSizes) < 3 {
		t.Fatalf("DATA frame count = %d, want at least 3", len(dataSizes))
	}
	for i, size := range dataSizes {
		if size > chromeMaxDataFramePayload {
			t.Fatalf("DATA frame %d payload = %d, want <= %d", i, size, chromeMaxDataFramePayload)
		}
	}
}

func TestChromePrefacePing(t *testing.T) {
	conn := newChromeCaptureConn()
	tr := new(Transport)
	cc, err := tr.newClientConn(conn, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.close()

	initialLen := len(conn.Bytes())
	cc.lastRead.Store(time.Now().Add(-11 * time.Second).UnixNano())
	cc.wmu.Lock()
	cc.maybeWritePrefacePingLocked()
	err = cc.bw.Flush()
	cc.wmu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	fr := NewFramer(io.Discard, bytes.NewReader(conn.Bytes()[initialLen:]))
	frame, err := fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	ping, ok := frame.(*PingFrame)
	if !ok {
		t.Fatalf("frame = %T, want PING", frame)
	}
	if ping.IsAck() {
		t.Fatal("preface PING unexpectedly has ACK flag")
	}
	if got, want := binary.BigEndian.Uint64(ping.Data[:]), uint64(1); got != want {
		t.Fatalf("PING payload = %d, want %d", got, want)
	}

	cc.wmu.Lock()
	cc.maybeWritePrefacePingLocked()
	err = cc.bw.Flush()
	cc.wmu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(conn.Bytes()), initialLen+17; got != want {
		t.Fatalf("second in-flight PING added bytes: got %d, want %d", got, want)
	}
}

func TestChromePingStatus(t *testing.T) {
	const interval = 10 * time.Second
	now := time.Now()

	if hung, next := chromePingStatus(now, now.Add(-time.Second), now.Add(-interval), interval); hung || next <= 0 {
		t.Fatalf("active connection status = hung %v, next %v; want alive with retry", hung, next)
	}
	if hung, _ := chromePingStatus(now, now.Add(-interval-time.Second), now.Add(-interval), interval); !hung {
		t.Fatal("connection without reads for a hung interval was treated as alive")
	}
	if hung, _ := chromePingStatus(now, now.Add(-time.Second), now, interval); !hung {
		t.Fatal("connection with reads before the last check was treated as alive")
	}
}

func TestChromeLargeHeadersRespectMaxFrameSize(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	hugeVal := strings.Repeat("a", 30000)
	serverErr := make(chan error, 1)
	go func() {
		defer close(serverErr)
		serverRaw, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer serverRaw.Close()
		preface := make([]byte, len(ClientPreface))
		if _, err := io.ReadFull(serverRaw, preface); err != nil {
			serverErr <- err
			return
		}
		fr := NewFramer(serverRaw, serverRaw)
		if _, err := fr.ReadFrame(); err != nil { // SETTINGS
			serverErr <- err
			return
		}
		if _, err := fr.ReadFrame(); err != nil { // WINDOW_UPDATE
			serverErr <- err
			return
		}
		// Advertise default SETTINGS_MAX_FRAME_SIZE = 16384.
		if err := fr.WriteSettings(); err != nil {
			serverErr <- err
			return
		}

		var headerBlock bytes.Buffer
		var streamID uint32
		frameCount := 0
		for {
			var hdr [9]byte
			if _, err := io.ReadFull(serverRaw, hdr[:]); err != nil {
				serverErr <- err
				return
			}
			payloadLen := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
			ftype := FrameType(hdr[3])
			flags := Flags(hdr[4])
			sid := binary.BigEndian.Uint32(hdr[5:9]) & (1<<31 - 1)
			payload := make([]byte, payloadLen)
			if _, err := io.ReadFull(serverRaw, payload); err != nil {
				serverErr <- err
				return
			}
			if ftype == FrameSettings {
				continue
			}
			if payloadLen > chromeDefaultMaxFrameSize {
				serverErr <- fmt.Errorf("frame %d (type=%v) payload len = %d, exceeds max frame size %d",
					frameCount, ftype, payloadLen, chromeDefaultMaxFrameSize)
				return
			}
			if frameCount == 0 {
				if ftype != FrameHeaders {
					serverErr <- fmt.Errorf("first request frame = %v, want HEADERS", ftype)
					return
				}
				if !flags.Has(FlagHeadersPriority) {
					serverErr <- fmt.Errorf("HEADERS missing PRIORITY flag")
					return
				}
				streamID = sid
				headerBlock.Write(payload[5:])
			} else {
				if ftype != FrameContinuation {
					serverErr <- fmt.Errorf("frame %d = %v, want CONTINUATION", frameCount, ftype)
					return
				}
				headerBlock.Write(payload)
			}
			frameCount++
			if flags.Has(FlagHeadersEndHeaders) {
				break
			}
		}
		if frameCount < 2 {
			serverErr <- fmt.Errorf("expected HEADERS + CONTINUATION split, got %d frames", frameCount)
			return
		}

		var gotHuge string
		dec := hpack.NewDecoder(64<<10, func(f hpack.HeaderField) {
			if f.Name == "x-huge" {
				gotHuge = f.Value
			}
		})
		if _, err := dec.Write(headerBlock.Bytes()); err != nil {
			serverErr <- err
			return
		}
		if gotHuge != hugeVal {
			serverErr <- fmt.Errorf("decoded x-huge len = %d, want %d", len(gotHuge), len(hugeVal))
			return
		}

		var respBuf bytes.Buffer
		enc := hpack.NewEncoder(&respBuf)
		if err := enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"}); err != nil {
			serverErr <- err
			return
		}
		serverErr <- fr.WriteHeaders(HeadersFrameParam{
			StreamID:      streamID,
			BlockFragment: respBuf.Bytes(),
			EndStream:     true,
			EndHeaders:    true,
		})
	}()

	tr := &Transport{
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", ln.Addr().String())
		},
	}
	req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Huge", hugeVal)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip failed: %v (serverErr=%v)", err, <-serverErr)
	}
	_ = resp.Body.Close()
	tr.CloseIdleConnections()
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestChromeRegularGETDefaultUserAgent(t *testing.T) {
	req := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Scheme: "https", Host: "example.com", Path: "/"},
		Header: http.Header{},
	}

	var chromeUA string
	if _, err := encodeRequestHeaders(req, false, 0, true, defaultChromeConnectUserAgent(), func(name, value string) {
		if name == "user-agent" {
			chromeUA = value
		}
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(chromeUA, "Chrome/158.0.0.0") {
		t.Fatalf("Chrome GET user-agent = %q, want Chrome 158", chromeUA)
	}
	if strings.Contains(chromeUA, "aarch64") || strings.Contains(chromeUA, "Linux arm") {
		t.Fatalf("Chrome user-agent did not freeze Linux platform token: %q", chromeUA)
	}

	var legacyUA string
	if _, err := encodeRequestHeaders(req, false, 0, false, "", func(name, value string) {
		if name == "user-agent" {
			legacyUA = value
		}
	}); err != nil {
		t.Fatal(err)
	}
	if legacyUA != defaultUserAgent {
		t.Fatalf("legacy GET user-agent = %q, want %q", legacyUA, defaultUserAgent)
	}
}

func TestChromePrefacePingStaleTimerDoesNotKillNewPing(t *testing.T) {
	conn := newChromeCaptureConn()
	tr := new(Transport)
	cc, err := tr.newClientConn(conn, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.close()

	cc.lastRead.Store(time.Now().Add(-11 * time.Second).UnixNano())
	cc.wmu.Lock()
	cc.maybeWritePrefacePingLocked()
	_ = cc.bw.Flush()
	cc.wmu.Unlock()

	cc.ackPrefacePing(1)

	cc.lastRead.Store(time.Now().Add(-11 * time.Second).UnixNano())
	cc.wmu.Lock()
	cc.maybeWritePrefacePingLocked()
	_ = cc.bw.Flush()
	cc.wmu.Unlock()

	// Stale callback for PING #1 must not close the connection while PING #2 is active.
	cc.checkPrefacePing(1)

	cc.mu.Lock()
	closed := cc.closed
	cc.mu.Unlock()
	if closed {
		t.Fatal("stale preface PING timer closed connection with active PING #2")
	}
}

func TestOutflowRefundRestoresConnectionWindow(t *testing.T) {
	var connFlow connOutflow
	connFlow.init()
	streamFlow := outflow{conn: &connFlow}

	before, ok := streamFlow.available()
	if !ok || before != initialWindowSize {
		t.Fatalf("initial available = (%d, %v), want (%d, true)", before, ok, initialWindowSize)
	}
	streamFlow.take(1024)
	streamFlow.refund(1024)
	after, ok := streamFlow.available()
	if !ok || after != initialWindowSize || connFlow.n != initialWindowSize {
		t.Fatalf("after refund available = (%d, %v) conn=%d, want %d", after, ok, connFlow.n, initialWindowSize)
	}
}
