// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package http2

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestWindowUpdateWriterCoalesces(t *testing.T) {
	client, server := net.Pipe()
	cc := &ClientConn{
		tconn:          client,
		readerDone:     make(chan struct{}),
		windowUpdateCh: make(chan windowUpdate, windowUpdateQueueSize),
	}
	cc.bw = bufio.NewWriter(stickyErrWriter{
		conn: client,
		err:  &cc.werr,
	})
	cc.fr = NewFramer(cc.bw, bytes.NewReader(nil))
	go cc.windowUpdateWriter()
	defer func() {
		close(cc.readerDone)
		_ = client.Close()
		_ = server.Close()
	}()

	cc.enqueueWindowUpdate(1, 100, 100)
	cc.enqueueWindowUpdate(1, 200, 200)
	cc.enqueueWindowUpdate(3, 0, 50)

	_ = server.SetReadDeadline(time.Now().Add(time.Second))
	fr := NewFramer(io.Discard, server)
	got := make(map[uint32]uint32)
	for len(got) < 3 {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		update, ok := f.(*WindowUpdateFrame)
		if !ok {
			t.Fatalf("frame = %T, want WINDOW_UPDATE", f)
		}
		got[update.StreamID] = update.Increment
	}
	if got[0] != 300 {
		t.Fatalf("connection increment = %d, want 300", got[0])
	}
	if got[1] != 300 {
		t.Fatalf("stream 1 increment = %d, want 300", got[1])
	}
	if got[3] != 50 {
		t.Fatalf("stream 3 increment = %d, want 50", got[3])
	}
}

func TestTransportReceiveBufferOverrides(t *testing.T) {
	conn := newChromeCaptureConn()
	tr := &Transport{
		MaxReceiveBufferPerConnection: 2 << 20,
		MaxReceiveBufferPerStream:     1 << 20,
	}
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
	settings, ok := first.(*SettingsFrame)
	if !ok {
		t.Fatalf("first frame = %T, want SETTINGS", first)
	}
	if got, want := settings.NumSettings(), 4; got != want {
		t.Fatalf("settings count = %d, want %d", got, want)
	}
	if got, want := settings.Setting(2), (Setting{ID: SettingInitialWindowSize, Val: 1 << 20}); got != want {
		t.Fatalf("initial stream window setting = %+v, want %+v", got, want)
	}

	second, err := fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	windowUpdate, ok := second.(*WindowUpdateFrame)
	if !ok {
		t.Fatalf("second frame = %T, want WINDOW_UPDATE", second)
	}
	if got, want := windowUpdate.Increment, uint32(2<<20-65535); got != want {
		t.Fatalf("connection window update = %d, want %d", got, want)
	}
}

func TestTransportNestedReceiveBufferUsesTotalWindow(t *testing.T) {
	tr := &Transport{
		transportInternal: transportInternal{
			t1: &http.Transport{
				HTTP2: &http.HTTP2Config{
					MaxReceiveBufferPerConnection: 2 << 20,
				},
			},
		},
	}
	if got, want := configFromTransport(tr).MaxUploadBufferPerConnection, int32(2<<20-65535); got != want {
		t.Fatalf("connection window increment = %d, want %d", got, want)
	}
}

func TestTransportResponseHeaderTimeout(t *testing.T) {
	const direct = 50 * time.Millisecond
	const wrapped = 75 * time.Millisecond
	tests := []struct {
		name string
		tr   *Transport
		want time.Duration
	}{
		{
			name: "direct",
			tr:   &Transport{ResponseHeaderTimeout: direct},
			want: direct,
		},
		{
			name: "wrapped fallback",
			tr: &Transport{
				transportInternal: transportInternal{
					t1: &http.Transport{ResponseHeaderTimeout: wrapped},
				},
			},
			want: wrapped,
		},
		{
			name: "direct precedence",
			tr: &Transport{
				ResponseHeaderTimeout: direct,
				transportInternal: transportInternal{
					t1: &http.Transport{ResponseHeaderTimeout: wrapped},
				},
			},
			want: direct,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cc := &ClientConn{t: tt.tr}
			if got := cc.responseHeaderTimeout(); got != tt.want {
				t.Fatalf("responseHeaderTimeout() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestTransportResponseHeaderTimeoutRoundTrip(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(500 * time.Millisecond)
		_, _ = w.Write([]byte("late"))
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	tr := &Transport{
		ResponseHeaderTimeout: 50 * time.Millisecond,
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			cfg.InsecureSkipVerify = true
			return (&tls.Dialer{Config: cfg}).DialContext(ctx, network, addr)
		},
	}
	client := &http.Client{Transport: tr}
	defer client.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err == nil {
		resp.Body.Close()
		t.Fatal("request succeeded despite a response header timeout")
	}
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("request returned after %v, want response header timeout", elapsed)
	}
}

type netConnWrapper struct {
	net.Conn
	target net.Conn
}

func (c *netConnWrapper) NetConn() net.Conn {
	return c.target
}

type closeTrackingConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *closeTrackingConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func TestForceCloseConnUsesNetConnInterface(t *testing.T) {
	target := &closeTrackingConn{closed: make(chan struct{})}
	wrapper := &netConnWrapper{
		Conn:   target,
		target: target,
	}
	cc := &ClientConn{tconn: wrapper}

	cc.forceCloseConn()

	select {
	case <-target.closed:
	default:
		t.Fatal("forceCloseConn did not close the underlying connection")
	}
}
