package chrometls

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

func benchmarkFullDuplex(b *testing.B, conn net.Conn) {
	b.Helper()

	payload := make([]byte, 512*1024)
	got := make([]byte, len(payload))
	b.SetBytes(int64(2 * len(payload)))
	b.ReportAllocs()
	b.ResetTimer()

	for b.Loop() {
		errCh := make(chan error, 1)
		go func() {
			_, err := conn.Write(payload)
			errCh <- err
		}()
		if _, err := io.ReadFull(conn, got); err != nil {
			b.Fatal(err)
		}
		if err := <-errCh; err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkPingPong(b *testing.B, conn net.Conn, size int) {
	b.Helper()
	payload := make([]byte, size)
	got := make([]byte, size)
	b.SetBytes(int64(2 * size))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := conn.Write(payload); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(conn, got); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkConnPingPong(b *testing.B) {
	for _, size := range []int{1 << 10, 4 << 10} {
		b.Run(fmtSize(size), func(b *testing.B) {
			pki := newTestPKI(b, "benchmark.example")
			addr, cleanup := startEchoTLSServer(b, pki, []string{"http/1.1"})
			defer cleanup()

			dialer := Dialer{Config: &Config{
				ServerName: "benchmark.example",
				RootCAs:    pki.caPool,
				NextProtos: []string{"http/1.1"},
			}}
			defer dialer.Close()
			conn, err := dialer.Dial("tcp", addr)
			if err != nil {
				b.Fatal(err)
			}
			defer conn.Close()
			benchmarkPingPong(b, conn, size)
		})
	}
}

func BenchmarkStdTLSPingPong(b *testing.B) {
	for _, size := range []int{1 << 10, 4 << 10} {
		b.Run(fmtSize(size), func(b *testing.B) {
			pki := newTestPKI(b, "benchmark.example")
			addr, cleanup := startEchoTLSServer(b, pki, []string{"http/1.1"})
			defer cleanup()

			conn, err := tls.DialWithDialer(&net.Dialer{}, "tcp", addr, &tls.Config{
				ServerName: "benchmark.example",
				RootCAs:    pki.caPool,
				MinVersion: tls.VersionTLS13,
				MaxVersion: tls.VersionTLS13,
			})
			if err != nil {
				b.Fatal(err)
			}
			defer conn.Close()
			benchmarkPingPong(b, conn, size)
		})
	}
}

func BenchmarkConnFullDuplex(b *testing.B) {
	pki := newTestPKI(b, "benchmark.example")
	addr, cleanup := startEchoTLSServer(b, pki, []string{"http/1.1"})
	defer cleanup()

	dialer := Dialer{Config: &Config{
		ServerName: "benchmark.example",
		RootCAs:    pki.caPool,
		NextProtos: []string{"http/1.1"},
	}}
	defer dialer.Close()

	conn, err := dialer.Dial("tcp", addr)
	if err != nil {
		b.Fatal(err)
	}
	defer conn.Close()
	benchmarkFullDuplex(b, conn)
}

func BenchmarkStdTLSFullDuplex(b *testing.B) {
	pki := newTestPKI(b, "benchmark.example")
	addr, cleanup := startEchoTLSServer(b, pki, []string{"http/1.1"})
	defer cleanup()

	conn, err := tls.DialWithDialer(&net.Dialer{}, "tcp", addr, &tls.Config{
		ServerName: "benchmark.example",
		RootCAs:    pki.caPool,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer conn.Close()
	benchmarkFullDuplex(b, conn)
}

func BenchmarkStdTLSReadOnly(b *testing.B) {
	for _, tc := range []struct {
		name string
		size int
	}{
		{name: "16", size: 16},
		{name: "512K", size: 512 * 1024},
		{name: "4K", size: 4 * 1024},
		{name: "1K", size: 1 * 1024},
	} {
		b.Run(tc.name, func(b *testing.B) {
			pki := newTestPKI(b, "benchmark.example")
			addr, cleanup := startSourceTLSServer(b, pki)
			defer cleanup()

			conn, err := tls.DialWithDialer(&net.Dialer{}, "tcp", addr, &tls.Config{
				ServerName: "benchmark.example",
				RootCAs:    pki.caPool,
				MinVersion: tls.VersionTLS13,
				MaxVersion: tls.VersionTLS13,
			})
			if err != nil {
				b.Fatal(err)
			}
			defer conn.Close()
			benchmarkReadOnly(b, conn, tc.size)
		})
	}
}

func BenchmarkStdTLSWriteOnly(b *testing.B) {
	for _, tc := range []struct {
		name string
		size int
	}{
		{name: "16", size: 16},
		{name: "512K", size: 512 * 1024},
		{name: "4K", size: 4 * 1024},
		{name: "1K", size: 1 * 1024},
	} {
		b.Run(tc.name, func(b *testing.B) {
			pki := newTestPKI(b, "benchmark.example")
			addr, cleanup := startSinkTLSServer(b, pki)
			defer cleanup()

			conn, err := tls.DialWithDialer(&net.Dialer{}, "tcp", addr, &tls.Config{
				ServerName: "benchmark.example",
				RootCAs:    pki.caPool,
				MinVersion: tls.VersionTLS13,
				MaxVersion: tls.VersionTLS13,
			})
			if err != nil {
				b.Fatal(err)
			}
			defer conn.Close()
			benchmarkWriteOnly(b, conn, tc.size)
		})
	}
}

type discardWritesConn struct {
	net.Conn
	discard atomic.Bool
}

func (c *discardWritesConn) Write(p []byte) (int, error) {
	if c.discard.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func benchmarkEncryptOnly(b *testing.B, conn io.Writer, size int) {
	b.Helper()
	payload := make([]byte, size)
	b.SetBytes(int64(size))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := conn.Write(payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkConnEncryptOnly(b *testing.B) {
	for _, size := range []int{16, 1 * 1024, 4 * 1024, 512 * 1024} {
		b.Run(fmtSize(size), func(b *testing.B) {
			pki := newTestPKI(b, "benchmark.example")
			addr, cleanup := startSinkTLSServer(b, pki)
			defer cleanup()

			raw, err := net.Dial("tcp", addr)
			if err != nil {
				b.Fatal(err)
			}
			wrapped := &discardWritesConn{Conn: raw}
			cfg := &Config{
				ServerName: "benchmark.example",
				RootCAs:    pki.caPool,
				NextProtos: []string{"http/1.1"},
			}
			dialer := Dialer{Config: cfg}
			defer dialer.Close()
			conn, err := dialer.Client(wrapped, cfg)
			if err != nil {
				wrapped.Close()
				b.Fatal(err)
			}
			defer conn.Close()
			if err := conn.Handshake(); err != nil {
				b.Fatal(err)
			}
			wrapped.discard.Store(true)
			benchmarkEncryptOnly(b, conn, size)
		})
	}
}

func BenchmarkStdTLSEncryptOnly(b *testing.B) {
	for _, size := range []int{16, 1 * 1024, 4 * 1024, 512 * 1024} {
		b.Run(fmtSize(size), func(b *testing.B) {
			pki := newTestPKI(b, "benchmark.example")
			addr, cleanup := startSinkTLSServer(b, pki)
			defer cleanup()

			raw, err := net.Dial("tcp", addr)
			if err != nil {
				b.Fatal(err)
			}
			wrapped := &discardWritesConn{Conn: raw}
			conn := tls.Client(wrapped, &tls.Config{
				ServerName: "benchmark.example",
				RootCAs:    pki.caPool,
				MinVersion: tls.VersionTLS13,
				MaxVersion: tls.VersionTLS13,
			})
			if err := conn.Handshake(); err != nil {
				wrapped.Close()
				b.Fatal(err)
			}
			defer conn.Close()
			wrapped.discard.Store(true)
			benchmarkEncryptOnly(b, conn, size)
		})
	}
}

func fmtSize(n int) string {
	if n >= 1024 {
		return fmt.Sprintf("%dK", n/1024)
	}
	return fmt.Sprintf("%d", n)
}

func startSourceTLSServer(t testing.TB, pki *testPKI) (string, func()) {
	t.Helper()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				payload := make([]byte, 64*1024)
				for {
					if _, err := conn.Write(payload); err != nil {
						return
					}
				}
			}()
		}
	}()

	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func startSinkTLSServer(t testing.TB, pki *testPKI) (string, func()) {
	t.Helper()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()

	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func benchmarkReadOnly(b *testing.B, conn io.Reader, size int) {
	b.Helper()
	buf := make([]byte, size)
	b.SetBytes(int64(size))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := io.ReadFull(conn, buf); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkWriteOnly(b *testing.B, conn io.Writer, size int) {
	b.Helper()
	payload := make([]byte, size)
	b.SetBytes(int64(size))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := conn.Write(payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkConnReadOnly(b *testing.B) {
	for _, session := range []bool{false, true} {
		name := "no-session"
		if session {
			name = "session"
		}
		for _, tc := range []struct {
			name string
			size int
		}{
			{name: "16", size: 16},
			{name: "512K", size: 512 * 1024},
			{name: "4K", size: 4 * 1024},
			{name: "1K", size: 1 * 1024},
		} {
			b.Run(name+"/"+tc.name, func(b *testing.B) {
				pki := newTestPKI(b, "benchmark.example")
				addr, cleanup := startSourceTLSServer(b, pki)
				defer cleanup()
				cfg := &Config{
					ServerName: "benchmark.example",
					RootCAs:    pki.caPool,
					NextProtos: []string{"http/1.1"},
				}
				if session {
					cfg.ClientSessionCache = NewLRUClientSessionCache(16)
				}
				dialer := Dialer{Config: cfg}
				defer dialer.Close()
				conn, err := dialer.Dial("tcp", addr)
				if err != nil {
					b.Fatal(err)
				}
				defer conn.Close()
				benchmarkReadOnly(b, conn, tc.size)
			})
		}
	}
}

func BenchmarkConnWriteOnly(b *testing.B) {
	for _, tc := range []struct {
		name string
		size int
	}{
		{name: "16", size: 16},
		{name: "512K", size: 512 * 1024},
		{name: "4K", size: 4 * 1024},
		{name: "1K", size: 1 * 1024},
	} {
		b.Run(tc.name, func(b *testing.B) {
			pki := newTestPKI(b, "benchmark.example")
			addr, cleanup := startSinkTLSServer(b, pki)
			defer cleanup()
			dialer := Dialer{Config: &Config{
				ServerName: "benchmark.example",
				RootCAs:    pki.caPool,
				NextProtos: []string{"http/1.1"},
			}}
			defer dialer.Close()
			conn, err := dialer.Dial("tcp", addr)
			if err != nil {
				b.Fatal(err)
			}
			defer conn.Close()
			benchmarkWriteOnly(b, conn, tc.size)
		})
	}
}

func BenchmarkConnFullDuplexSession(b *testing.B) {
	pki := newTestPKI(b, "benchmark.example")
	addr, cleanup := startEchoTLSServer(b, pki, []string{"http/1.1"})
	defer cleanup()

	dialer := Dialer{Config: &Config{
		ServerName:         "benchmark.example",
		RootCAs:            pki.caPool,
		NextProtos:         []string{"http/1.1"},
		ClientSessionCache: NewLRUClientSessionCache(16),
	}}
	defer dialer.Close()

	conn, err := dialer.Dial("tcp", addr)
	if err != nil {
		b.Fatal(err)
	}
	defer conn.Close()
	benchmarkFullDuplex(b, conn)
}
