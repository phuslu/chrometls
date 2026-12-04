package chrometls

import (
	"crypto/tls"
	"io"
	"net"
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
