package chrometls

import (
	"crypto/tls"
	"io"
	"testing"
)

func TestTLS12DirectIORoundTrip(t *testing.T) {
	pki := newTestPKI(t, "tls12.example")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	dialer := Dialer{Config: &Config{
		ServerName: "tls12.example",
		RootCAs:    pki.caPool,
		NextProtos: []string{"http/1.1"},
	}}
	defer dialer.Close()
	conn, err := dialer.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	chromeConn := conn.(*Conn)
	if !chromeConn.lib.bsslSupportsDirectIO() || chromeConn.lib.connSealAppAddr == 0 {
		t.Fatal("native library does not provide the direct I/O fast path")
	}

	payload := make([]byte, 256*1024)
	for i := range payload {
		payload[i] = byte(i)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	for i := range got {
		if got[i] != payload[i] {
			t.Fatalf("payload mismatch at byte %d", i)
		}
	}
}
