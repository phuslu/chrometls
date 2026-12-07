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

func TestServerDirectIOSealAppFastPath(t *testing.T) {
	pki := newTestPKI(t, "server-direct.example")
	for _, ver := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
		ln, err := Listen("tcp", "127.0.0.1:0", &ServerConfig{
			Certificates: []tls.Certificate{pki.serverCert},
			MinVersion:   ver,
			MaxVersion:   ver,
		})
		if err != nil {
			t.Fatalf("Listen ver=%x: %v", ver, err)
		}

		errCh := make(chan error, 1)
		go func() {
			raw, err := ln.Accept()
			if err != nil {
				errCh <- err
				return
			}
			defer raw.Close()
			sc := raw.(*Conn)
			if err := sc.Handshake(); err != nil {
				errCh <- err
				return
			}
			// First write flushes deferred TLS 1.3 NewSessionTicket via SSL_write;
			// subsequent writes must take the direct bssl::tls_seal_record path.
			if _, err := sc.Write([]byte("warmup")); err != nil {
				errCh <- err
				return
			}
			var wire [1024]byte
			sc.sslMu.Lock()
			n, out, ok := sc.lib.bsslConnSealApp(sc.connHandle, []byte("direct-ok"), wire[:])
			sc.sslMu.Unlock()
			if !ok || n != int32(len("direct-ok")) || len(out) == 0 {
				errCh <- io.ErrShortWrite
				return
			}
			if err := writeFull(sc.rawConn, out); err != nil {
				errCh <- err
				return
			}
			errCh <- nil
		}()

		client, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			ServerName: "server-direct.example",
			RootCAs:    pki.caPool,
			MinVersion: ver,
			MaxVersion: ver,
		})
		if err != nil {
			ln.Close()
			t.Fatalf("Dial ver=%x: %v", ver, err)
		}
		buf := make([]byte, len("warmup")+len("direct-ok"))
		if _, err := io.ReadFull(client, buf); err != nil {
			client.Close()
			ln.Close()
			t.Fatalf("ReadFull ver=%x: %v", ver, err)
		}
		client.Close()
		ln.Close()
		if err := <-errCh; err != nil {
			t.Fatalf("server direct IO ver=%x: %v", ver, err)
		}
		if string(buf) != "warmupdirect-ok" {
			t.Fatalf("ver=%x got %q, want warmupdirect-ok", ver, buf)
		}
	}
}
