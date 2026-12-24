package chrometls

import (
	"bytes"
	"crypto/tls"
	"io"
	"sync"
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

func TestParallelDirectIOFullDuplex(t *testing.T) {
	pki := newTestPKI(t, "parallel-duplex.example")
	for _, ver := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
		ln, err := Listen("tcp", "127.0.0.1:0", &ServerConfig{
			Certificates: []tls.Certificate{pki.serverCert},
			MinVersion:   ver,
			MaxVersion:   ver,
		})
		if err != nil {
			t.Fatalf("Listen ver=%x: %v", ver, err)
		}

		const totalBytes = 2 << 20
		clientPayload := make([]byte, totalBytes)
		serverPayload := make([]byte, totalBytes)
		for i := range clientPayload {
			clientPayload[i] = byte(i*31 + 7)
			serverPayload[i] = byte(i*17 + 3)
		}

		serverErrCh := make(chan error, 1)
		go func() {
			sc, err := ln.Accept()
			if err != nil {
				serverErrCh <- err
				return
			}
			defer sc.Close()
			var wg sync.WaitGroup
			var readErr, writeErr error
			got := make([]byte, totalBytes)
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, readErr = io.ReadFull(sc, got)
			}()
			go func() {
				defer wg.Done()
				for off := 0; off < len(serverPayload); off += 32 * 1024 {
					end := min(off+32*1024, len(serverPayload))
					if _, err := sc.Write(serverPayload[off:end]); err != nil {
						writeErr = err
						return
					}
				}
			}()
			wg.Wait()
			if readErr != nil {
				serverErrCh <- readErr
				return
			}
			if writeErr != nil {
				serverErrCh <- writeErr
				return
			}
			if !bytes.Equal(got, clientPayload) {
				serverErrCh <- io.ErrUnexpectedEOF
				return
			}
			serverErrCh <- nil
		}()

		dialer := Dialer{Config: &Config{
			ServerName:         "parallel-duplex.example",
			RootCAs:            pki.caPool,
			NextProtos:         []string{"http/1.1"},
			ClientSessionCache: NewLRUClientSessionCache(4),
		}}
		cc, err := dialer.Dial("tcp", ln.Addr().String())
		if err != nil {
			dialer.Close()
			ln.Close()
			t.Fatalf("Dial ver=%x: %v", ver, err)
		}

		var wg sync.WaitGroup
		var cReadErr, cWriteErr error
		gotServer := make([]byte, totalBytes)
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, cReadErr = io.ReadFull(cc, gotServer)
		}()
		go func() {
			defer wg.Done()
			for off := 0; off < len(clientPayload); off += 24 * 1024 {
				end := min(off+24*1024, len(clientPayload))
				if _, err := cc.Write(clientPayload[off:end]); err != nil {
					cWriteErr = err
					return
				}
			}
		}()
		wg.Wait()
		cc.Close()
		dialer.Close()
		ln.Close()

		if cReadErr != nil {
			t.Fatalf("client read ver=%x: %v", ver, cReadErr)
		}
		if cWriteErr != nil {
			t.Fatalf("client write ver=%x: %v", ver, cWriteErr)
		}
		if err := <-serverErrCh; err != nil {
			t.Fatalf("server ver=%x: %v", ver, err)
		}
		if !bytes.Equal(gotServer, serverPayload) {
			t.Fatalf("ver=%x server payload mismatch", ver)
		}
	}
}

func TestOpenAppDataFastWithoutSessionCache(t *testing.T) {
	pki := newTestPKI(t, "nosess-fast.example")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	sendSecond := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		sc, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer sc.Close()
		// First write arrives alongside TLS 1.3 NewSessionTicket.
		if _, err := sc.Write([]byte("warmup")); err != nil {
			errCh <- err
			return
		}
		<-sendSecond
		// Second write must be decrypted via open_app_data_fast after tickets are drained.
		if _, err := sc.Write([]byte("fast-path-ok")); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	// Intentionally omit ClientSessionCache.
	dialer := Dialer{Config: &Config{
		ServerName: "nosess-fast.example",
		RootCAs:    pki.caPool,
		NextProtos: []string{"http/1.1"},
	}}
	defer dialer.Close()
	rawConn, err := dialer.Dial("tcp", ln.Addr().String())
	if err != nil {
		close(sendSecond)
		t.Fatal(err)
	}
	cc := rawConn.(*Conn)
	defer cc.Close()

	warmup := make([]byte, len("warmup"))
	if _, err := io.ReadFull(cc, warmup); err != nil {
		close(sendSecond)
		t.Fatal(err)
	}
	if string(warmup) != "warmup" {
		close(sendSecond)
		t.Fatalf("warmup = %q, want warmup", warmup)
	}
	close(sendSecond)

	// Ensure the next TLS record is buffered in rawInBuf, then verify
	// bsslConnOpenAppFastSlot handles it without returning bsslUnavailable.
	cc.readMu.Lock()
	if err := cc.readUntilCompleteRecordLocked(); err != nil {
		cc.readMu.Unlock()
		t.Fatal(err)
	}
	var out [64]byte
	cc.sslMu.RLock()
	n, consumed, _ := cc.lib.bsslConnOpenAppFastSlot(&cc.readCallSlot, cc.connHandle, cc.rawInBuf[cc.rawInOff:], out[:])
	cc.sslMu.RUnlock()
	cc.rawInOff += int(consumed)
	if cc.rawInOff >= len(cc.rawInBuf) {
		cc.releaseRawInBufLocked()
	}
	cc.readMu.Unlock()

	if n == bsslUnavailable {
		t.Fatal("open_app_data_fast returned CHROME_TLS_UNAVAILABLE without ClientSessionCache; pending_sessions was not drained")
	}
	if n <= 0 || string(out[:n]) != "fast-path-ok" {
		t.Fatalf("open_app_data_fast got (%d, %q), want (%d, %q)", n, string(out[:max(0, int(n))]), len("fast-path-ok"), "fast-path-ok")
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}

func TestTLS13DirectAEADCiphersAndBoundaries(t *testing.T) {
	pki := newTestPKI(t, "direct-aead.example")
	for _, tc := range []struct {
		name           string
		preferChaCha20 bool
	}{
		{"AESGCM", false},
		{"ChaCha20", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := Listen("tcp", "127.0.0.1:0", &ServerConfig{
				Certificates:   []tls.Certificate{pki.serverCert},
				MinVersion:     tls.VersionTLS13,
				MaxVersion:     tls.VersionTLS13,
				PreferChaCha20: tc.preferChaCha20,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			// Exercise exact 16 KiB record boundary (rem_cap == body_cap),
			// multi-record bursts (> 32 KiB), and CloseWrite (SSL_shutdown)
			// after direct_write_aead_ctx has advanced write_sequence > 0.
			const payloadLen = 128 * 1024
			clientMsg := make([]byte, payloadLen)
			serverMsg := make([]byte, payloadLen)
			for i := range payloadLen {
				clientMsg[i] = byte(i*13 + 5)
				serverMsg[i] = byte(i*29 + 11)
			}

			srvErrCh := make(chan error, 1)
			go func() {
				sc, err := ln.Accept()
				if err != nil {
					srvErrCh <- err
					return
				}
				defer sc.Close()
				var wg sync.WaitGroup
				var rErr, wErr error
				got := make([]byte, payloadLen)
				wg.Add(2)
				go func() {
					defer wg.Done()
					// Read in exact 16 KiB chunks to exercise exact-fit zero-copy iovec.
					for off := 0; off < len(got); off += 16 * 1024 {
						if _, rErr = io.ReadFull(sc, got[off:off+16*1024]); rErr != nil {
							return
						}
					}
					var eofBuf [1]byte
					if _, err := sc.Read(eofBuf[:]); err != io.EOF {
						rErr = io.ErrUnexpectedEOF
					}
				}()
				go func() {
					defer wg.Done()
					if _, wErr = sc.Write(serverMsg); wErr != nil {
						return
					}
					wErr = sc.(*Conn).CloseWrite()
				}()
				wg.Wait()
				if rErr != nil {
					srvErrCh <- rErr
					return
				}
				if wErr != nil {
					srvErrCh <- wErr
					return
				}
				if !bytes.Equal(got, clientMsg) {
					srvErrCh <- io.ErrUnexpectedEOF
					return
				}
				srvErrCh <- nil
			}()

			dialer := Dialer{Config: &Config{
				ServerName: "direct-aead.example",
				RootCAs:    pki.caPool,
				NextProtos: []string{"http/1.1"},
			}}
			defer dialer.Close()
			cc, err := dialer.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer cc.Close()

			var wg sync.WaitGroup
			var cReadErr, cWriteErr error
			got := make([]byte, payloadLen)
			wg.Add(2)
			go func() {
				defer wg.Done()
				for off := 0; off < len(got); off += 16 * 1024 {
					if _, cReadErr = io.ReadFull(cc, got[off:off+16*1024]); cReadErr != nil {
						return
					}
				}
				var eofBuf [1]byte
				if _, err := cc.Read(eofBuf[:]); err != io.EOF {
					cReadErr = io.ErrUnexpectedEOF
				}
			}()
			go func() {
				defer wg.Done()
				if _, cWriteErr = cc.Write(clientMsg); cWriteErr != nil {
					return
				}
				cWriteErr = cc.(*Conn).CloseWrite()
			}()
			wg.Wait()

			if cReadErr != nil {
				t.Fatalf("client read: %v", cReadErr)
			}
			if cWriteErr != nil {
				t.Fatalf("client write: %v", cWriteErr)
			}
			if err := <-srvErrCh; err != nil {
				t.Fatalf("server: %v", err)
			}
			if !bytes.Equal(got, serverMsg) {
				t.Fatal("server payload mismatch")
			}
		})
	}
}
