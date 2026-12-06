package chrometls

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestSingleUseSessionCache(t *testing.T) {
	cache := NewLRUClientSessionCache(4).(SingleUseSessionCache)
	cache.Push("server", []byte("first"), true)
	cache.Push("server", []byte("second"), true)

	if got, ok := cache.Pop("server"); !ok || !bytes.Equal(got, []byte("second")) {
		t.Fatalf("first Pop = %q, %v; want second", got, ok)
	}
	if got, ok := cache.Pop("server"); !ok || !bytes.Equal(got, []byte("first")) {
		t.Fatalf("second Pop = %q, %v; want first", got, ok)
	}
	if got, ok := cache.Pop("server"); ok {
		t.Fatalf("third Pop = %q, true; want cache miss", got)
	}
}

func TestSessionCacheKeySeparatesSNIAndConfiguration(t *testing.T) {
	base := &Config{ServerName: "a.example"}
	if got, want := sessionCacheKey(base, "443"), sessionCacheKey(base.Clone(), "443"); got != want {
		t.Fatalf("equivalent config keys differ: %q != %q", got, want)
	}
	if got, other := sessionCacheKey(base, "443"), sessionCacheKey(&Config{ServerName: "b.example"}, "443"); got == other {
		t.Fatalf("different SNI values shared key %q", got)
	}
	if got, other := sessionCacheKey(base, "443"), sessionCacheKey(&Config{ServerName: "a.example", NoPostQuantum: true}, "443"); got == other {
		t.Fatalf("different TLS config shared key %q", got)
	}
	if got, other := sessionCacheKey(base, "443"), sessionCacheKey(base, "8443"); got == other {
		t.Fatalf("different ports shared key %q", got)
	}
}

func TestTLSConnectionState(t *testing.T) {
	pki := newTestPKI(t, "pipe.example")
	client, _, cleanup := startPipeTLSClient(t, pki)
	defer cleanup()

	state := client.TLSConnectionState()
	if !state.HandshakeComplete {
		t.Fatal("TLSConnectionState reports incomplete handshake")
	}
	if got, want := state.NegotiatedProtocol, "http/1.1"; got != want {
		t.Fatalf("negotiated protocol = %q, want %q", got, want)
	}
	if got, want := client.NegotiatedProtocol(), "http/1.1"; got != want {
		t.Fatalf("NegotiatedProtocol() = %q, want %q", got, want)
	}
}

func TestWriteErrorIsSticky(t *testing.T) {
	if _, err := bsslLoad(""); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		pki := newTestPKI(t, "write.example")
		clientRaw, serverRaw := net.Pipe()
		server := tls.Server(serverRaw, &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			NextProtos:   []string{"http/1.1"},
		})
		dialer := Dialer{}
		client, err := dialer.Client(clientRaw, &Config{
			ServerName: "write.example",
			RootCAs:    pki.caPool,
			NextProtos: []string{"http/1.1"},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer dialer.Close()
		defer client.Close()
		defer serverRaw.Close()

		serverErr := make(chan error, 1)
		go func() { serverErr <- server.Handshake() }()
		if err := client.Handshake(); err != nil {
			t.Fatal(err)
		}
		if err := <-serverErr; err != nil {
			t.Fatal(err)
		}

		if err := client.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write(make([]byte, 1<<20)); err == nil {
			t.Fatal("write unexpectedly succeeded without a server read")
		}
		if err := client.SetWriteDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		n, err := client.Write([]byte("after timeout"))
		if n != 0 {
			t.Fatalf("write after timeout consumed %d bytes, want 0", n)
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("write after timeout error = %v, want deadline exceeded", err)
		}
	})
}

func TestFullDuplexPipeDoesNotDeadlock(t *testing.T) {
	pki := newTestPKI(t, "duplex.example")
	clientRaw, serverRaw := net.Pipe()
	server := tls.Server(serverRaw, &tls.Config{
		Certificates:           []tls.Certificate{pki.serverCert},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
	})
	dialer := Dialer{}
	defer dialer.Close()
	client, err := dialer.Client(clientRaw, &Config{
		ServerName: "duplex.example",
		RootCAs:    pki.caPool,
		NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	defer serverRaw.Close()

	serverErr := make(chan error, 1)
	go func() { serverErr <- server.Handshake() }()
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}

	payload := bytes.Repeat([]byte("full-duplex-pipe"), 8*1024)
	srvDone := make(chan error, 1)
	go func() {
		if _, err := server.Write(payload); err != nil {
			srvDone <- err
			return
		}
		got := make([]byte, len(payload))
		_, err := io.ReadFull(server, got)
		if err == nil && !bytes.Equal(got, payload) {
			err = errors.New("server received mismatched payload")
		}
		srvDone <- err
	}()

	cliWriteDone := make(chan error, 1)
	go func() {
		_, err := client.Write(payload)
		cliWriteDone <- err
	}()

	cliReadDone := make(chan error, 1)
	go func() {
		got := make([]byte, len(payload))
		_, err := io.ReadFull(client, got)
		if err == nil && !bytes.Equal(got, payload) {
			err = errors.New("client received mismatched payload")
		}
		cliReadDone <- err
	}()

	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	for range 3 {
		select {
		case err := <-srvDone:
			if err != nil {
				t.Fatalf("server error: %v", err)
			}
			srvDone = nil
		case err := <-cliWriteDone:
			if err != nil {
				t.Fatalf("client write error: %v", err)
			}
			cliWriteDone = nil
		case err := <-cliReadDone:
			if err != nil {
				t.Fatalf("client read error: %v", err)
			}
			cliReadDone = nil
		case <-timer.C:
			_ = client.Close()
			_ = serverRaw.Close()
			t.Fatal("full-duplex Read/Write deadlocked over net.Pipe")
		}
	}
}

func TestReadSucceedsAfterWriteTimeout(t *testing.T) {
	if _, err := bsslLoad(""); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		pki := newTestPKI(t, "read-after-werr.example")
		clientRaw, serverRaw := net.Pipe()
		server := tls.Server(serverRaw, &tls.Config{
			Certificates:           []tls.Certificate{pki.serverCert},
			MinVersion:             tls.VersionTLS13,
			MaxVersion:             tls.VersionTLS13,
			NextProtos:             []string{"http/1.1"},
			SessionTicketsDisabled: true,
		})
		dialer := Dialer{}
		defer dialer.Close()
		client, err := dialer.Client(clientRaw, &Config{
			ServerName: "read-after-werr.example",
			RootCAs:    pki.caPool,
			NextProtos: []string{"http/1.1"},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		defer serverRaw.Close()

		serverErr := make(chan error, 1)
		go func() { serverErr <- server.Handshake() }()
		if err := client.Handshake(); err != nil {
			t.Fatal(err)
		}
		if err := <-serverErr; err != nil {
			t.Fatal(err)
		}

		if err := client.SetWriteDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write([]byte("blocked")); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Write error = %v, want deadline exceeded", err)
		}
		if err := client.SetWriteDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}

		want := []byte("server-reply")
		srvWriteErr := make(chan error, 1)
		go func() {
			_, err := server.Write(want)
			srvWriteErr <- err
		}()

		got := make([]byte, len(want))
		if _, err := io.ReadFull(client, got); err != nil {
			t.Fatalf("Read after write timeout failed: %v", err)
		}
		if err := <-srvWriteErr; err != nil {
			t.Fatalf("server write failed: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("Read = %q, want %q", got, want)
		}
	})
}

func TestEmptyServerNameRejectedWithoutInsecureSkipVerify(t *testing.T) {
	pki := newTestPKI(t, "empty-sni.example")
	clientRaw, serverRaw := net.Pipe()
	server := tls.Server(serverRaw, &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	})
	dialer := Dialer{}
	defer dialer.Close()
	client, err := dialer.Client(clientRaw, &Config{
		RootCAs: pki.caPool,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	defer serverRaw.Close()

	go func() { _ = server.Handshake() }()
	err = client.Handshake()
	if err == nil || !strings.Contains(err.Error(), "ServerName") {
		t.Fatalf("Handshake with empty ServerName = %v, want ServerName error", err)
	}
}

func TestReadCleanCloseNotifyAfterAppData(t *testing.T) {
	pki := newTestPKI(t, "clean-eof.example")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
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
		_, _ = conn.Write([]byte("hello"))
		_ = conn.Close()
	}()

	dialer := Dialer{Config: &Config{
		ServerName: "clean-eof.example",
		RootCAs:    pki.caPool,
		NextProtos: []string{"http/1.1"},
	}}
	defer dialer.Close()
	conn, err := dialer.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Allow AppData + close_notify + TCP FIN to coalesce in the socket buffer.
	time.Sleep(30 * time.Millisecond)
	data, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll error = %v, want nil (clean close_notify)", err)
	}
	if string(data) != "hello" {
		t.Fatalf("ReadAll data = %q, want %q", data, "hello")
	}
	if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("subsequent Read = (%d, %v), want (0, io.EOF)", n, err)
	}
}

type delaySecondReadConn struct {
	net.Conn
	reads int
}

func (c *delaySecondReadConn) Read(p []byte) (int, error) {
	c.reads++
	if c.reads == 2 {
		time.Sleep(50 * time.Millisecond)
	}
	return c.Conn.Read(p)
}

func TestReadCoalescedPostHandshakeData(t *testing.T) {
	pki := newTestPKI(t, "banner.example")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		srv := tls.Server(raw, &tls.Config{
			Certificates:           []tls.Certificate{pki.serverCert},
			MinVersion:             tls.VersionTLS12,
			MaxVersion:             tls.VersionTLS12,
			SessionTicketsDisabled: true,
		})
		if err := srv.Handshake(); err != nil {
			return
		}
		_, _ = srv.Write([]byte("220 banner\r\n"))
		time.Sleep(250 * time.Millisecond)
	}()

	rawCli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer rawCli.Close()

	dialer := Dialer{}
	defer dialer.Close()
	cli, err := dialer.Client(&delaySecondReadConn{Conn: rawCli}, &Config{
		ServerName: "banner.example",
		RootCAs:    pki.caPool,
		NextProtos: []string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	if err := cli.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := cli.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 12)
	if _, err := io.ReadFull(cli, buf); err != nil {
		t.Fatalf("ReadFull coalesced banner failed: %v", err)
	}
	if string(buf) != "220 banner\r\n" {
		t.Fatalf("banner = %q, want %q", buf, "220 banner\r\n")
	}
	<-done
}

type recordInterceptConn struct {
	net.Conn
	mu        sync.Mutex
	intercept bool
	buffered  []byte
}

func (c *recordInterceptConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.intercept {
		return c.Conn.Write(p)
	}
	c.buffered = append(c.buffered, p...)
	return len(p), nil
}

func (c *recordInterceptConn) setIntercept(on bool) {
	c.mu.Lock()
	c.intercept = on
	c.mu.Unlock()
}

func (c *recordInterceptConn) takeBuffered() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.buffered
	c.buffered = nil
	return out
}

func TestReadFatalErrorAfterAppDataInSameFlight(t *testing.T) {
	pki := newTestPKI(t, "corrupt-second.example")
	clientRaw, serverRaw := net.Pipe()
	intercept := &recordInterceptConn{Conn: serverRaw}
	server := tls.Server(intercept, &tls.Config{
		Certificates:           []tls.Certificate{pki.serverCert},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
	})
	dialer := Dialer{}
	defer dialer.Close()
	client, err := dialer.Client(clientRaw, &Config{
		ServerName: "corrupt-second.example",
		RootCAs:    pki.caPool,
		NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	defer serverRaw.Close()

	serverErr := make(chan error, 1)
	go func() { serverErr <- server.Handshake() }()
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}

	intercept.setIntercept(true)
	if _, err := server.Write([]byte("good-payload")); err != nil {
		t.Fatal(err)
	}
	rec1 := intercept.takeBuffered()
	if _, err := server.Write([]byte("bad-record")); err != nil {
		t.Fatal(err)
	}
	rec2 := intercept.takeBuffered()
	if len(rec2) <= 6 {
		t.Fatalf("unexpected short TLS record: %d", len(rec2))
	}
	// Flip a byte inside the encrypted payload of the second record.
	rec2[len(rec2)-1] ^= 0xff
	combined := append(rec1, rec2...)

	go func() {
		_, _ = serverRaw.Write(combined)
		// Drain any fatal alert sent by client so Write never blocks.
		_, _ = io.Copy(io.Discard, serverRaw)
	}()

	got := make([]byte, len("good-payload"))
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatalf("first Read failed: %v", err)
	}
	if string(got) != "good-payload" {
		t.Fatalf("first Read = %q, want %q", got, "good-payload")
	}

	if err := client.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	n, err := client.Read(make([]byte, 32))
	if err == nil || !strings.Contains(err.Error(), "tls read failed") {
		t.Fatalf("second Read = (%d, %v), want fatal tls read error", n, err)
	}
}

func TestChromeTrustAnchorIntermediatesLoaded(t *testing.T) {
	certs := chromeTrustAnchorIntermediates()
	if len(certs) != 15 {
		t.Fatalf("chromeTrustAnchorIntermediates() count = %d, want 15", len(certs))
	}
	for i, cert := range certs {
		if !cert.IsCA {
			t.Fatalf("intermediate %d (%s) is not a CA", i, cert.Subject.CommonName)
		}
	}

	// Ensure none of the bundled intermediates act as trusted roots on their own.
	emptyRoots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	for _, ic := range certs {
		intermediates.AddCert(ic)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         emptyRoots,
		Intermediates: intermediates,
	})
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); !ok {
		t.Fatalf("intermediate verified against empty root pool: err=%v, want UnknownAuthorityError", err)
	}
}

func TestTLS12FalseStartWithDirectIOAndNoRenegotiation(t *testing.T) {
	pki := newTestPKI(t, "falsestart.example")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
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
		ServerName: "falsestart.example",
		RootCAs:    pki.caPool,
		NextProtos: []string{"http/1.1"},
	}}
	defer dialer.Close()
	conn, err := dialer.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("false-start-ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("false-start-ping"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "false-start-ping" {
		t.Fatalf("echo = %q, want %q", got, "false-start-ping")
	}
	if st := conn.(*Conn).ConnectionState(); st.Version != tls.VersionTLS12 || st.NegotiatedProtocol != "http/1.1" {
		t.Fatalf("unexpected state: %+v", st)
	}
}

func TestTLS13SingleUseTicketConsumedOnResume(t *testing.T) {
	pki := newTestPKI(t, "single-use.example")
	addr, cleanup := startEchoTLSServer(t, pki, []string{"http/1.1"})
	defer cleanup()

	cache := NewLRUClientSessionCache(16)
	dialer := Dialer{Config: &Config{
		ServerName:         "single-use.example",
		RootCAs:            pki.caPool,
		NextProtos:         []string{"http/1.1"},
		ClientSessionCache: cache,
	}}
	defer dialer.Close()

	// 1st connection: full handshake, receives 1 TLS 1.3 ticket on Read.
	c1, err := dialer.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c1.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c1, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	_ = c1.Close()

	// 2nd connection: resumes using the cached single-use ticket (without reading a new ticket).
	c2, err := dialer.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if !c2.(*Conn).ConnectionState().DidResume {
		t.Fatal("2nd connection did not resume")
	}
	_ = c2.Close()

	// 3rd connection: ticket was popped on 2nd connection, so 3rd must not reuse it.
	c3, err := dialer.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	if c3.(*Conn).ConnectionState().DidResume {
		t.Fatal("3rd connection unexpectedly reused a single-use TLS 1.3 ticket")
	}
}
