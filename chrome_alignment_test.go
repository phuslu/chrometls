package chrometls

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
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
	for i := 0; i < 3; i++ {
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
