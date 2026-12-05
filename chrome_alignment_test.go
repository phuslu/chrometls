package chrometls

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net"
	"os"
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
