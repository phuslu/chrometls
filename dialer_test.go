package chrometls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type testPKI struct {
	caPool     *x509.CertPool
	serverCert tls.Certificate
}

func newTestPKI(t testing.TB, dnsName string) *testPKI {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ChromeTLS Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caTmpl, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	return &testPKI{
		caPool: caPool,
		serverCert: tls.Certificate{
			Certificate: [][]byte{srvDER, caDER},
			PrivateKey:  srvKey,
		},
	}
}

func startEchoTLSServer(t testing.TB, pki *testPKI, nextProtos []string) (string, func()) {
	t.Helper()
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   nextProtos,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			})
		}
	})

	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func startPipeTLSClient(t testing.TB, pki *testPKI) (*Conn, net.Conn, func()) {
	t.Helper()

	clientRaw, serverRaw := net.Pipe()
	server := tls.Server(serverRaw, &tls.Config{
		Certificates:           []tls.Certificate{pki.serverCert},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
	})
	dialer := &Dialer{}
	client, err := dialer.Client(clientRaw, &Config{
		ServerName: "pipe.example",
		RootCAs:    pki.caPool,
		NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		_ = clientRaw.Close()
		_ = serverRaw.Close()
		t.Fatal(err)
	}

	serverErr := make(chan error, 1)
	go func() {
		serverErr <- server.Handshake()
	}()
	if err := client.Handshake(); err != nil {
		_ = clientRaw.Close()
		_ = serverRaw.Close()
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		_ = clientRaw.Close()
		_ = serverRaw.Close()
		t.Fatal(err)
	}

	return client, serverRaw, func() {
		_ = serverRaw.Close()
		_ = client.Close()
		_ = dialer.Close()
	}
}

func TestDialTLS13FullDuplexIO(t *testing.T) {
	pki := newTestPKI(t, "example.test")
	addr, cleanup := startEchoTLSServer(t, pki, []string{"h2", "http/1.1"})
	defer cleanup()

	dialer := Dialer{
		Config: &Config{
			ServerName: "example.test",
			RootCAs:    pki.caPool,
			NextProtos: []string{"h2", "http/1.1"},
		},
	}
	defer dialer.Close()

	raw, err := dialer.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer raw.Close()

	conn := raw.(*Conn)
	st := conn.ConnectionState()
	if st.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 (0x0304), got 0x%04x", st.Version)
	}
	if st.NegotiatedProtocol != "h2" {
		t.Fatalf("expected negotiated ALPN h2, got %q", st.NegotiatedProtocol)
	}
	if len(st.PeerCertificates) == 0 || len(st.VerifiedChains) == 0 {
		t.Fatalf("expected verified peer certificates, got certs=%d chains=%d",
			len(st.PeerCertificates), len(st.VerifiedChains))
	}

	// Concurrent full-duplex 512 KiB stream test (many 16 KiB TLS records).
	payload := make([]byte, 512*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, werr := conn.Write(payload)
		errCh <- werr
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull failed: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("Write failed: %v", werr)
	}
	if !bytes.Equal(payload, got) {
		t.Fatalf("echoed payload mismatch")
	}
}

func TestSmallReadsUseBufferedPlaintext(t *testing.T) {
	pki := newTestPKI(t, "small-reads.example")
	addr, cleanup := startEchoTLSServer(t, pki, []string{"http/1.1"})
	defer cleanup()

	dialer := Dialer{Config: &Config{
		ServerName: "small-reads.example",
		RootCAs:    pki.caPool,
		NextProtos: []string{"http/1.1"},
	}}
	defer dialer.Close()
	conn, err := dialer.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	payload := bytes.Repeat([]byte("small-read-cache"), 8*1024)
	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		writeErr <- err
	}()

	got := make([]byte, len(payload))
	for off := 0; off < len(got); {
		end := min(off+1024, len(got))
		if _, err := io.ReadFull(conn, got[off:end]); err != nil {
			t.Fatal(err)
		}
		off = end
	}
	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatal("echoed payload mismatch")
	}
}

func TestPackageDial(t *testing.T) {
	pki := newTestPKI(t, "dial.example")
	addr, cleanup := startEchoTLSServer(t, pki, []string{"http/1.1"})
	defer cleanup()

	conn, err := Dial("tcp", addr, &Config{
		ServerName: "dial.example",
		RootCAs:    pki.caPool,
		NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if got := conn.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		t.Fatalf("expected ALPN http/1.1, got %q", got)
	}
}

func TestPackageDialReusesSharedDialer(t *testing.T) {
	first := sharedDialerFor(&Config{LibraryPath: "/tmp/libchrometls-a.so"})
	second := sharedDialerFor(&Config{LibraryPath: "/tmp/libchrometls-a.so"})
	other := sharedDialerFor(&Config{LibraryPath: "/tmp/libchrometls-b.so"})
	if first != second {
		t.Fatal("same library path did not reuse the shared dialer")
	}
	if first == other {
		t.Fatal("different library paths unexpectedly shared a dialer")
	}
}

func TestReadAbruptEOFReturnsUnexpectedEOF(t *testing.T) {
	pki := newTestPKI(t, "pipe.example")
	conn, serverRaw, cleanup := startPipeTLSClient(t, pki)
	defer cleanup()

	if err := serverRaw.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := conn.Read(make([]byte, 1))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF, got %v", err)
	}
}

func TestCloseDuringBlockedWrite(t *testing.T) {
	if _, err := bsslLoad(""); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		pki := newTestPKI(t, "pipe.example")
		conn, _, cleanup := startPipeTLSClient(t, pki)
		defer cleanup()

		writeDone := make(chan error, 1)
		go func() {
			_, err := conn.Write(make([]byte, 1024*1024))
			writeDone <- err
		}()

		synctest.Wait()

		start := time.Now()
		if err := conn.Close(); err != nil {
			t.Fatalf("Close failed: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 150*time.Millisecond {
			t.Fatalf("Close waited for blocked Write: %v", elapsed)
		}

		select {
		case err := <-writeDone:
			if err == nil {
				t.Fatal("blocked Write unexpectedly succeeded after Close")
			}
		case <-time.After(time.Second):
			t.Fatal("Write remained blocked after Close")
		}
	})
}

func TestWriteBioPartiallyDrainsWhenOutputSmall(t *testing.T) {
	pki := newTestPKI(t, "pipe.example")
	conn, serverRaw, cleanup := startPipeTLSClient(t, pki)
	defer cleanup()

	plain := bytes.Repeat([]byte{0x5a}, 32*1024)
	wire := make([]byte, 1)
	conn.sslMu.Lock()
	n, out := conn.lib.bsslConnWriteBio(conn.connHandle, plain, wire)
	pending := conn.lib.bsslConnBioPending(conn.connHandle)
	lastErr := conn.lib.bsslConnLastError(conn.connHandle)
	conn.sslMu.Unlock()

	if n <= 0 {
		t.Fatalf("ConnWriteBio failed: %d (%s)", n, lastErr)
	}
	if len(out) != len(wire) {
		t.Fatalf("ConnWriteBio drained %d bytes, want %d", len(out), len(wire))
	}
	if pending <= 0 {
		t.Fatal("expected additional ciphertext to remain pending")
	}

	drain := make([]byte, 4096)
	for pending > 0 {
		conn.sslMu.Lock()
		got := conn.lib.bsslConnBioRead(conn.connHandle, drain)
		conn.sslMu.Unlock()
		if got <= 0 {
			t.Fatalf("ConnBioRead failed while draining %d pending bytes", pending)
		}
		pending -= got
	}
	_ = serverRaw.Close()
}

func TestDialerClose(t *testing.T) {
	pki := newTestPKI(t, "close.example")
	addr, cleanup := startEchoTLSServer(t, pki, []string{"http/1.1"})
	defer cleanup()

	dialer := Dialer{
		Config: &Config{
			ServerName: "close.example",
			RootCAs:    pki.caPool,
			NextProtos: []string{"http/1.1"},
		},
	}
	conn, err := dialer.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if err := dialer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := dialer.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
	if _, err := dialer.Dial("tcp", addr); err == nil {
		t.Fatal("expected Dial after Close to fail")
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("existing connection was invalidated by Close: %v", err)
	}
}

func TestDialerEmbeddedInStruct(t *testing.T) {
	type embeddedDialer struct {
		padding [16]byte
		Dialer
	}

	d := &embeddedDialer{}
	if err := d.Dialer.Init(); err != nil {
		t.Fatal(err)
	}
	if err := d.Dialer.Init(); err != nil {
		t.Fatalf("second Init failed: %v", err)
	}
	if err := d.Dialer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.Dialer.Init(); err == nil {
		t.Fatal("Init unexpectedly succeeded after Close")
	}
}

func TestDialerCleanupRuns(t *testing.T) {
	state := newUnreferencedDialerState(t)
	deadline := time.Now().Add(5 * time.Second)
	for {
		runtime.GC()
		state.mu.Lock()
		closed := state.ctxHandle == 0
		state.mu.Unlock()
		if closed {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("dialer cleanup did not release the native context")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func newUnreferencedDialerState(t *testing.T) *dialerState {
	t.Helper()
	d := &Dialer{}
	if err := d.ensureInit(); err != nil {
		t.Fatal(err)
	}
	return d.state
}

// parsedClientHello holds raw fields extracted directly from the TLS wire ClientHello.
type parsedClientHello struct {
	ciphers         []uint16
	extOrder        []uint16
	extData         map[uint16][]byte
	supportedGroups []uint16
	keyShareGroups  []uint16
	sigAlgs         []uint16
	certCompAlgs    []uint16
}

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func captureClientHello(t *testing.T, cfg *Config) *parsedClientHello {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	helloCh := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		// Read TLS record header (5 bytes) + full handshake record.
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		body := make([]byte, recLen)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		helloCh <- body
	}()

	dialer := Dialer{Config: cfg}

	// Dial will fail when the capture listener closes after reading ClientHello.
	_, _ = dialer.Dial("tcp", ln.Addr().String())

	var hs []byte
	select {
	case hs = <-helloCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out capturing ClientHello")
	}

	return parseClientHello(t, hs)
}

func parseClientHello(t *testing.T, hs []byte) *parsedClientHello {
	t.Helper()
	if len(hs) < 4 || hs[0] != 0x01 {
		t.Fatalf("not a ClientHello handshake message (type=0x%02x, len=%d)", hs[0], len(hs))
	}
	msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	b := hs[4:]
	if len(b) < msgLen {
		t.Fatalf("truncated ClientHello: have %d need %d", len(b), msgLen)
	}
	b = b[:msgLen]

	// version (2) + random (32)
	off := 2 + 32
	sessLen := int(b[off])
	off += 1 + sessLen

	cipherLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	out := &parsedClientHello{extData: make(map[uint16][]byte)}
	for i := 0; i < cipherLen; i += 2 {
		out.ciphers = append(out.ciphers, binary.BigEndian.Uint16(b[off+i:off+i+2]))
	}
	off += cipherLen

	compLen := int(b[off])
	off += 1 + compLen

	extTotal := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	extEnd := off + extTotal
	for off+4 <= extEnd {
		et := binary.BigEndian.Uint16(b[off : off+2])
		el := int(binary.BigEndian.Uint16(b[off+2 : off+4]))
		off += 4
		ed := b[off : off+el]
		off += el
		out.extOrder = append(out.extOrder, et)
		out.extData[et] = ed

		switch et {
		case 0x000a: // supported_groups
			if len(ed) >= 2 {
				gl := int(binary.BigEndian.Uint16(ed[0:2]))
				for i := 2; i+2 <= 2+gl && i+2 <= len(ed); i += 2 {
					out.supportedGroups = append(out.supportedGroups, binary.BigEndian.Uint16(ed[i:i+2]))
				}
			}
		case 0x000d: // signature_algorithms
			if len(ed) >= 2 {
				sl := int(binary.BigEndian.Uint16(ed[0:2]))
				for i := 2; i+2 <= 2+sl && i+2 <= len(ed); i += 2 {
					out.sigAlgs = append(out.sigAlgs, binary.BigEndian.Uint16(ed[i:i+2]))
				}
			}
		case 0x001b: // compress_certificate
			if len(ed) >= 1 {
				cl := int(ed[0])
				for i := 1; i+2 <= 1+cl && i+2 <= len(ed); i += 2 {
					out.certCompAlgs = append(out.certCompAlgs, binary.BigEndian.Uint16(ed[i:i+2]))
				}
			}
		case 0x0033: // key_share
			if len(ed) >= 2 {
				kl := int(binary.BigEndian.Uint16(ed[0:2]))
				pos := 2
				for pos+4 <= 2+kl && pos+4 <= len(ed) {
					grp := binary.BigEndian.Uint16(ed[pos : pos+2])
					klen := int(binary.BigEndian.Uint16(ed[pos+2 : pos+4]))
					out.keyShareGroups = append(out.keyShareGroups, grp)
					pos += 4 + klen
				}
			}
		}
	}
	return out
}

// TestClientHelloChromeFingerprint is a dependency-bump tripwire. A naiveproxy
// update can change Chromium/BoringSSL defaults; update the assertions only
// together with the dependency review in native/chrome_tls.cc.
func TestClientHelloChromeFingerprint(t *testing.T) {
	ch := captureClientHello(t, &Config{
		ServerName:         "www.google.com",
		InsecureSkipVerify: true,
	})

	if !slices.ContainsFunc(ch.ciphers, isGREASE) {
		t.Errorf("expected GREASE cipher suite in ClientHello, got %x", ch.ciphers)
	}
	if !slices.ContainsFunc(ch.extOrder, isGREASE) {
		t.Errorf("expected GREASE extension in ClientHello, got %x", ch.extOrder)
	}
	if !slices.ContainsFunc(ch.supportedGroups, isGREASE) {
		t.Errorf("expected GREASE group in supported_groups, got %x", ch.supportedGroups)
	}

	const groupX25519MLKEM768 = uint16(tls.X25519MLKEM768)
	if !slices.Contains(ch.supportedGroups, groupX25519MLKEM768) {
		t.Errorf("expected X25519MLKEM768 (0x11ec) in supported_groups, got %x", ch.supportedGroups)
	}
	if !slices.Contains(ch.keyShareGroups, groupX25519MLKEM768) {
		t.Errorf("expected X25519MLKEM768 (0x11ec) in key_share, got %x", ch.keyShareGroups)
	}

	// Brotli cert compression = ext 0x001b, alg 2
	if !slices.Contains(ch.certCompAlgs, 0x0002) {
		t.Errorf("expected Brotli cert compression (0x0002), got %x", ch.certCompAlgs)
	}

	// New ALPS codepoint = 0x44cd (17613), ECH GREASE = 0xfe0d, SCT = 0x0012, OCSP = 0x0005
	for name, extID := range map[string]uint16{
		"ALPS (new codepoint)": 0x44cd,
		"ECH GREASE":           0xfe0d,
		"Trust Anchor IDs":     0xca34,
		"SCT":                  0x0012,
		"OCSP status_request":  0x0005,
		"SNI":                  0x0000,
		"ALPN":                 0x0010,
	} {
		if _, ok := ch.extData[extID]; !ok {
			t.Errorf("missing expected Chrome extension %s (0x%04x); extensions=%x", name, extID, ch.extOrder)
		}
	}

	// Verify NoPostQuantum removes X25519MLKEM768.
	chNoPQ := captureClientHello(t, &Config{
		ServerName:         "www.google.com",
		InsecureSkipVerify: true,
		NoPostQuantum:      true,
	})
	if slices.Contains(chNoPQ.supportedGroups, groupX25519MLKEM768) {
		t.Errorf("NoPostQuantum=true should omit 0x11ec, got %x", chNoPQ.supportedGroups)
	}
	chNoTrustAnchors := captureClientHello(t, &Config{
		ServerName:            "www.google.com",
		InsecureSkipVerify:    true,
		DisableTrustAnchorIDs: true,
	})
	if _, ok := chNoTrustAnchors.extData[0xca34]; ok {
		t.Error("DisableTrustAnchorIDs=true should omit the trust_anchors extension")
	}

	// Verify Chrome extension permutation produces different orders across handshakes.
	sameCount := 0
	for range 5 {
		ch2 := captureClientHello(t, &Config{
			ServerName:         "www.google.com",
			InsecureSkipVerify: true,
		})
		if slices.Equal(ch.extOrder, ch2.extOrder) {
			sameCount++
		}
	}
	if sameCount == 5 {
		t.Errorf("expected permuted ClientHello extensions across connections, all 5 identical: %x", ch.extOrder)
	}
}

func TestConfigClonePreservesEmptyNonNilSlices(t *testing.T) {
	cfg := &Config{
		ServerName:         "www.google.com",
		InsecureSkipVerify: true,
		NextProtos:         []string{},
		ECHConfigList:      []byte{},
		TrustAnchorIDs:     []byte{},
	}
	cloned := cfg.Clone()
	if cloned.NextProtos == nil || len(cloned.NextProtos) != 0 {
		t.Fatalf("cloned.NextProtos = %#v, want non-nil empty slice", cloned.NextProtos)
	}
	if cloned.ECHConfigList == nil || len(cloned.ECHConfigList) != 0 {
		t.Fatalf("cloned.ECHConfigList = %#v, want non-nil empty slice", cloned.ECHConfigList)
	}
	if cloned.TrustAnchorIDs == nil || len(cloned.TrustAnchorIDs) != 0 {
		t.Fatalf("cloned.TrustAnchorIDs = %#v, want non-nil empty slice", cloned.TrustAnchorIDs)
	}
	if got := cloned.effectiveTrustAnchorIDs(); len(got) != 0 {
		t.Fatalf("effectiveTrustAnchorIDs() = %x, want empty", got)
	}

	ch := captureClientHello(t, cfg)
	if _, ok := ch.extData[0x0010]; ok {
		t.Error("NextProtos=[]string{} should omit the ALPN extension")
	}
	if _, ok := ch.extData[0xca34]; ok {
		t.Error("TrustAnchorIDs=[]byte{} should omit the trust_anchors extension")
	}
}

func TestCertificateVerification(t *testing.T) {
	pki := newTestPKI(t, "secure.example")
	addr, cleanup := startEchoTLSServer(t, pki, []string{"http/1.1"})
	defer cleanup()

	// 1. Untrusted root CA must fail with UnknownAuthorityError.
	dUntrusted := Dialer{
		Config: &Config{
			ServerName: "secure.example",
			RootCAs:    x509.NewCertPool(), // empty pool
		},
	}
	if c, err := dUntrusted.Dial("tcp", addr); err == nil {
		c.Close()
		t.Fatal("expected unknown authority error, got nil")
	} else if _, ok := errors.AsType[x509.UnknownAuthorityError](err); !ok {
		t.Fatalf("expected x509.UnknownAuthorityError, got %T: %v", err, err)
	}

	// 2. Hostname mismatch must fail with HostnameError.
	dWrongHost := Dialer{
		Config: &Config{
			ServerName: "wrong.example",
			RootCAs:    pki.caPool,
		},
	}
	if c, err := dWrongHost.Dial("tcp", addr); err == nil {
		c.Close()
		t.Fatal("expected hostname mismatch error, got nil")
	} else if _, ok := errors.AsType[x509.HostnameError](err); !ok {
		t.Fatalf("expected x509.HostnameError, got %T: %v", err, err)
	}

	// 3. Custom VerifyPeerCertificate callback can reject even with valid CA.
	customErr := errors.New("custom pin mismatch")
	dCustom := Dialer{
		Config: &Config{
			ServerName: "secure.example",
			RootCAs:    pki.caPool,
			VerifyPeerCertificate: func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
				if len(rawCerts) == 0 || len(verifiedChains) == 0 {
					t.Errorf("expected certs and verifiedChains in callback")
				}
				return customErr
			},
		},
	}
	if c, err := dCustom.Dial("tcp", addr); !errors.Is(err, customErr) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("expected customErr, got %v", err)
	}
}

func TestSessionResumption(t *testing.T) {
	pki := newTestPKI(t, "resume.example")
	addr, cleanup := startEchoTLSServer(t, pki, []string{"http/1.1"})
	defer cleanup()

	cache := NewLRUClientSessionCache(16)
	dialer := Dialer{
		Config: &Config{
			ServerName:         "resume.example",
			RootCAs:            pki.caPool,
			NextProtos:         []string{"http/1.1"},
			ClientSessionCache: cache,
		},
	}

	// First connection: full handshake + receive TLS 1.3 NewSessionTicket during Read.
	c1, err := dialer.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if c1.(*Conn).ConnectionState().DidResume {
		t.Fatal("first connection should not report DidResume=true")
	}
	if _, err := c1.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c1, buf); err != nil {
		t.Fatal(err)
	}
	_ = c1.Close()

	// Second connection: should resume using cached TLS 1.3 PSK session ticket.
	c2, err := dialer.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if !c2.(*Conn).ConnectionState().DidResume {
		t.Fatal("expected second connection to resume TLS 1.3 session (DidResume=true)")
	}
}

func TestECHRetryConfigList(t *testing.T) {
	echErr := &ECHRejectedError{RetryConfigList: []byte("retry-config")}
	tests := []struct {
		name    string
		current []byte
		err     error
		attempt int
		want    []byte
		retry   bool
	}{
		{
			name:    "first rejection with retry config",
			current: []byte("initial-config"),
			err:     echErr,
			want:    []byte("retry-config"),
			retry:   true,
		},
		{
			name:    "first rejection without retry config",
			current: []byte("initial-config"),
			err:     &ECHRejectedError{},
			retry:   true,
		},
		{
			name:    "second rejection is final",
			current: []byte("retry-config"),
			err:     echErr,
			attempt: 1,
		},
		{
			name:    "non-ECH error",
			current: []byte("initial-config"),
			err:     errors.New("other"),
		},
		{
			name:  "ECH disabled",
			err:   echErr,
			retry: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, retry := echRetryConfigList(tt.current, tt.err, tt.attempt)
			if retry != tt.retry {
				t.Fatalf("retry = %v, want %v", retry, tt.retry)
			}
			if string(got) != string(tt.want) {
				t.Fatalf("config = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestReadDeadlineAndContextCancel(t *testing.T) {
	pki := newTestPKI(t, "deadline.example")
	addr, cleanup := startEchoTLSServer(t, pki, []string{"http/1.1"})
	defer cleanup()

	dialer := Dialer{
		Config: &Config{
			ServerName: "deadline.example",
			RootCAs:    pki.caPool,
		},
	}

	c, err := dialer.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// Idle server sends nothing; SetReadDeadline must unblock Go Read promptly.
	_ = c.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	buf := make([]byte, 16)
	_, err = c.Read(buf)
	if ne, ok := errors.AsType[net.Error](err); !ok || !ne.Timeout() {
		t.Fatalf("expected timeout net.Error, got %v", err)
	}

	// DialContext cancellation against a server that accepts TCP but stalls TLS handshake.
	stallLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stallLn.Close()
	go func() {
		sc, err := stallLn.Accept()
		if err == nil {
			defer sc.Close()
			time.Sleep(2 * time.Second)
		}
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err = dialer.DialContext(ctx, "tcp", stallLn.Addr().String())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
}

type deadlineRecordingConn struct {
	net.Conn

	mu            sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
	closed        bool
}

func (c *deadlineRecordingConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.mu.Unlock()
	return c.Conn.SetDeadline(t)
}

func (c *deadlineRecordingConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(t)
}

func (c *deadlineRecordingConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func (c *deadlineRecordingConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return c.Conn.Close()
}

func (c *deadlineRecordingConn) deadlines() (time.Time, time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.readDeadline, c.writeDeadline
}

func (c *deadlineRecordingConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func TestHandshakeContextPreservesDeadlines(t *testing.T) {
	pki := newTestPKI(t, "deadline-preserved.example")
	clientRaw, serverRaw := net.Pipe()
	tracked := &deadlineRecordingConn{Conn: clientRaw}
	defer tracked.Close()
	defer serverRaw.Close()

	dialer := &Dialer{}
	defer dialer.Close()
	client, err := dialer.Client(tracked, &Config{
		ServerName: "deadline-preserved.example",
		RootCAs:    pki.caPool,
		NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	serverErr := make(chan error, 1)
	go func() {
		serverErr <- tls.Server(serverRaw, &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			NextProtos:   []string{"http/1.1"},
		}).Handshake()
	}()

	readDeadline := time.Now().Add(time.Minute)
	writeDeadline := time.Now().Add(2 * time.Minute)
	if err := client.SetReadDeadline(readDeadline); err != nil {
		t.Fatal(err)
	}
	if err := client.SetWriteDeadline(writeDeadline); err != nil {
		t.Fatal(err)
	}

	if err := client.HandshakeContext(t.Context()); err != nil {
		t.Fatalf("HandshakeContext failed: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server handshake failed: %v", err)
	}

	gotRead, gotWrite := tracked.deadlines()
	if !gotRead.Equal(readDeadline) {
		t.Fatalf("read deadline = %v, want %v", gotRead, readDeadline)
	}
	if !gotWrite.Equal(writeDeadline) {
		t.Fatalf("write deadline = %v, want %v", gotWrite, writeDeadline)
	}
}

func TestHandshakeContextCancellationClosesConn(t *testing.T) {
	if _, err := bsslLoad(""); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		pki := newTestPKI(t, "handshake-cancel.example")
		clientRaw, serverRaw := net.Pipe()
		tracked := &deadlineRecordingConn{Conn: clientRaw}
		defer tracked.Close()
		defer serverRaw.Close()

		dialer := &Dialer{}
		defer dialer.Close()
		client, err := dialer.Client(tracked, &Config{
			ServerName: "handshake-cancel.example",
			RootCAs:    pki.caPool,
			NextProtos: []string{"http/1.1"},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()

		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		if err := client.HandshakeContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("HandshakeContext error = %v, want context.DeadlineExceeded", err)
		}
		if !tracked.isClosed() {
			t.Fatal("underlying connection was not closed after handshake cancellation")
		}
		if err := client.HandshakeContext(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("second HandshakeContext error = %v, want context.DeadlineExceeded", err)
		}
	})
}

func TestStdlibHTTPTransportIntegration(t *testing.T) {
	ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello from chrome tls"))
	}))
	ts.StartTLS()

	certPool := x509.NewCertPool()
	certPool.AddCert(ts.Certificate())

	dialer := Dialer{
		Config: &Config{
			RootCAs:    certPool,
			NextProtos: []string{"http/1.1"},
		},
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialTLSContext: dialer.DialContext,
		},
	}

	resp, err := client.Get(ts.URL)
	if err != nil {
		t.Fatalf("http.Get over chrometls failed: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "hello from chrome tls" {
		t.Fatalf("unexpected HTTP body: %q", string(body))
	}
}
