package chrometls_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phuslu/chrometls"
	"github.com/phuslu/chrometls/http2"
)

func generateTestCert(t testing.TB, keyType string, dnsNames []string, ips []net.IP) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	var priv crypto.Signer
	var err error
	switch keyType {
	case "ecdsa":
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "rsa":
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ed25519":
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	default:
		t.Fatalf("unsupported key type %q", keyType)
	}
	if err != nil {
		t.Fatalf("generate %s key: %v", keyType, err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "chrometls-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, pool
}

func TestServerKeyTypesAndBulkTransfer(t *testing.T) {
	for _, keyType := range []string{"ecdsa", "rsa", "ed25519"} {
		t.Run(keyType, func(t *testing.T) {
			cert, roots := generateTestCert(t, keyType, []string{"test.local"}, []net.IP{net.ParseIP("127.0.0.1")})
			ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
				Certificates: []tls.Certificate{cert},
				NextProtos:   []string{"h2", "http/1.1"},
			})
			if err != nil {
				t.Fatalf("chrometls.Listen: %v", err)
			}
			defer ln.Close()

			const payloadSize = 2 * 1024 * 1024
			want := bytes.Repeat([]byte("0123456789abcdef"), payloadSize/16)

			errCh := make(chan error, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					errCh <- err
					return
				}
				defer conn.Close()
				sc := conn.(*chrometls.Conn)
				if err := sc.Handshake(); err != nil {
					errCh <- err
					return
				}
				st := sc.ConnectionState()
				if !st.HandshakeComplete {
					errCh <- errors.New("server HandshakeComplete is false")
					return
				}
				if st.ServerName != "test.local" {
					errCh <- fmt.Errorf("server SNI = %q, want test.local", st.ServerName)
					return
				}
				if st.NegotiatedProtocol != "h2" {
					errCh <- fmt.Errorf("server ALPN = %q, want h2", st.NegotiatedProtocol)
					return
				}
				// Echo back 2 MiB to exercise TLS 1.3 deferred NewSessionTicket flush + seal_app_data fast path.
				got := make([]byte, payloadSize)
				if _, err := io.ReadFull(sc, got); err != nil {
					errCh <- fmt.Errorf("server read: %w", err)
					return
				}
				if _, err := sc.Write(got); err != nil {
					errCh <- fmt.Errorf("server write: %w", err)
					return
				}
				errCh <- nil
			}()

			var client net.Conn
			if keyType == "ed25519" {
				// Chrome intentionally omits Ed25519 from signature_algorithms;
				// verify Ed25519 server certs with Go's crypto/tls client.
				client, err = tls.Dial("tcp", ln.Addr().String(), &tls.Config{
					ServerName: "test.local",
					RootCAs:    roots,
					NextProtos: []string{"h2", "http/1.1"},
				})
			} else {
				client, err = chrometls.Dial("tcp", ln.Addr().String(), &chrometls.Config{
					ServerName: "test.local",
					RootCAs:    roots,
					NextProtos: []string{"h2", "http/1.1"},
				})
			}
			if err != nil {
				t.Fatalf("dial (%s): %v", keyType, err)
			}
			defer client.Close()

			if _, err := client.Write(want); err != nil {
				t.Fatalf("client write: %v", err)
			}
			got := make([]byte, payloadSize)
			if _, err := io.ReadFull(client, got); err != nil {
				t.Fatalf("client read: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("echoed payload mismatch")
			}
			if err := <-errCh; err != nil {
				t.Fatalf("server error: %v", err)
			}
		})
	}
}

func TestServerHTTP1AndHTTP2AndHijack(t *testing.T) {
	cert, roots := generateTestCert(t, "ecdsa", []string{"app.local"}, []net.IP{net.ParseIP("127.0.0.1")})

	type ctxKey struct{}
	var seenCtxConn atomicBool

	srvCfg := &chrometls.ServerConfig{
		NextProtos: []string{"h2", "http/1.1"},
		GetConfigForClient: func(hello *chrometls.ClientHelloInfo) (*chrometls.ServerConfig, error) {
			if hello.Context().Value(ctxKey{}) != nil {
				seenCtxConn.Store(true)
			}
			return &chrometls.ServerConfig{
				Certificates: []tls.Certificate{cert},
				NextProtos:   []string{"h2", "http/1.1"},
			}, nil
		},
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	tlsLn, err := chrometls.NewListener(rawLn, srvCfg)
	if err != nil {
		t.Fatalf("chrometls.NewListener: %v", err)
	}
	defer tlsLn.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			http.Error(w, "missing r.TLS", http.StatusInternalServerError)
			return
		}
		if r.TLS.ServerName != "app.local" {
			http.Error(w, "bad sni: "+r.TLS.ServerName, http.StatusBadRequest)
			return
		}
		w.Header().Set("X-Proto", r.Proto)
		w.Header().Set("X-ALPN", r.TLS.NegotiatedProtocol)
		_, _ = io.Copy(w, r.Body)
	})
	mux.HandleFunc("/hijack", func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		_, _ = io.Copy(conn, conn)
	})

	srv := &http.Server{
		Handler: mux,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          1024,
			MaxReceiveBufferPerStream:     4 * 1024 * 1024,
			MaxReceiveBufferPerConnection: 16 * 1024 * 1024,
			MaxReadFrameSize:              1024 * 1024,
		},
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, ctxKey{}, c)
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go srv.Serve(tlsLn)
	defer srv.Close()

	addr := tlsLn.Addr().String()

	// 1. Standard crypto/tls HTTP/2 client
	t.Run("stdlib-h2", func(t *testing.T) {
		tr := &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				ServerName: "app.local",
				RootCAs:    roots,
			},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr}
		body := strings.Repeat("hello-http2-", 4096)
		resp, err := client.Post("https://app.local/echo", "text/plain", strings.NewReader(body))
		if err != nil {
			t.Fatalf("POST /echo: %v", err)
		}
		defer resp.Body.Close()
		got, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if resp.ProtoMajor != 2 || resp.Header.Get("X-ALPN") != "h2" {
			t.Fatalf("proto=%s alpn=%q, want HTTP/2.0 h2", resp.Proto, resp.Header.Get("X-ALPN"))
		}
		if string(got) != body {
			t.Fatalf("body mismatch: len=%d want=%d", len(got), len(body))
		}
	})

	// 2. chrometls/http2 client -> chrometls server
	t.Run("chrometls-h2", func(t *testing.T) {
		d := chrometls.Dialer{
			Config: &chrometls.Config{
				ServerName: "app.local",
				RootCAs:    roots,
				NextProtos: []string{"h2"},
			},
		}
		defer d.Close()
		tr := &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
				return d.DialContext(ctx, network, addr)
			},
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr}
		resp, err := client.Post("https://app.local/echo", "text/plain", strings.NewReader("chrome-to-chrome"))
		if err != nil {
			t.Fatalf("POST /echo: %v", err)
		}
		defer resp.Body.Close()
		got, _ := io.ReadAll(resp.Body)
		if resp.ProtoMajor != 2 || string(got) != "chrome-to-chrome" {
			t.Fatalf("got proto=%s body=%q", resp.Proto, got)
		}
	})

	// 3. HTTP/1.1 + Hijack
	t.Run("http1-hijack", func(t *testing.T) {
		conn, err := tls.Dial("tcp", addr, &tls.Config{
			ServerName: "app.local",
			RootCAs:    roots,
			NextProtos: []string{"http/1.1"},
		})
		if err != nil {
			t.Fatalf("tls.Dial: %v", err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "GET /hijack HTTP/1.1\r\nHost: app.local\r\n\r\n"); err != nil {
			t.Fatalf("write request: %v", err)
		}
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil || !strings.Contains(line, "200 Connection Established") {
			t.Fatalf("hijack status = %q, err = %v", line, err)
		}
		if _, err := br.ReadString('\n'); err != nil {
			t.Fatalf("hijack blank line: %v", err)
		}
		if _, err := io.WriteString(conn, "tunnel-ping"); err != nil {
			t.Fatalf("write tunnel: %v", err)
		}
		buf := make([]byte, len("tunnel-ping"))
		if _, err := io.ReadFull(br, buf); err != nil {
			t.Fatalf("read tunnel: %v", err)
		}
		if string(buf) != "tunnel-ping" {
			t.Fatalf("tunnel echo = %q, want tunnel-ping", buf)
		}
	})

	// 4. Plaintext HTTP sent to HTTPS listener -> 400 Bad Request (tls.RecordHeaderError)
	t.Run("plaintext-http-400", func(t *testing.T) {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("net.Dial: %v", err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: app.local\r\n\r\n")
		resp, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("read 400 response: %v", err)
		}
		if !strings.Contains(string(resp), "400 Bad Request") {
			t.Fatalf("expected 400 Bad Request, got %q", resp)
		}
	})

	if !seenCtxConn.Load() {
		t.Fatal("GetConfigForClient did not receive ConnContext value via hello.Context()")
	}
}

func TestServerClientHelloMatchesCryptoTLS(t *testing.T) {
	cert, roots := generateTestCert(t, "ecdsa", []string{"fp.local"}, []net.IP{net.ParseIP("127.0.0.1")})

	captureStdlib := func() *tls.ClientHelloInfo {
		var got *tls.ClientHelloInfo
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				got = h
				return &tls.Config{
					Certificates: []tls.Certificate{cert},
					NextProtos:   []string{"h2", "http/1.1"},
				}, nil
			},
		})
		if err != nil {
			t.Fatalf("tls.Listen: %v", err)
		}
		defer ln.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			c, err := ln.Accept()
			if err == nil {
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}
		}()

		c, err := chrometls.Dial("tcp", ln.Addr().String(), &chrometls.Config{
			ServerName:                  "fp.local",
			RootCAs:                     roots,
			NextProtos:                  []string{"h2", "http/1.1"},
			DisableExtensionPermutation: true,
		})
		if err != nil {
			t.Fatalf("chrometls.Dial stdlib: %v", err)
		}
		_ = c.Close()
		<-done
		return got
	}

	captureChromeTLS := func() *chrometls.ClientHelloInfo {
		var got *chrometls.ClientHelloInfo
		ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
			GetConfigForClient: func(h *chrometls.ClientHelloInfo) (*chrometls.ServerConfig, error) {
				got = h
				return &chrometls.ServerConfig{
					Certificates: []tls.Certificate{cert},
					NextProtos:   []string{"h2", "http/1.1"},
				}, nil
			},
		})
		if err != nil {
			t.Fatalf("chrometls.Listen: %v", err)
		}
		defer ln.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			c, err := ln.Accept()
			if err == nil {
				_ = c.(*chrometls.Conn).Handshake()
				_ = c.Close()
			}
		}()

		c, err := chrometls.Dial("tcp", ln.Addr().String(), &chrometls.Config{
			ServerName:                  "fp.local",
			RootCAs:                     roots,
			NextProtos:                  []string{"h2", "http/1.1"},
			DisableExtensionPermutation: true,
		})
		if err != nil {
			t.Fatalf("chrometls.Dial chrometls: %v", err)
		}
		_ = c.Close()
		<-done
		return got
	}

	stdH := captureStdlib()
	bsslH := captureChromeTLS()

	if bsslH.ServerName != stdH.ServerName {
		t.Fatalf("ServerName mismatch: got %q want %q", bsslH.ServerName, stdH.ServerName)
	}
	if !slices.Equal(bsslH.SupportedProtos, stdH.SupportedProtos) {
		t.Fatalf("SupportedProtos mismatch: got %v want %v", bsslH.SupportedProtos, stdH.SupportedProtos)
	}
	if !slices.Equal(bsslH.SupportedPoints, stdH.SupportedPoints) {
		t.Fatalf("SupportedPoints mismatch: got %v want %v", bsslH.SupportedPoints, stdH.SupportedPoints)
	}
	// Strip randomized GREASE codepoints before comparing lists, and also
	// verify GREASE codepoints WERE preserved (not dropped).
	isGrease := func(v uint16) bool { return v&0x0f0f == 0x0a0a && v&0xff == v>>8 }
	filterU16 := func(in []uint16) ([]uint16, int) {
		var out []uint16
		var grease int
		for _, v := range in {
			if isGrease(v) {
				grease++
				continue
			}
			out = append(out, v)
		}
		return out, grease
	}

	stdSigU16 := make([]uint16, len(stdH.SignatureSchemes))
	for i, s := range stdH.SignatureSchemes {
		stdSigU16[i] = uint16(s)
	}
	bsslSigU16 := make([]uint16, len(bsslH.SignatureSchemes))
	for i, s := range bsslH.SignatureSchemes {
		bsslSigU16[i] = uint16(s)
	}
	stdSigs, stdSG := filterU16(stdSigU16)
	bsslSigs, bsslSG := filterU16(bsslSigU16)
	if !slices.Equal(bsslSigs, stdSigs) || bsslSG != stdSG {
		t.Fatalf("SignatureSchemes mismatch: got %x (grease=%d) want %x (grease=%d)", bsslSigs, bsslSG, stdSigs, stdSG)
	}

	stdCiphers, stdCG := filterU16(stdH.CipherSuites)
	bsslCiphers, bsslCG := filterU16(bsslH.CipherSuites)
	if !slices.Equal(bsslCiphers, stdCiphers) || bsslCG != stdCG || bsslCG == 0 {
		t.Fatalf("CipherSuites mismatch: got %x (grease=%d) want %x (grease=%d)", bsslCiphers, bsslCG, stdCiphers, stdCG)
	}

	stdExts, stdEG := filterU16(stdH.Extensions)
	bsslExts, bsslEG := filterU16(bsslH.Extensions)
	if !slices.Equal(bsslExts, stdExts) || bsslEG != stdEG || bsslEG == 0 {
		t.Fatalf("Extensions mismatch: got %x (grease=%d) want %x (grease=%d)", bsslExts, bsslEG, stdExts, stdEG)
	}

	stdVers, stdVG := filterU16(stdH.SupportedVersions)
	bsslVers, bsslVG := filterU16(bsslH.SupportedVersions)
	if !slices.Equal(bsslVers, stdVers) || bsslVG != stdVG || bsslVG == 0 {
		t.Fatalf("SupportedVersions mismatch: got %x (grease=%d) want %x (grease=%d)", bsslVers, bsslVG, stdVers, stdVG)
	}

	stdCurvesU16 := make([]uint16, len(stdH.SupportedCurves))
	for i, c := range stdH.SupportedCurves {
		stdCurvesU16[i] = uint16(c)
	}
	bsslCurvesU16 := make([]uint16, len(bsslH.SupportedCurves))
	for i, c := range bsslH.SupportedCurves {
		bsslCurvesU16[i] = uint16(c)
	}
	stdCurves, stdKG := filterU16(stdCurvesU16)
	bsslCurves, bsslKG := filterU16(bsslCurvesU16)
	if !slices.Equal(bsslCurves, stdCurves) || bsslKG != stdKG || bsslKG == 0 {
		t.Fatalf("SupportedCurves mismatch: got %x (grease=%d) want %x (grease=%d)", bsslCurves, bsslKG, stdCurves, stdKG)
	}
}

type mirrorHeaderConn struct {
	net.Conn
	header []byte
}

func (c *mirrorHeaderConn) NetConn() net.Conn { return c.Conn }

func (c *mirrorHeaderConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err == nil && n > 0 && len(c.header) < 4096 {
		c.header = append(c.header, b[:n]...)
	}
	return n, err
}

func TestServerMirrorHeaderSNIHijack(t *testing.T) {
	frontCert, _ := generateTestCert(t, "ecdsa", []string{"front.local"}, nil)
	backCert, backRoots := generateTestCert(t, "ecdsa", []string{"backend.local"}, nil)

	// Start backend HTTPS server (using chrometls.Listen as well).
	backLn, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
		Certificates: []tls.Certificate{backCert},
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("backend listen: %v", err)
	}
	defer backLn.Close()
	backSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "from-backend:"+r.TLS.ServerName)
		}),
	}
	go backSrv.Serve(backLn)
	defer backSrv.Close()

	errHijacked := errors.New("tls server name is hijacked")

	// Frontend server mimics liner's TCPListener + MirrorHeaderConn + SniHandler.
	rawFrontLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("front listen: %v", err)
	}
	defer rawFrontLn.Close()

	frontCfg := &chrometls.ServerConfig{
		GetConfigForClient: func(hello *chrometls.ClientHelloInfo) (*chrometls.ServerConfig, error) {
			if hello.ServerName == "front.local" {
				return &chrometls.ServerConfig{Certificates: []tls.Certificate{frontCert}}, nil
			}
			mc, ok := hello.Conn.(*mirrorHeaderConn)
			if !ok {
				return nil, fmt.Errorf("expected *mirrorHeaderConn, got %T", hello.Conn)
			}
			defer mc.Conn.Close()
			upstream, err := net.Dial("tcp", backLn.Addr().String())
			if err != nil {
				return nil, err
			}
			defer upstream.Close()
			if _, err := upstream.Write(mc.header); err != nil {
				return nil, err
			}
			go io.Copy(mc.Conn, upstream)
			_, _ = io.Copy(upstream, mc.Conn)
			return nil, errHijacked
		},
	}

	handshakeErrCh := make(chan error, 1)
	go func() {
		raw, err := rawFrontLn.Accept()
		if err != nil {
			handshakeErrCh <- err
			return
		}
		mc := &mirrorHeaderConn{Conn: raw}
		sc, err := chrometls.Server(mc, frontCfg)
		if err != nil {
			handshakeErrCh <- err
			return
		}
		defer sc.Close()
		handshakeErrCh <- sc.Handshake()
	}()

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			ServerName: "backend.local",
			RootCAs:    backRoots,
			NextProtos: []string{"http/1.1"},
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, rawFrontLn.Addr().String())
		},
	}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Get("https://backend.local/")
	if err != nil {
		t.Fatalf("GET via SNI hijack: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	tr.CloseIdleConnections()

	if string(body) != "from-backend:backend.local" {
		t.Fatalf("got body %q, want from-backend:backend.local", body)
	}
	if err := <-handshakeErrCh; !errors.Is(err, errHijacked) {
		t.Fatalf("frontend Handshake error = %v, want %v", err, errHijacked)
	}
}

func TestServerPreferChaCha20AndVersionsAndACMEAndResumption(t *testing.T) {
	cert, roots := generateTestCert(t, "ecdsa", []string{"opts.local"}, nil)

	t.Run("prefer-chacha20-tls13-and-tls12", func(t *testing.T) {
		for _, ver := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
			ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
				Certificates:   []tls.Certificate{cert},
				MinVersion:     ver,
				MaxVersion:     ver,
				PreferChaCha20: true,
			})
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			go func() {
				c, err := ln.Accept()
				if err == nil {
					_ = c.(*chrometls.Conn).Handshake()
					_ = c.Close()
				}
			}()

			c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
				ServerName: "opts.local",
				RootCAs:    roots,
				MinVersion: ver,
				MaxVersion: ver,
				CipherSuites: []uint16{
					tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
					tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
				},
			})
			if err != nil {
				t.Fatalf("dial ver=%x: %v", ver, err)
			}
			st := c.ConnectionState()
			c.Close()

			wantCipher := uint16(tls.TLS_CHACHA20_POLY1305_SHA256)
			if ver == tls.VersionTLS12 {
				wantCipher = tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
			}
			if st.CipherSuite != wantCipher {
				t.Fatalf("ver=%x cipher=%x, want %x", ver, st.CipherSuite, wantCipher)
			}
		}
	})

	t.Run("acme-alpn-and-disable-h2", func(t *testing.T) {
		ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
			GetConfigForClient: func(hello *chrometls.ClientHelloInfo) (*chrometls.ServerConfig, error) {
				if len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == "acme-tls/1" {
					return &chrometls.ServerConfig{
						Certificates: []tls.Certificate{cert},
						NextProtos:   []string{"acme-tls/1"},
					}, nil
				}
				return &chrometls.ServerConfig{
					Certificates: []tls.Certificate{cert},
					NextProtos:   []string{"http/1.1"},
				}, nil
			},
		})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_ = c.(*chrometls.Conn).Handshake()
				}(c)
			}
		}()

		// ACME client
		c1, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			ServerName: "opts.local",
			RootCAs:    roots,
			NextProtos: []string{"acme-tls/1"},
		})
		if err != nil {
			t.Fatalf("acme dial: %v", err)
		}
		if p := c1.ConnectionState().NegotiatedProtocol; p != "acme-tls/1" {
			t.Fatalf("acme ALPN = %q, want acme-tls/1", p)
		}
		c1.Close()

		// H2-capable client hitting DisableHTTP2 server -> http/1.1
		c2, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			ServerName: "opts.local",
			RootCAs:    roots,
			NextProtos: []string{"h2", "http/1.1"},
		})
		if err != nil {
			t.Fatalf("h1 dial: %v", err)
		}
		if p := c2.ConnectionState().NegotiatedProtocol; p != "http/1.1" {
			t.Fatalf("ALPN = %q, want http/1.1", p)
		}
		c2.Close()
	})

	t.Run("session-ticket-resumption", func(t *testing.T) {
		ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"http/1.1"},
		})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					if err := c.(*chrometls.Conn).Handshake(); err != nil {
						return
					}
					// Server writes 2 bytes so BoringSSL flushes deferred TLS 1.3 NewSessionTicket.
					_, _ = c.Write([]byte("ok"))
				}(c)
			}
		}()

		cache := tls.NewLRUClientSessionCache(16)
		dialOnce := func() tls.ConnectionState {
			c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
				ServerName:         "opts.local",
				RootCAs:            roots,
				NextProtos:         []string{"http/1.1"},
				ClientSessionCache: cache,
			})
			if err != nil {
				t.Fatalf("tls.Dial: %v", err)
			}
			buf := make([]byte, 2)
			_, _ = io.ReadFull(c, buf)
			st := c.ConnectionState()
			c.Close()
			return st
		}

		st1 := dialOnce()
		if st1.DidResume {
			t.Fatal("first connection should not resume")
		}
		st2 := dialOnce()
		if !st2.DidResume {
			t.Fatal("second connection should resume via stateless session ticket")
		}
	})

	t.Run("disable-tickets-and-acceptor-lifecycle", func(t *testing.T) {
		acc := &chrometls.Acceptor{
			Config: &chrometls.ServerConfig{
				Certificates:           []tls.Certificate{cert},
				SessionTicketsDisabled: true,
				NoPostQuantum:          true,
			},
		}
		if err := acc.Init(); err != nil {
			t.Fatalf("Acceptor.Init: %v", err)
		}
		defer acc.Close()

		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		ln, err := acc.NewListener(rawLn)
		if err != nil {
			rawLn.Close()
			t.Fatalf("Acceptor.NewListener: %v", err)
		}
		defer ln.Close()

		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					if err := c.(*chrometls.Conn).Handshake(); err != nil {
						return
					}
					_, _ = c.Write([]byte("ok"))
				}(c)
			}
		}()

		cache := tls.NewLRUClientSessionCache(8)
		for range 2 {
			c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
				ServerName:         "opts.local",
				RootCAs:            roots,
				ClientSessionCache: cache,
			})
			if err != nil {
				t.Fatalf("tls.Dial: %v", err)
			}
			var buf [2]byte
			_, _ = io.ReadFull(c, buf[:])
			if c.ConnectionState().DidResume {
				c.Close()
				t.Fatal("unexpected session resumption when SessionTicketsDisabled is true")
			}
			c.Close()
		}
	})

	t.Run("tls10-min-version", func(t *testing.T) {
		ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
			Certificates:             []tls.Certificate{cert},
			MinVersion:               tls.VersionTLS10,
			MaxVersion:               tls.VersionTLS12,
			PreferServerCipherSuites: true,
		})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		go func() {
			c, err := ln.Accept()
			if err == nil {
				_ = c.(*chrometls.Conn).Handshake()
				_ = c.Close()
			}
		}()

		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			ServerName: "opts.local",
			RootCAs:    roots,
			MinVersion: tls.VersionTLS10,
			MaxVersion: tls.VersionTLS10,
		})
		if err != nil {
			t.Fatalf("TLS 1.0 dial: %v", err)
		}
		if v := c.ConnectionState().Version; v != tls.VersionTLS10 {
			c.Close()
			t.Fatalf("version = %x, want TLS 1.0 (%x)", v, tls.VersionTLS10)
		}
		c.Close()
	})
}

func TestServerDualCertAndConcurrentGetCertificate(t *testing.T) {
	ecdsaCert, roots1 := generateTestCert(t, "ecdsa", []string{"dual.local"}, nil)
	rsaCert, roots2 := generateTestCert(t, "rsa", []string{"dual.local"}, nil)
	roots := x509.NewCertPool()
	roots.AddCert(ecdsaCert.Leaf)
	roots.AddCert(rsaCert.Leaf)
	_ = roots1
	_ = roots2

	t.Run("dual-cert-selection", func(t *testing.T) {
		ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
			Certificates: []tls.Certificate{ecdsaCert, rsaCert},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
		})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_ = c.(*chrometls.Conn).Handshake()
				}(c)
			}
		}()

		// Client only supports RSA cipher suites -> BoringSSL picks RSA cert.
		cRSA, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			ServerName:   "dual.local",
			RootCAs:      roots,
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		})
		if err != nil {
			t.Fatalf("RSA dial: %v", err)
		}
		if _, ok := cRSA.ConnectionState().PeerCertificates[0].PublicKey.(*rsa.PublicKey); !ok {
			t.Fatalf("expected RSA cert, got %T", cRSA.ConnectionState().PeerCertificates[0].PublicKey)
		}
		cRSA.Close()

		// Client only supports ECDSA cipher suites -> BoringSSL picks ECDSA cert.
		cECDSA, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			ServerName:   "dual.local",
			RootCAs:      roots,
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		})
		if err != nil {
			t.Fatalf("ECDSA dial: %v", err)
		}
		if _, ok := cECDSA.ConnectionState().PeerCertificates[0].PublicKey.(*ecdsa.PublicKey); !ok {
			t.Fatalf("expected ECDSA cert, got %T", cECDSA.ConnectionState().PeerCertificates[0].PublicKey)
		}
		cECDSA.Close()
	})

	t.Run("concurrent-get-certificate", func(t *testing.T) {
		ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
			GetCertificate: func(hello *chrometls.ClientHelloInfo) (*tls.Certificate, error) {
				return &ecdsaCert, nil
			},
		})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					if err := c.(*chrometls.Conn).Handshake(); err != nil {
						return
					}
					_, _ = c.Write([]byte("hi"))
				}(c)
			}
		}()

		var wg sync.WaitGroup
		errCh := make(chan error, 16)
		for range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
					ServerName: "dual.local",
					RootCAs:    roots,
				})
				if err != nil {
					errCh <- err
					return
				}
				defer c.Close()
				var buf [2]byte
				if _, err := io.ReadFull(c, buf[:]); err != nil {
					errCh <- err
					return
				}
				if string(buf[:]) != "hi" {
					errCh <- fmt.Errorf("got %q", buf[:])
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}
	})
}

type atomicBool struct {
	mu sync.Mutex
	v  bool
}

func (b *atomicBool) Store(v bool) {
	b.mu.Lock()
	b.v = v
	b.mu.Unlock()
}

func (b *atomicBool) Load() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.v
}

func generateTestChain(t testing.TB, dnsNames []string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("root key: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "chrometls-test-root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatalf("root cert: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse root: %v", err)
	}

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("inter key: %v", err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "chrometls-test-intermediate"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, interKey.Public(), rootKey)
	if err != nil {
		t.Fatalf("inter cert: %v", err)
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatalf("parse inter: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "chrometls-test-leaf"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              dnsNames,
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, leafKey.Public(), interKey)
	if err != nil {
		t.Fatalf("leaf cert: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	return tls.Certificate{
		Certificate: [][]byte{leafDER, interDER},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}, roots
}

func TestServerMismatchedPrivateKeyRejectedAfterCacheHit(t *testing.T) {
	goodCert, roots := generateTestCert(t, "ecdsa", []string{"keycheck.local"}, nil)
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate wrong key: %v", err)
	}
	badCert := tls.Certificate{
		Certificate: goodCert.Certificate,
		PrivateKey:  wrongKey,
		Leaf:        goodCert.Leaf,
	}

	var useBad atomicBool
	acc := &chrometls.Acceptor{
		Config: &chrometls.ServerConfig{
			GetCertificate: func(*chrometls.ClientHelloInfo) (*tls.Certificate, error) {
				if useBad.Load() {
					return &badCert, nil
				}
				return &goodCert, nil
			},
		},
	}
	defer acc.Close()

	ln, err := acc.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	serverErrs := make(chan error, 2)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				serverErrs <- c.(*chrometls.Conn).Handshake()
			}(c)
		}
	}()

	// First handshake caches (goodCert.Certificate, goodCert.PrivateKey).
	c1, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		ServerName: "keycheck.local",
		RootCAs:    roots,
	})
	if err != nil {
		t.Fatalf("valid handshake failed: %v", err)
	}
	c1.Close()
	if err := <-serverErrs; err != nil {
		t.Fatalf("valid server handshake failed: %v", err)
	}

	// Second handshake reuses the same cert bytes with a mismatched private key
	// on the same Acceptor/cache; it must NOT hit the cached valid credential.
	useBad.Store(true)
	c2, dialErr := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		ServerName: "keycheck.local",
		RootCAs:    roots,
	})
	if dialErr == nil {
		c2.Close()
		t.Fatal("mismatched private key handshake succeeded unexpectedly")
	}
	if srvErr := <-serverErrs; srvErr == nil {
		t.Fatal("server handshake with mismatched private key succeeded unexpectedly")
	}
}

func TestServerGetCertificatePrecedenceAndFallback(t *testing.T) {
	fallbackCert, fallbackRoots := generateTestCert(t, "ecdsa", []string{"fallback.local"}, nil)
	overrideCert, overrideRoots := generateTestCert(t, "ecdsa", []string{"override.local"}, nil)

	t.Run("GetCertificate-overrides-and-falls-back", func(t *testing.T) {
		ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
			Certificates: []tls.Certificate{fallbackCert},
			GetCertificate: func(hello *chrometls.ClientHelloInfo) (*tls.Certificate, error) {
				if hello.ServerName == "override.local" {
					return &overrideCert, nil
				}
				// Returning (nil, nil) must fall back to Certificates.
				return nil, nil
			},
		})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_ = c.(*chrometls.Conn).Handshake()
				}(c)
			}
		}()

		cOverride, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			ServerName: "override.local",
			RootCAs:    overrideRoots,
		})
		if err != nil {
			t.Fatalf("override dial failed: %v", err)
		}
		cOverride.Close()

		cFallback, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			ServerName: "fallback.local",
			RootCAs:    fallbackRoots,
		})
		if err != nil {
			t.Fatalf("fallback dial failed: %v", err)
		}
		cFallback.Close()
	})

	t.Run("GetConfigForClient-does-not-leak-outer-GetCertificate", func(t *testing.T) {
		var outerCalled atomicBool
		ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
			GetCertificate: func(*chrometls.ClientHelloInfo) (*tls.Certificate, error) {
				outerCalled.Store(true)
				return &fallbackCert, nil
			},
			GetConfigForClient: func(*chrometls.ClientHelloInfo) (*chrometls.ServerConfig, error) {
				// Non-nil config without certificates must NOT fall back to outer GetCertificate.
				return &chrometls.ServerConfig{}, nil
			},
		})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		srvErrCh := make(chan error, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			srvErrCh <- c.(*chrometls.Conn).Handshake()
		}()

		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			ServerName: "fallback.local",
			RootCAs:    fallbackRoots,
		})
		if err == nil {
			c.Close()
			t.Fatal("handshake succeeded with cert-less dynamic ServerConfig")
		}
		if srvErr := <-srvErrCh; srvErr == nil {
			t.Fatal("server handshake succeeded with cert-less dynamic ServerConfig")
		}
		if outerCalled.Load() {
			t.Fatal("outer ServerConfig.GetCertificate was called despite non-nil GetConfigForClient result")
		}
	})
}

func TestServerIntermediateChainOCSPAndSCT(t *testing.T) {
	chainCert, roots := generateTestChain(t, []string{"chain.local"})
	wantOCSP := []byte{0x30, 0x03, 0x0a, 0x01, 0x00}
	wantSCT1 := []byte("fake-sct-payload-one")
	wantSCT2 := []byte("fake-sct-payload-two")
	chainCert.OCSPStaple = wantOCSP
	chainCert.SignedCertificateTimestamps = [][]byte{wantSCT1, wantSCT2}

	ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
		Certificates: []tls.Certificate{chainCert},
		NextProtos:   []string{"h2"},
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*chrometls.Conn).Handshake()
			}(c)
		}
	}()

	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		ServerName: "chain.local",
		RootCAs:    roots,
		NextProtos: []string{"h2"},
	})
	if err != nil {
		t.Fatalf("chain dial failed: %v", err)
	}
	defer c.Close()

	st := c.ConnectionState()
	if len(st.PeerCertificates) != 2 {
		t.Fatalf("PeerCertificates len = %d, want 2 (leaf + intermediate)", len(st.PeerCertificates))
	}
	if !bytes.Equal(st.OCSPResponse, wantOCSP) {
		t.Fatalf("OCSPResponse = %x, want %x", st.OCSPResponse, wantOCSP)
	}
	if len(st.SignedCertificateTimestamps) != 2 ||
		!bytes.Equal(st.SignedCertificateTimestamps[0], wantSCT1) ||
		!bytes.Equal(st.SignedCertificateTimestamps[1], wantSCT2) {
		t.Fatalf("SignedCertificateTimestamps = %q, want [%q %q]", st.SignedCertificateTimestamps, wantSCT1, wantSCT2)
	}
}

func TestServerInvalidVersionRangeAndAcceptorValidation(t *testing.T) {
	cert, roots := generateTestCert(t, "ecdsa", []string{"ver.local"}, nil)

	t.Run("static-invalid-version-range", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		srv, err := chrometls.Server(c1, &chrometls.ServerConfig{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS12,
		})
		if err == nil {
			srv.Close()
			t.Fatal("Server with MinVersion > MaxVersion succeeded unexpectedly")
		}
	})

	t.Run("dynamic-invalid-version-range", func(t *testing.T) {
		ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
			GetConfigForClient: func(*chrometls.ClientHelloInfo) (*chrometls.ServerConfig, error) {
				return &chrometls.ServerConfig{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tls.VersionTLS13,
					MaxVersion:   tls.VersionTLS12,
				}, nil
			},
		})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		srvErrCh := make(chan error, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			srvErrCh <- c.(*chrometls.Conn).Handshake()
		}()

		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			ServerName: "ver.local",
			RootCAs:    roots,
		})
		if err == nil {
			c.Close()
			t.Fatal("handshake with dynamic MinVersion > MaxVersion succeeded unexpectedly")
		}
		if srvErr := <-srvErrCh; srvErr == nil {
			t.Fatal("server handshake with dynamic MinVersion > MaxVersion succeeded unexpectedly")
		}
	})

	t.Run("acceptor-listen-validates-config-first", func(t *testing.T) {
		acc := &chrometls.Acceptor{}
		if _, err := acc.Listen("tcp", "127.0.0.1:0"); err == nil {
			t.Fatal("Acceptor.Listen with nil Config succeeded unexpectedly")
		}
		// Acceptor must remain usable once a valid Config is supplied.
		acc.Config = &chrometls.ServerConfig{Certificates: []tls.Certificate{cert}}
		ln, err := acc.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Acceptor.Listen after setting valid Config failed: %v", err)
		}
		ln.Close()
		acc.Close()
	})

	t.Run("acceptor-server-uses-cfg-library-path", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		acc := &chrometls.Acceptor{}
		defer acc.Close()
		srv, err := acc.Server(c1, &chrometls.ServerConfig{
			Certificates: []tls.Certificate{cert},
			LibraryPath:  "/nonexistent/path/libchrometls-missing.so",
		})
		if err == nil {
			srv.Close()
			t.Fatal("Acceptor.Server ignored cfg.LibraryPath when a.Config == nil")
		}
	})
}

func TestServerCloseDuringGetConfigForClient(t *testing.T) {
	cert, roots := generateTestCert(t, "ecdsa", []string{"closecb.local"}, nil)

	entered := make(chan struct{})
	release := make(chan struct{})
	var sawEmptySNI atomicBool

	ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
		GetConfigForClient: func(hello *chrometls.ClientHelloInfo) (*chrometls.ServerConfig, error) {
			if hello.ServerName == "" || len(hello.Raw) == 0 {
				sawEmptySNI.Store(true)
			}
			close(entered)
			<-release
			return &chrometls.ServerConfig{Certificates: []tls.Certificate{cert}}, nil
		},
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	srvConnCh := make(chan *chrometls.Conn, 1)
	srvErrCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		sc := c.(*chrometls.Conn)
		srvConnCh <- sc
		srvErrCh <- sc.Handshake()
	}()

	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			ServerName: "closecb.local",
			RootCAs:    roots,
		})
		if err == nil {
			c.Close()
		}
	}()

	sc := <-srvConnCh
	<-entered
	_ = sc.Close()
	close(release)

	if err := <-srvErrCh; err == nil {
		t.Fatal("expected handshake error when Close is called during GetConfigForClient")
	}
	<-clientDone
	if sawEmptySNI.Load() {
		t.Fatal("GetConfigForClient received empty ClientHelloInfo")
	}
}

func TestServerConnectionStateDetails(t *testing.T) {
	cert, roots := generateTestCert(t, "ecdsa", []string{"state.local"}, nil)

	for _, tc := range []struct {
		name      string
		noPQ      bool
		wantCurve tls.CurveID
	}{
		{"post-quantum", false, tls.X25519MLKEM768},
		{"no-post-quantum", true, tls.X25519},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
				Certificates:  []tls.Certificate{cert},
				NoPostQuantum: tc.noPQ,
			})
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			stateCh := make(chan chrometls.ConnectionState, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				sc := c.(*chrometls.Conn)
				if err := sc.Handshake(); err == nil {
					stateCh <- sc.ConnectionState()
				}
			}()

			d := &chrometls.Dialer{
				Config: &chrometls.Config{
					ServerName: "state.local.",
					RootCAs:    roots,
					NextProtos: []string{"http/1.1"},
				},
			}
			defer d.Close()
			cc, err := d.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer cc.Close()

			srvState := <-stateCh
			if !srvState.NegotiatedProtocolIsMutual {
				t.Fatal("NegotiatedProtocolIsMutual = false, want true")
			}
			if srvState.ServerName != "state.local" {
				t.Fatalf("ServerName = %q, want %q (trailing dot stripped)", srvState.ServerName, "state.local")
			}
			if srvState.CurveID != tc.wantCurve {
				t.Fatalf("CurveID = %v, want %v", srvState.CurveID, tc.wantCurve)
			}
			if srvState.HelloRetryRequest {
				t.Fatal("HelloRetryRequest = true on standard Chrome ClientHello, want false")
			}
		})
	}
}

func TestServerPipelinedAppDataAndBadRecordMAC(t *testing.T) {
	cert, roots := generateTestCert(t, "ecdsa", []string{"pipe.local"}, nil)

	t.Run("pipelined-appdata", func(t *testing.T) {
		ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
			Certificates: []tls.Certificate{cert},
		})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		want := bytes.Repeat([]byte("pipelined-tls13-"), 1024)
		gotCh := make(chan []byte, 1)
		errCh := make(chan error, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				errCh <- err
				return
			}
			defer c.Close()
			buf := make([]byte, len(want))
			if _, err := io.ReadFull(c, buf); err != nil {
				errCh <- err
				return
			}
			gotCh <- buf
		}()

		d := &chrometls.Dialer{
			Config: &chrometls.Config{
				ServerName: "pipe.local",
				RootCAs:    roots,
			},
		}
		defer d.Close()
		cc, err := d.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		if _, err := cc.Write(want); err != nil {
			cc.Close()
			t.Fatalf("write: %v", err)
		}
		cc.Close()

		select {
		case err := <-errCh:
			t.Fatalf("server read failed: %v", err)
		case got := <-gotCh:
			if !bytes.Equal(got, want) {
				t.Fatalf("pipelined payload mismatch")
			}
		}
	})

	t.Run("bad-record-mac-on-open-app-data", func(t *testing.T) {
		rawClient, rawServer := net.Pipe()
		defer rawClient.Close()
		defer rawServer.Close()

		srv, err := chrometls.Server(rawServer, &chrometls.ServerConfig{
			Certificates: []tls.Certificate{cert},
		})
		if err != nil {
			t.Fatalf("Server: %v", err)
		}
		defer srv.Close()

		readErrCh := make(chan error, 1)
		go func() {
			if err := srv.Handshake(); err != nil {
				readErrCh <- err
				return
			}
			var buf [64]byte
			_, err := srv.Read(buf[:])
			readErrCh <- err
		}()

		cc := tls.Client(rawClient, &tls.Config{
			ServerName: "pipe.local",
			RootCAs:    roots,
		})
		if err := cc.Handshake(); err != nil {
			t.Fatalf("client handshake: %v", err)
		}
		// Inject a forged TLS 1.3 application_data record with invalid auth tag
		// directly onto the raw underlying pipe to exercise open_app_data error path.
		forged := make([]byte, 5+32)
		forged[0] = 0x17
		forged[1] = 0x03
		forged[2] = 0x03
		forged[3] = 0x00
		forged[4] = 32
		if _, err := rawClient.Write(forged); err != nil {
			t.Fatalf("write forged record: %v", err)
		}
		// Drain the peer so the server can flush its fatal bad_record_mac alert
		// over the synchronous net.Pipe() and verify the client receives the alert.
		clientErrCh := make(chan error, 1)
		go func() {
			var cbuf [64]byte
			_, err := cc.Read(cbuf[:])
			clientErrCh <- err
		}()

		select {
		case err := <-readErrCh:
			if err == nil {
				t.Fatal("expected fatal read error on bad record MAC")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("server Read hung on bad record MAC")
		}
		select {
		case cerr := <-clientErrCh:
			if cerr == nil {
				t.Fatal("expected client to receive fatal alert after bad record MAC")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("client did not receive fatal alert after bad record MAC")
		}
	})
}

func TestConnCloseWrite(t *testing.T) {
	cert, roots := generateTestCert(t, "ecdsa", []string{"halfclose.local"}, nil)

	t.Run("before-handshake", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		srv, err := chrometls.Server(c1, &chrometls.ServerConfig{
			Certificates: []tls.Certificate{cert},
		})
		if err != nil {
			t.Fatalf("Server: %v", err)
		}
		defer srv.Close()

		var nc net.Conn = srv
		cw, ok := nc.(interface{ CloseWrite() error })
		if !ok {
			t.Fatal("*chrometls.Conn does not implement interface{ CloseWrite() error }")
		}
		if err := cw.CloseWrite(); err == nil {
			t.Fatal("CloseWrite before handshake succeeded unexpectedly")
		}
	})

	for _, tc := range []struct {
		name   string
		maxVer uint16
	}{
		{"tls13", tls.VersionTLS13},
		{"tls12", tls.VersionTLS12},
	} {
		t.Run("server-half-close-"+tc.name, func(t *testing.T) {
			ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tc.maxVer,
				MaxVersion:   tc.maxVer,
			})
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			const serverMsg = "server-response-before-half-close"
			const clientAfterEOF = "client-continues-writing-after-server-closewrite"

			srvErrCh := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					srvErrCh <- err
					return
				}
				sc := c.(*chrometls.Conn)
				defer sc.Close()
				if err := sc.Handshake(); err != nil {
					srvErrCh <- err
					return
				}
				if _, err := sc.Write([]byte(serverMsg)); err != nil {
					srvErrCh <- err
					return
				}
				if err := sc.CloseWrite(); err != nil {
					srvErrCh <- fmt.Errorf("first CloseWrite: %w", err)
					return
				}
				// CloseWrite must be idempotent.
				if err := sc.CloseWrite(); err != nil {
					srvErrCh <- fmt.Errorf("second CloseWrite: %w", err)
					return
				}
				// Subsequent Write (including zero-length) must fail.
				if _, err := sc.Write([]byte("x")); err == nil {
					srvErrCh <- errors.New("Write after CloseWrite succeeded")
					return
				}
				if _, err := sc.Write(nil); err == nil {
					srvErrCh <- errors.New("Write(nil) after CloseWrite succeeded")
					return
				}
				// Read side must stay open until client closes its write side.
				got, err := io.ReadAll(sc)
				if err != nil {
					srvErrCh <- fmt.Errorf("server ReadAll after CloseWrite: %w", err)
					return
				}
				if string(got) != clientAfterEOF {
					srvErrCh <- fmt.Errorf("server got %q, want %q", got, clientAfterEOF)
					return
				}
				if err := sc.Close(); err != nil {
					srvErrCh <- fmt.Errorf("Close after CloseWrite: %w", err)
					return
				}
				if err := sc.CloseWrite(); !errors.Is(err, net.ErrClosed) {
					// Idempotent closeNotifyErr or net.ErrClosed; verify no panic.
					_ = err
				}
				srvErrCh <- nil
			}()

			cc, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
				ServerName: "halfclose.local",
				RootCAs:    roots,
				MinVersion: tc.maxVer,
				MaxVersion: tc.maxVer,
			})
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer cc.Close()

			got, err := io.ReadAll(cc)
			if err != nil {
				t.Fatalf("client ReadAll: %v", err)
			}
			if string(got) != serverMsg {
				t.Fatalf("client got %q, want %q", got, serverMsg)
			}

			// After seeing EOF from server's close_notify, client can still write.
			if _, err := cc.Write([]byte(clientAfterEOF)); err != nil {
				t.Fatalf("client write after server CloseWrite: %v", err)
			}
			if err := cc.CloseWrite(); err != nil {
				t.Fatalf("client CloseWrite: %v", err)
			}
			if err := <-srvErrCh; err != nil {
				t.Fatalf("server error: %v", err)
			}
		})
	}

	t.Run("client-chrometls-half-close", func(t *testing.T) {
		ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
			Certificates: []tls.Certificate{cert},
		})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		const clientReq = "request-body-before-client-closewrite"
		const serverResp = "full-response-sent-after-client-eof"

		srvErrCh := make(chan error, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				srvErrCh <- err
				return
			}
			defer c.Close()
			got, err := io.ReadAll(c)
			if err != nil {
				srvErrCh <- fmt.Errorf("server ReadAll: %w", err)
				return
			}
			if string(got) != clientReq {
				srvErrCh <- fmt.Errorf("server got %q, want %q", got, clientReq)
				return
			}
			if _, err := c.Write([]byte(serverResp)); err != nil {
				srvErrCh <- fmt.Errorf("server write after client CloseWrite: %w", err)
				return
			}
			if err := c.(*chrometls.Conn).CloseWrite(); err != nil {
				srvErrCh <- fmt.Errorf("server CloseWrite: %w", err)
				return
			}
			srvErrCh <- nil
		}()

		d := &chrometls.Dialer{
			Config: &chrometls.Config{
				ServerName: "halfclose.local",
				RootCAs:    roots,
			},
		}
		defer d.Close()

		rawClient, err := d.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		cc := rawClient.(*chrometls.Conn)
		defer cc.Close()

		if _, err := cc.Write([]byte(clientReq)); err != nil {
			t.Fatalf("client write: %v", err)
		}
		if err := cc.CloseWrite(); err != nil {
			t.Fatalf("client CloseWrite: %v", err)
		}
		got, err := io.ReadAll(cc)
		if err != nil {
			t.Fatalf("client ReadAll after CloseWrite: %v", err)
		}
		if string(got) != serverResp {
			t.Fatalf("client got %q, want %q", got, serverResp)
		}
		if err := <-srvErrCh; err != nil {
			t.Fatalf("server error: %v", err)
		}
	})

	t.Run("closewrite-after-close", func(t *testing.T) {
		ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
			Certificates: []tls.Certificate{cert},
		})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*chrometls.Conn).Handshake()
			_ = c.Close()
		}()

		d := &chrometls.Dialer{
			Config: &chrometls.Config{
				ServerName: "halfclose.local",
				RootCAs:    roots,
			},
		}
		defer d.Close()

		c, err := d.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		cc := c.(*chrometls.Conn)
		_ = cc.Close()
		if err := cc.CloseWrite(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("CloseWrite after Close = %v, want net.ErrClosed", err)
		}
		<-done
	})
}

func TestClientHelloInfoLifetimeAndClone(t *testing.T) {
	if (*chrometls.ClientHelloInfo)(nil).Clone() != nil {
		t.Fatal("nil.Clone() != nil")
	}

	certA, rootsA := generateTestCert(t, "ecdsa", []string{"alpha.local"}, nil)
	certB, rootsB := generateTestCert(t, "ecdsa", []string{"beta.local"}, nil)

	var mu sync.Mutex
	var retained []*chrometls.ClientHelloInfo

	ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
		GetConfigForClient: func(hello *chrometls.ClientHelloInfo) (*chrometls.ServerConfig, error) {
			mu.Lock()
			retained = append(retained, hello)
			mu.Unlock()
			if hello.ServerName == "beta.local" {
				return &chrometls.ServerConfig{
					Certificates: []tls.Certificate{certB},
					NextProtos:   []string{"http/1.1"},
				}, nil
			}
			return &chrometls.ServerConfig{
				Certificates: []tls.Certificate{certA},
				NextProtos:   []string{"h2"},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*chrometls.Conn).Handshake()
			}(c)
		}
	}()

	dialOne := func(sni string, roots *x509.CertPool, protos []string) {
		t.Helper()
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			ServerName: sni,
			RootCAs:    roots,
			NextProtos: protos,
		})
		if err != nil {
			t.Fatalf("dial %s: %v", sni, err)
		}
		_ = c.Close()
	}

	dialOne("alpha.local", rootsA, []string{"h2", "http/1.1"})
	// Snapshot alpha's ClientHello before subsequent handshakes and closures.
	mu.Lock()
	if len(retained) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 retained ClientHelloInfo, got %d", len(retained))
	}
	origAlpha := retained[0]
	mu.Unlock()

	cloneAlpha := origAlpha.Clone()

	// Run additional handshakes and close connections to ensure origAlpha is
	// never recycled or overwritten.
	for range 4 {
		dialOne("beta.local", rootsB, []string{"http/1.1"})
	}

	if origAlpha.ServerName != "alpha.local" {
		t.Fatalf("retained ServerName mutated: got %q", origAlpha.ServerName)
	}
	if !bytes.Equal(origAlpha.Raw, cloneAlpha.Raw) || len(origAlpha.Raw) == 0 {
		t.Fatalf("retained Raw mismatch or empty")
	}
	if !slices.Equal(origAlpha.CipherSuites, cloneAlpha.CipherSuites) || len(origAlpha.CipherSuites) == 0 {
		t.Fatalf("retained CipherSuites mismatch")
	}
	if !slices.Equal(origAlpha.SupportedCurves, cloneAlpha.SupportedCurves) || len(origAlpha.SupportedCurves) == 0 {
		t.Fatalf("retained SupportedCurves mismatch")
	}
	if !slices.Equal(origAlpha.SupportedPoints, cloneAlpha.SupportedPoints) {
		t.Fatalf("retained SupportedPoints mismatch")
	}
	if !slices.Equal(origAlpha.SignatureSchemes, cloneAlpha.SignatureSchemes) || len(origAlpha.SignatureSchemes) == 0 {
		t.Fatalf("retained SignatureSchemes mismatch")
	}
	if !slices.Equal(origAlpha.SupportedProtos, cloneAlpha.SupportedProtos) || !slices.Equal(origAlpha.SupportedProtos, []string{"h2", "http/1.1"}) {
		t.Fatalf("retained SupportedProtos = %v", origAlpha.SupportedProtos)
	}
	if !slices.Equal(origAlpha.SupportedVersions, cloneAlpha.SupportedVersions) || len(origAlpha.SupportedVersions) == 0 {
		t.Fatalf("retained SupportedVersions mismatch")
	}
	if !slices.Equal(origAlpha.Extensions, cloneAlpha.Extensions) || len(origAlpha.Extensions) == 0 {
		t.Fatalf("retained Extensions mismatch")
	}
	if origAlpha.Conn != cloneAlpha.Conn || origAlpha.Context() != cloneAlpha.Context() {
		t.Fatal("Clone did not preserve Conn or Context")
	}

	// Mutating Clone's slices must not affect the original.
	cloneAlpha.Raw[0] ^= 0xff
	cloneAlpha.CipherSuites[0] ^= 0xffff
	cloneAlpha.SupportedCurves[0] ^= 0xffff
	cloneAlpha.SignatureSchemes[0] ^= 0xffff
	cloneAlpha.SupportedProtos[0] = "mutated"
	cloneAlpha.SupportedVersions[0] ^= 0xffff
	cloneAlpha.Extensions[0] ^= 0xffff
	if len(cloneAlpha.SupportedPoints) > 0 {
		cloneAlpha.SupportedPoints[0] ^= 0xff
	}

	if bytes.Equal(origAlpha.Raw, cloneAlpha.Raw) {
		t.Fatal("Clone.Raw aliases original")
	}
	if slices.Equal(origAlpha.CipherSuites, cloneAlpha.CipherSuites) {
		t.Fatal("Clone.CipherSuites aliases original")
	}
	if slices.Equal(origAlpha.SupportedCurves, cloneAlpha.SupportedCurves) {
		t.Fatal("Clone.SupportedCurves aliases original")
	}
	if slices.Equal(origAlpha.SignatureSchemes, cloneAlpha.SignatureSchemes) {
		t.Fatal("Clone.SignatureSchemes aliases original")
	}
	if origAlpha.SupportedProtos[0] == "mutated" {
		t.Fatal("Clone.SupportedProtos aliases original")
	}
	if slices.Equal(origAlpha.SupportedVersions, cloneAlpha.SupportedVersions) {
		t.Fatal("Clone.SupportedVersions aliases original")
	}
	if slices.Equal(origAlpha.Extensions, cloneAlpha.Extensions) {
		t.Fatal("Clone.Extensions aliases original")
	}
	if len(cloneAlpha.SupportedPoints) > 0 && slices.Equal(origAlpha.SupportedPoints, cloneAlpha.SupportedPoints) {
		t.Fatal("Clone.SupportedPoints aliases original")
	}

	// Verify slice capacities on slab-backed slices are capped to len.
	if cap(origAlpha.Raw) != len(origAlpha.Raw) ||
		cap(origAlpha.CipherSuites) != len(origAlpha.CipherSuites) ||
		cap(origAlpha.Extensions) != len(origAlpha.Extensions) ||
		cap(origAlpha.SupportedCurves) != len(origAlpha.SupportedCurves) ||
		cap(origAlpha.SignatureSchemes) != len(origAlpha.SignatureSchemes) ||
		cap(origAlpha.SupportedProtos) != len(origAlpha.SupportedProtos) ||
		cap(origAlpha.SupportedVersions) != len(origAlpha.SupportedVersions) {
		t.Fatalf("slab-backed slices have uncapped capacity: raw=%d/%d ciphers=%d/%d exts=%d/%d",
			len(origAlpha.Raw), cap(origAlpha.Raw),
			len(origAlpha.CipherSuites), cap(origAlpha.CipherSuites),
			len(origAlpha.Extensions), cap(origAlpha.Extensions))
	}
}

func BenchmarkServerThroughput(b *testing.B) {
	cert, roots := generateTestCert(b, "ecdsa", []string{"bench.local"}, nil)
	const chunkSize = 64 * 1024
	payload := make([]byte, chunkSize)

	runBench := func(b *testing.B, name string, makeListener func() (net.Listener, error)) {
		b.Run(name, func(b *testing.B) {
			ln, err := makeListener()
			if err != nil {
				b.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				buf := make([]byte, chunkSize)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						if _, werr := conn.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()

			client, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
				ServerName: "bench.local",
				RootCAs:    roots,
			})
			if err != nil {
				b.Fatalf("dial: %v", err)
			}
			defer client.Close()

			// Warmup one round trip to complete handshake & flush TLS 1.3 tickets.
			if _, err := client.Write(payload[:16]); err != nil {
				b.Fatalf("warmup write: %v", err)
			}
			if _, err := io.ReadFull(client, payload[:16]); err != nil {
				b.Fatalf("warmup read: %v", err)
			}

			recv := make([]byte, chunkSize)
			b.SetBytes(2 * chunkSize)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := client.Write(payload); err != nil {
					b.Fatalf("write: %v", err)
				}
				if _, err := io.ReadFull(client, recv); err != nil {
					b.Fatalf("read: %v", err)
				}
			}
			b.StopTimer()
			client.Close()
			<-done
		})
	}

	runBench(b, "chrometls", func() (net.Listener, error) {
		return chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
			Certificates: []tls.Certificate{cert},
		})
	})
	runBench(b, "crypto_tls", func() (net.Listener, error) {
		return tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{cert},
		})
	})
}

func BenchmarkServerHandshake(b *testing.B) {
	cert, roots := generateTestCert(b, "ecdsa", []string{"bench.local"}, nil)

	runBench := func(b *testing.B, name string, makeListener func() (net.Listener, error)) {
		b.Run(name, func(b *testing.B) {
			ln, err := makeListener()
			if err != nil {
				b.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func(c net.Conn) {
						defer c.Close()
						if h, ok := c.(interface{ Handshake() error }); ok {
							_ = h.Handshake()
						}
					}(c)
				}
			}()

			clientCfg := &tls.Config{
				ServerName: "bench.local",
				RootCAs:    roots,
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				c, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
				if err != nil {
					b.Fatalf("dial: %v", err)
				}
				_ = c.Close()
			}
			b.StopTimer()
		})
	}

	runBench(b, "chrometls", func() (net.Listener, error) {
		return chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
			Certificates: []tls.Certificate{cert},
		})
	})
	runBench(b, "crypto_tls", func() (net.Listener, error) {
		return tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{cert},
		})
	})
}

func BenchmarkServerHandshakeModes(b *testing.B) {
	cert, roots := generateTestCert(b, "ecdsa", []string{"bench.local"}, nil)

	startServer := func(b *testing.B, cfg *chrometls.ServerConfig) (string, func()) {
		b.Helper()
		ln, err := chrometls.Listen("tcp", "127.0.0.1:0", cfg)
		if err != nil {
			b.Fatalf("listen: %v", err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					if err := c.(*chrometls.Conn).Handshake(); err != nil {
						return
					}
					_, _ = c.Write([]byte("ok"))
				}(c)
			}
		}()
		return ln.Addr().String(), func() { _ = ln.Close() }
	}

	dialChrome := func(b *testing.B, addr string, cache chrometls.ClientSessionCache, parallel bool) {
		d := &chrometls.Dialer{
			Config: &chrometls.Config{
				ServerName:         "bench.local",
				RootCAs:            roots,
				NextProtos:         []string{"h2", "http/1.1"},
				ClientSessionCache: cache,
			},
		}
		if err := d.Init(); err != nil {
			b.Fatalf("dialer init: %v", err)
		}
		defer d.Close()

		doOnce := func() error {
			c, err := d.Dial("tcp", addr)
			if err != nil {
				return err
			}
			var buf [2]byte
			_, err = io.ReadFull(c, buf[:])
			_ = c.Close()
			return err
		}
		// Warmup (and populate session cache if enabled).
		if err := doOnce(); err != nil {
			b.Fatalf("warmup: %v", err)
		}

		b.ReportAllocs()
		b.ResetTimer()
		if parallel {
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if err := doOnce(); err != nil {
						b.Error(err)
						return
					}
				}
			})
		} else {
			for i := 0; i < b.N; i++ {
				if err := doOnce(); err != nil {
					b.Fatal(err)
				}
			}
		}
		b.StopTimer()
	}

	b.Run("static_parallel", func(b *testing.B) {
		addr, cleanup := startServer(b, &chrometls.ServerConfig{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2", "http/1.1"},
		})
		defer cleanup()
		dialChrome(b, addr, nil, true)
	})

	b.Run("get_config_fresh_parallel", func(b *testing.B) {
		addr, cleanup := startServer(b, &chrometls.ServerConfig{
			GetConfigForClient: func(hello *chrometls.ClientHelloInfo) (*chrometls.ServerConfig, error) {
				return &chrometls.ServerConfig{
					Certificates: []tls.Certificate{cert},
					NextProtos:   []string{"h2", "http/1.1"},
				}, nil
			},
		})
		defer cleanup()
		dialChrome(b, addr, nil, true)
	})

	b.Run("get_certificate_parallel", func(b *testing.B) {
		addr, cleanup := startServer(b, &chrometls.ServerConfig{
			NextProtos: []string{"h2", "http/1.1"},
			GetCertificate: func(hello *chrometls.ClientHelloInfo) (*tls.Certificate, error) {
				return &cert, nil
			},
		})
		defer cleanup()
		dialChrome(b, addr, nil, true)
	})

	b.Run("resumed_serial", func(b *testing.B) {
		addr, cleanup := startServer(b, &chrometls.ServerConfig{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2", "http/1.1"},
		})
		defer cleanup()
		dialChrome(b, addr, chrometls.NewLRUClientSessionCache(64), false)
	})

	b.Run("prefer_chacha20_fresh_parallel", func(b *testing.B) {
		addr, cleanup := startServer(b, &chrometls.ServerConfig{
			GetConfigForClient: func(hello *chrometls.ClientHelloInfo) (*chrometls.ServerConfig, error) {
				return &chrometls.ServerConfig{
					Certificates:   []tls.Certificate{cert},
					NextProtos:     []string{"h2", "http/1.1"},
					PreferChaCha20: true,
				}, nil
			},
		})
		defer cleanup()
		dialChrome(b, addr, nil, true)
	})
}

func BenchmarkServerEchoChromeClient(b *testing.B) {
	cert, roots := generateTestCert(b, "ecdsa", []string{"bench.local"}, nil)
	for _, size := range []int{4 * 1024, 64 * 1024, 512 * 1024} {
		b.Run(fmt.Sprintf("%dK", size/1024), func(b *testing.B) {
			ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
				Certificates: []tls.Certificate{cert},
			})
			if err != nil {
				b.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				buf := make([]byte, size)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						if _, werr := conn.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()

			d := &chrometls.Dialer{
				Config: &chrometls.Config{
					ServerName: "bench.local",
					RootCAs:    roots,
					NextProtos: []string{"http/1.1"},
				},
			}
			defer d.Close()
			client, err := d.Dial("tcp", ln.Addr().String())
			if err != nil {
				b.Fatalf("dial: %v", err)
			}
			defer client.Close()

			payload := make([]byte, size)
			recv := make([]byte, size)
			// Warmup
			if _, err := client.Write(payload[:16]); err != nil {
				b.Fatalf("warmup write: %v", err)
			}
			if _, err := io.ReadFull(client, recv[:16]); err != nil {
				b.Fatalf("warmup read: %v", err)
			}

			b.SetBytes(int64(2 * size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := client.Write(payload); err != nil {
					b.Fatalf("write: %v", err)
				}
				if _, err := io.ReadFull(client, recv); err != nil {
					b.Fatalf("read: %v", err)
				}
			}
			b.StopTimer()
			client.Close()
			<-done
		})
	}
}
