package chrometls_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phuslu/chrometls"
	"github.com/phuslu/chrometls/http2"
)

func TestHTTP2ConnectFullDuplex(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.ProtoMajor != 2 {
			http.Error(w, "expected HTTP/2 CONNECT", http.StatusBadRequest)
			return
		}
		if !strings.Contains(r.UserAgent(), "Chrome/154.0.0.0") {
			http.Error(w, "expected Chrome CONNECT user agent", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		_, _ = io.Copy(w, r.Body)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	dialer := chrometls.Dialer{Config: &chrometls.Config{
		NextProtos:         []string{"h2"},
		InsecureSkipVerify: true,
	}}
	defer dialer.Close()
	transport := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		ResponseHeaderTimeout: 5 * time.Second,
	}
	client := &http.Client{Transport: transport}
	defer client.CloseIdleConnections()

	payload := bytes.Repeat([]byte("full-duplex-connect\n"), 1<<15)
	bodyReader, bodyWriter := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, server.URL, bodyReader)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1

	var writeErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, writeErr = bodyWriter.Write(payload)
		_ = bodyWriter.CloseWithError(writeErr)
	}()

	resp, err := client.Do(req)
	if err != nil {
		_ = bodyWriter.CloseWithError(err)
		wg.Wait()
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %s, want 200 OK", resp.Status)
	}
	if resp.TLS == nil {
		t.Fatal("CONNECT response TLS state is nil")
	}
	if got, want := resp.TLS.NegotiatedProtocol, "h2"; got != want {
		t.Fatalf("CONNECT negotiated protocol = %q, want %q", got, want)
	}

	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if writeErr != nil {
		t.Fatalf("request body write failed: %v", writeErr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("CONNECT echo length = %d, want %d", len(got), len(payload))
	}
}
