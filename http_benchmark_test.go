package chrometls_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/phuslu/chrometls"
)

func benchmarkHTTP1(
	b *testing.B,
	newDial func() func(context.Context, string, string) (net.Conn, error),
	workers int,
	responseSize int,
) {
	b.Helper()
	payload := make([]byte, responseSize)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(responseSize))
		_, _ = w.Write(payload)
	}))
	server.StartTLS()
	defer server.Close()

	dial := newDial()
	transport := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dial(ctx, network, addr)
		},
		MaxIdleConns:        workers,
		MaxIdleConnsPerHost: workers,
	}
	client := &http.Client{Transport: transport}
	defer client.CloseIdleConnections()
	url := server.URL + "/"

	b.SetBytes(int64(responseSize))
	b.ReportAllocs()
	b.ResetTimer()

	var next atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for next.Add(1) <= int64(b.N) {
				resp, err := client.Get(url)
				if err != nil {
					b.Error(err)
					return
				}
				if _, err := io.Copy(io.Discard, resp.Body); err != nil {
					resp.Body.Close()
					b.Error(err)
					return
				}
				if err := resp.Body.Close(); err != nil {
					b.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func BenchmarkHTTP1Responses(b *testing.B) {
	for _, responseSize := range []int{1 << 10, 1 << 20} {
		for _, workers := range []int{1, 4} {
			name := map[int]string{1 << 10: "1K", 1 << 20: "1M"}[responseSize]
			workersName := map[int]string{1: "1", 4: "4"}[workers]
			b.Run("chrometls/"+name+"/"+workersName, func(b *testing.B) {
				dialer := chrometls.Dialer{Config: &chrometls.Config{
					NextProtos:         []string{"http/1.1"},
					InsecureSkipVerify: true,
				}}
				defer dialer.Close()
				benchmarkHTTP1(b, func() func(context.Context, string, string) (net.Conn, error) {
					return dialer.DialContext
				}, workers, responseSize)
			})
			b.Run("crypto_tls/"+name+"/"+workersName, func(b *testing.B) {
				dialer := &tls.Dialer{
					NetDialer: &net.Dialer{},
					Config: &tls.Config{
						NextProtos:         []string{"http/1.1"},
						InsecureSkipVerify: true,
					},
				}
				benchmarkHTTP1(b, func() func(context.Context, string, string) (net.Conn, error) {
					return dialer.DialContext
				}, workers, responseSize)
			})
		}
	}
}
