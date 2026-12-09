package chrometls_test

import (
	"bytes"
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
	"github.com/phuslu/chrometls/http2"
)

type http2IOStats struct {
	reads      atomic.Int64
	readBytes  atomic.Int64
	writes     atomic.Int64
	writeBytes atomic.Int64
}

type http2CountingConn struct {
	net.Conn
	stats *http2IOStats
}

func (c *http2CountingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.stats.reads.Add(1)
	c.stats.readBytes.Add(int64(n))
	return n, err
}

func (c *http2CountingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.stats.writes.Add(1)
	c.stats.writeBytes.Add(int64(n))
	return n, err
}

func benchmarkHTTP2(
	b *testing.B,
	stats *http2IOStats,
	newDial func() func(context.Context, string, string) (net.Conn, error),
	threshold int32,
	workers int,
	responseSize int,
) {
	b.Helper()
	payload := make([]byte, responseSize)
	server := httptest.NewTestServer(b, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(responseSize))
		_, _ = w.Write(payload)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()

	dial := newDial()
	transport := &http2.Transport{
		DisableChromeFingerprint: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			conn, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &http2CountingConn{Conn: conn, stats: stats}, nil
		},
		WindowUpdateThreshold: threshold,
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
		wg.Go(func() {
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
		})
	}
	wg.Wait()
	b.StopTimer()

	b.ReportMetric(float64(stats.reads.Load())/float64(b.N), "reads/op")
	b.ReportMetric(float64(stats.readBytes.Load())/float64(stats.reads.Load()), "read-B/call")
	b.ReportMetric(float64(stats.writes.Load())/float64(b.N), "writes/op")
	b.ReportMetric(float64(stats.writeBytes.Load())/float64(stats.writes.Load()), "write-B/call")
}

func TestHTTP2WindowUpdateThreshold(t *testing.T) {
	payload := make([]byte, 4<<20)
	for i := range payload {
		payload[i] = byte(i)
	}
	server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "4194304")
		_, _ = w.Write(payload)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()

	dialer := chrometls.Dialer{Config: &chrometls.Config{
		NextProtos:         []string{"h2"},
		InsecureSkipVerify: true,
	}}
	defer dialer.Close()
	transport := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		WindowUpdateThreshold:         64 << 10,
		MaxReceiveBufferPerStream:     64 << 10,
		MaxReceiveBufferPerConnection: 256 << 10,
	}
	client := &http.Client{Transport: transport}
	defer client.CloseIdleConnections()

	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("response length = %d, want %d", len(got), len(payload))
	}
}

func BenchmarkHTTP2WindowUpdate(b *testing.B) {
	for _, threshold := range []int32{
		0,
		16 << 10,
		32 << 10,
		64 << 10,
		128 << 10,
		256 << 10,
		512 << 10,
		1024 << 10,
	} {
		for _, workers := range []int{1, 4} {
			name := "4K"
			if threshold != 0 {
				name = map[int32]string{
					16 << 10:   "16K",
					32 << 10:   "32K",
					64 << 10:   "64K",
					128 << 10:  "128K",
					256 << 10:  "256K",
					512 << 10:  "512K",
					1024 << 10: "1M",
				}[threshold]
			}
			b.Run("chrometls/"+name+"/"+map[int]string{1: "1", 4: "4"}[workers], func(b *testing.B) {
				stats := new(http2IOStats)
				dialer := chrometls.Dialer{Config: &chrometls.Config{
					NextProtos:         []string{"h2"},
					InsecureSkipVerify: true,
				}}
				defer dialer.Close()
				benchmarkHTTP2(b, stats, func() func(context.Context, string, string) (net.Conn, error) {
					return func(ctx context.Context, network, addr string) (net.Conn, error) {
						return dialer.DialContext(ctx, network, addr)
					}
				}, threshold, workers, 1<<20)
			})
			b.Run("crypto_tls/"+name+"/"+map[int]string{1: "1", 4: "4"}[workers], func(b *testing.B) {
				stats := new(http2IOStats)
				benchmarkHTTP2(b, stats, func() func(context.Context, string, string) (net.Conn, error) {
					return func(ctx context.Context, network, addr string) (net.Conn, error) {
						return (&tls.Dialer{
							NetDialer: &net.Dialer{},
							Config: &tls.Config{
								NextProtos:         []string{"h2"},
								InsecureSkipVerify: true,
							},
						}).DialContext(ctx, network, addr)
					}
				}, threshold, workers, 1<<20)
			})
		}
	}
}

func BenchmarkHTTP2Responses(b *testing.B) {
	const threshold = 256 << 10
	for _, responseSize := range []int{1 << 10, 1 << 20} {
		for _, workers := range []int{1, 4} {
			name := map[int]string{1 << 10: "1K", 1 << 20: "1M"}[responseSize]
			workersName := map[int]string{1: "1", 4: "4"}[workers]
			b.Run("chrometls/"+name+"/"+workersName, func(b *testing.B) {
				stats := new(http2IOStats)
				dialer := chrometls.Dialer{Config: &chrometls.Config{
					NextProtos:         []string{"h2"},
					InsecureSkipVerify: true,
				}}
				defer dialer.Close()
				benchmarkHTTP2(b, stats, func() func(context.Context, string, string) (net.Conn, error) {
					return func(ctx context.Context, network, addr string) (net.Conn, error) {
						return dialer.DialContext(ctx, network, addr)
					}
				}, threshold, workers, responseSize)
			})
			b.Run("crypto_tls/"+name+"/"+workersName, func(b *testing.B) {
				stats := new(http2IOStats)
				benchmarkHTTP2(b, stats, func() func(context.Context, string, string) (net.Conn, error) {
					return func(ctx context.Context, network, addr string) (net.Conn, error) {
						return (&tls.Dialer{
							NetDialer: &net.Dialer{},
							Config: &tls.Config{
								NextProtos:         []string{"h2"},
								InsecureSkipVerify: true,
							},
						}).DialContext(ctx, network, addr)
					}
				}, threshold, workers, responseSize)
			})
		}
	}
}

func startChromeTLSHTTP2Server(b *testing.B, handler http.Handler) (string, func()) {
	b.Helper()
	// Reuse httptest's self-signed TLS certificate so the benchmark needs no
	// extra key-generation boilerplate.
	tmp := httptest.NewUnstartedServer(http.NotFoundHandler())
	tmp.StartTLS()
	cert := tmp.TLS.Certificates[0]
	tmp.Close()

	ln, err := chrometls.Listen("tcp", "127.0.0.1:0", &chrometls.ServerConfig{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	})
	if err != nil {
		b.Fatal(err)
	}
	h2s := &http2.Server{}
	var (
		mu    sync.Mutex
		conns = make(map[net.Conn]struct{})
		wg    sync.WaitGroup
	)
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
			wg.Go(func() {
				defer func() {
					mu.Lock()
					delete(conns, c)
					mu.Unlock()
					_ = c.Close()
				}()
				if hc, ok := c.(interface{ Handshake() error }); ok {
					if err := hc.Handshake(); err != nil {
						return
					}
				}
				h2s.ServeConn(c, &http2.ServeConnOpts{Handler: handler})
			})
		}
	})
	return "https://" + ln.Addr().String(), func() {
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}
}

func BenchmarkHTTP2FullStack(b *testing.B) {
	for _, responseSize := range []int{1 << 10, 1 << 20} {
		for _, workers := range []int{1, 4} {
			name := map[int]string{1 << 10: "1K", 1 << 20: "1M"}[responseSize]
			workersName := map[int]string{1: "1", 4: "4"}[workers]
			b.Run("chrome_fp/"+name+"/"+workersName, func(b *testing.B) {
				payload := make([]byte, responseSize)
				baseURL, cleanup := startChromeTLSHTTP2Server(b, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Length", strconv.Itoa(responseSize))
					_, _ = w.Write(payload)
				}))
				defer cleanup()

				dialer := chrometls.Dialer{Config: &chrometls.Config{
					NextProtos:         []string{"h2"},
					InsecureSkipVerify: true,
				}}
				defer dialer.Close()
				transport := &http2.Transport{
					DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
						return dialer.DialContext(ctx, network, addr)
					},
				}
				client := &http.Client{Transport: transport}
				defer client.CloseIdleConnections()
				url := baseURL + "/"

				b.SetBytes(int64(responseSize))
				b.ReportAllocs()
				b.ResetTimer()
				var next atomic.Int64
				var wg sync.WaitGroup
				for range workers {
					wg.Go(func() {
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
					})
				}
				wg.Wait()
				b.StopTimer()
			})
		}
	}
}

func BenchmarkHTTP2Uploads(b *testing.B) {
	const uploadSize = 1 << 20
	payload := make([]byte, uploadSize)
	for _, workers := range []int{1, 4} {
		workersName := map[int]string{1: "1", 4: "4"}[workers]
		b.Run("chrometls/1M/"+workersName, func(b *testing.B) {
			baseURL, cleanup := startChromeTLSHTTP2Server(b, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusOK)
			}))
			defer cleanup()

			dialer := chrometls.Dialer{Config: &chrometls.Config{
				NextProtos:         []string{"h2"},
				InsecureSkipVerify: true,
			}}
			defer dialer.Close()
			transport := &http2.Transport{
				DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
					return dialer.DialContext(ctx, network, addr)
				},
			}
			client := &http.Client{Transport: transport}
			defer client.CloseIdleConnections()
			url := baseURL + "/"

			b.SetBytes(int64(uploadSize))
			b.ReportAllocs()
			b.ResetTimer()
			var next atomic.Int64
			var wg sync.WaitGroup
			for range workers {
				wg.Go(func() {
					var rd bytes.Reader
					for next.Add(1) <= int64(b.N) {
						rd.Reset(payload)
						req, err := http.NewRequest(http.MethodPost, url, &rd)
						if err != nil {
							b.Error(err)
							return
						}
						req.ContentLength = uploadSize
						resp, err := client.Do(req)
						if err != nil {
							b.Error(err)
							return
						}
						_, _ = io.Copy(io.Discard, resp.Body)
						_ = resp.Body.Close()
					}
				})
			}
			wg.Wait()
			b.StopTimer()
		})
	}
}
