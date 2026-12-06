package chrometls

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"sync"
	"testing"

	"github.com/phuslu/chrometls/http2"
	"github.com/phuslu/chrometls/http2/hpack"
)

type tlsRecordMetric struct {
	typ    byte
	length int
}

type recordCaptureConn struct {
	net.Conn
	mu      sync.Mutex
	enabled bool
	write   []byte
	read    []byte
	records []tlsRecordMetric
	reads   []tlsRecordMetric
}

func (c *recordCaptureConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if c.enabled && n > 0 {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.write, c.records = appendTLSRecords(c.write, c.records, p[:n])
	}
	return n, err
}

func (c *recordCaptureConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.enabled && n > 0 {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.read, c.reads = appendTLSRecords(c.read, c.reads, p[:n])
	}
	return n, err
}

func appendTLSRecords(wire []byte, records []tlsRecordMetric, p []byte) ([]byte, []tlsRecordMetric) {
	wire = append(wire, p...)
	for len(wire) >= 5 {
		length := int(wire[3])<<8 | int(wire[4])
		if len(wire) < 5+length {
			break
		}
		records = append(records, tlsRecordMetric{
			typ:    wire[0],
			length: length + 5,
		})
		wire = wire[5+length:]
	}
	return wire, records
}

func (c *recordCaptureConn) snapshotWrites() []tlsRecordMetric {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.records)
}

func (c *recordCaptureConn) snapshotReads() []tlsRecordMetric {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.reads)
}

func TestClientOnlyTLSPaddingExperiment(t *testing.T) {
	const bodySize = 1024
	const runs = 20
	splitPolicy := &http2.DataPaddingPolicy{
		FirstFrames:    8,
		MinChunkSize:   100,
		MaxChunkSize:   200,
		MaxPaddingSize: 0,
	}
	paddedPolicy := &http2.DataPaddingPolicy{
		FirstFrames:    8,
		MinChunkSize:   100,
		MaxChunkSize:   200,
		MaxPaddingSize: 255,
	}
	browserLikePolicy := &http2.DataPaddingPolicy{
		FirstFrames:    8,
		MinChunkSize:   512,
		MaxChunkSize:   1200,
		MaxPaddingSize: 255,
	}

	var baseline, split, padded, browserLike []tlsRecordMetric
	for range runs {
		baseline = append(baseline, runTLSPaddingExperiment(t, bodySize, nil)...)
		split = append(split, runTLSPaddingExperiment(t, bodySize, splitPolicy)...)
		padded = append(padded, runTLSPaddingExperiment(t, bodySize, paddedPolicy)...)
		browserLike = append(browserLike, runTLSPaddingExperiment(t, bodySize, browserLikePolicy)...)
	}

	t.Logf("baseline records/run=%.1f wire-bytes/run=%.1f unique=%d sample=%v",
		float64(len(baseline))/runs, float64(totalTLSRecordBytes(baseline))/runs,
		uniqueTLSRecordLengths(baseline), tlsRecordLengths(baseline[:4]))
	t.Logf("split records/run=%.1f wire-bytes/run=%.1f unique=%d sample=%v",
		float64(len(split))/runs, float64(totalTLSRecordBytes(split))/runs,
		uniqueTLSRecordLengths(split), tlsRecordLengths(split[:10]))
	t.Logf("padded records/run=%.1f wire-bytes/run=%.1f unique=%d sample=%v",
		float64(len(padded))/runs, float64(totalTLSRecordBytes(padded))/runs,
		uniqueTLSRecordLengths(padded), tlsRecordLengths(padded[:10]))
	t.Logf("browser-like records/run=%.1f wire-bytes/run=%.1f unique=%d sample=%v",
		float64(len(browserLike))/runs, float64(totalTLSRecordBytes(browserLike))/runs,
		uniqueTLSRecordLengths(browserLike), tlsRecordLengths(browserLike[:min(8, len(browserLike))]))

	if len(split) <= len(baseline) {
		t.Fatalf("split generated %d TLS records, want more than %d", len(split), len(baseline))
	}
	if uniqueTLSRecordLengths(split) <= 1 {
		t.Fatal("split did not vary outer TLS record lengths")
	}
	if uniqueTLSRecordLengths(padded) <= uniqueTLSRecordLengths(split) {
		t.Fatalf("padding did not add outer TLS record diversity: split=%d padded=%d",
			uniqueTLSRecordLengths(split), uniqueTLSRecordLengths(padded))
	}
}

func runTLSPaddingExperiment(t *testing.T, bodySize int, policy *http2.DataPaddingPolicy) []tlsRecordMetric {
	t.Helper()

	pki := newTestPKI(t, "proxy.example")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serverErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(conn, preface); err != nil {
			serverErr <- err
			return
		}
		fr := http2.NewFramer(conn, conn)
		if _, err := fr.ReadFrame(); err != nil {
			serverErr <- err
			return
		}
		if err := fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 20}); err != nil {
			serverErr <- err
			return
		}
		var streamID uint32
		for {
			frame, err := fr.ReadFrame()
			if err != nil {
				serverErr <- err
				return
			}
			switch frame := frame.(type) {
			case *http2.HeadersFrame:
				streamID = frame.StreamID
			case *http2.DataFrame:
				if frame.StreamID == streamID && frame.StreamEnded() {
					var hbuf bytes.Buffer
					enc := hpack.NewEncoder(&hbuf)
					if err := enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"}); err != nil {
						serverErr <- err
						return
					}
					if err := fr.WriteHeaders(http2.HeadersFrameParam{
						StreamID:      streamID,
						BlockFragment: hbuf.Bytes(),
						EndStream:     true,
						EndHeaders:    true,
					}); err != nil {
						serverErr <- err
						return
					}
					serverErr <- nil
					return
				}
			}
		}
	}()

	var capture *recordCaptureConn
	dialer := &Dialer{Config: &Config{
		ServerName: "proxy.example",
		RootCAs:    pki.caPool,
		NextProtos: []string{"h2"},
	}}
	defer dialer.Close()
	tr := &http2.Transport{
		ExperimentalDataPadding: policy,
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			raw, err := (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
			if err != nil {
				return nil, err
			}
			capture = &recordCaptureConn{Conn: raw}
			conn, err := dialer.Client(capture, nil)
			if err != nil {
				_ = raw.Close()
				return nil, err
			}
			if err := conn.HandshakeContext(ctx); err != nil {
				_ = conn.Close()
				return nil, err
			}
			capture.enabled = true
			return conn, nil
		},
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodConnect, "https://example.com:443", bytes.NewReader(bytes.Repeat([]byte{0x16}, bodySize)))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	tr.CloseIdleConnections()
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	if capture == nil {
		t.Fatal("TLS capture was not initialized")
	}
	return capture.snapshotWrites()
}

func TestRealH2GetPostShape(t *testing.T) {
	if os.Getenv("CHROMETLS_REAL_H2_EXPERIMENT") == "" {
		t.Skip("set CHROMETLS_REAL_H2_EXPERIMENT=1 to run public-network experiment")
	}
	for _, tc := range []struct {
		name   string
		url    string
		method string
		body   []byte
	}{
		{name: "GET trace", url: "https://www.cloudflare.com/cdn-cgi/trace", method: http.MethodGet},
		{name: "GET google", url: "https://www.google.com/", method: http.MethodGet},
		{
			name:   "POST httpbin",
			url:    "https://httpbin.org/post",
			method: http.MethodPost,
			body:   bytes.Repeat([]byte("p"), 1024),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writes, reads := runRealH2Shape(t, tc.method, tc.url, tc.body)
			t.Logf("write records=%d unique=%d lengths=%v", len(writes), uniqueTLSRecordLengths(writes), tlsRecordLengths(writes))
			t.Logf("read  records=%d unique=%d lengths=%v", len(reads), uniqueTLSRecordLengths(reads), tlsRecordLengths(reads[:min(20, len(reads))]))
		})
	}
}

func runRealH2Shape(t *testing.T, method, target string, body []byte) ([]tlsRecordMetric, []tlsRecordMetric) {
	t.Helper()
	dialer := &Dialer{}
	defer dialer.Close()
	var capture *recordCaptureConn
	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			raw, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				_ = raw.Close()
				return nil, err
			}
			capture = &recordCaptureConn{Conn: raw}
			conn, err := dialer.Client(capture, &Config{ServerName: host})
			if err != nil {
				_ = raw.Close()
				return nil, err
			}
			if err := conn.HandshakeContext(ctx); err != nil {
				_ = conn.Close()
				return nil, err
			}
			capture.enabled = true
			return conn, nil
		},
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(t.Context(), method, target, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_, readErr := io.Copy(io.Discard, resp.Body)
	closeErr := resp.Body.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	if capture == nil {
		t.Fatal("TLS capture was not initialized")
	}
	return capture.snapshotWrites(), capture.snapshotReads()
}

func tlsRecordLengths(records []tlsRecordMetric) []int {
	lengths := make([]int, len(records))
	for i, record := range records {
		lengths[i] = record.length
	}
	return lengths
}

func uniqueTLSRecordLengths(records []tlsRecordMetric) int {
	unique := make(map[int]struct{}, len(records))
	for _, record := range records {
		unique[record.length] = struct{}{}
	}
	return len(unique)
}

func totalTLSRecordBytes(records []tlsRecordMetric) int {
	total := 0
	for _, record := range records {
		total += record.length
	}
	return total
}

func (r tlsRecordMetric) String() string {
	return fmt.Sprintf("%d:%d", r.typ, r.length)
}
