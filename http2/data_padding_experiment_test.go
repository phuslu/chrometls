package http2

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/phuslu/chrometls/http2/hpack"
)

type observedDataFrame struct {
	frameLength int
	dataLength  int
}

func TestExperimentalConnectDataPadding(t *testing.T) {
	const bodySize = 1024
	const runs = 20

	baseline := runConnectDataFrames(t, bodySize, nil)
	split := runConnectDataFrames(t, bodySize, &DataPaddingPolicy{
		FirstFrames:    8,
		MinChunkSize:   100,
		MaxChunkSize:   200,
		MaxPaddingSize: 0,
	})
	padded := runConnectDataFrames(t, bodySize, &DataPaddingPolicy{
		FirstFrames:    8,
		MinChunkSize:   100,
		MaxChunkSize:   200,
		MaxPaddingSize: 255,
	})
	browserLike := runConnectDataFrames(t, bodySize, &DataPaddingPolicy{
		FirstFrames:    8,
		MinChunkSize:   512,
		MaxChunkSize:   1200,
		MaxPaddingSize: 255,
	})

	for i := 1; i < runs; i++ {
		baseline = append(baseline, runConnectDataFrames(t, bodySize, nil)...)
		split = append(split, runConnectDataFrames(t, bodySize, &DataPaddingPolicy{
			FirstFrames:    8,
			MinChunkSize:   100,
			MaxChunkSize:   200,
			MaxPaddingSize: 0,
		})...)
		padded = append(padded, runConnectDataFrames(t, bodySize, &DataPaddingPolicy{
			FirstFrames:    8,
			MinChunkSize:   100,
			MaxChunkSize:   200,
			MaxPaddingSize: 255,
		})...)
		browserLike = append(browserLike, runConnectDataFrames(t, bodySize, &DataPaddingPolicy{
			FirstFrames:    8,
			MinChunkSize:   512,
			MaxChunkSize:   1200,
			MaxPaddingSize: 255,
		})...)
	}

	t.Logf("baseline frames/run=%.2f wire-bytes/run=%.1f sizes=%v",
		float64(len(baseline))/runs, float64(totalFrameBytes(baseline))/runs, dataFrameSizes(baseline[:min(5, len(baseline))]))
	t.Logf("split frames/run=%.2f wire-bytes/run=%.1f unique_sizes=%d min=%d max=%d",
		float64(len(split))/runs, float64(totalFrameBytes(split))/runs,
		uniqueFrameSizes(split), minObservedFrameSize(split), maxObservedFrameSize(split))
	t.Logf("padded frames/run=%.2f wire-bytes/run=%.1f unique_sizes=%d min=%d max=%d",
		float64(len(padded))/runs, float64(totalFrameBytes(padded))/runs,
		uniqueFrameSizes(padded), minObservedFrameSize(padded), maxObservedFrameSize(padded))
	t.Logf("browser-like frames/run=%.2f wire-bytes/run=%.1f unique_sizes=%d min=%d max=%d",
		float64(len(browserLike))/runs, float64(totalFrameBytes(browserLike))/runs,
		uniqueFrameSizes(browserLike), minObservedFrameSize(browserLike), maxObservedFrameSize(browserLike))

	if got, want := len(baseline), runs; got != want {
		t.Fatalf("baseline DATA frames = %d, want %d", got, want)
	}
	if uniqueFrameSizes(baseline) != 1 {
		t.Fatalf("baseline sizes = %v, want one deterministic size", dataFrameSizes(baseline))
	}
	if len(split) <= len(baseline) {
		t.Fatalf("split produced %d frames, want more than baseline %d", len(split), len(baseline))
	}
	if uniqueFrameSizes(split) <= 1 {
		t.Fatal("fragmentation did not vary DATA frame wire sizes")
	}
	if uniqueFrameSizes(padded) <= uniqueFrameSizes(split) {
		t.Fatalf("padding did not add wire-size diversity: split=%d padded=%d", uniqueFrameSizes(split), uniqueFrameSizes(padded))
	}
}

func runConnectDataFrames(t *testing.T, bodySize int, policy *DataPaddingPolicy) []observedDataFrame {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	frames := make(chan []observedDataFrame, 1)
	serverErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		preface := make([]byte, len(ClientPreface))
		if _, err := io.ReadFull(conn, preface); err != nil {
			serverErr <- err
			return
		}
		fr := NewFramer(conn, conn)
		if _, err := fr.ReadFrame(); err != nil {
			serverErr <- err
			return
		}
		if err := fr.WriteSettings(Setting{ID: SettingInitialWindowSize, Val: 1 << 20}); err != nil {
			serverErr <- err
			return
		}

		var streamID uint32
		var observed []observedDataFrame
		for {
			frame, err := fr.ReadFrame()
			if err != nil {
				serverErr <- err
				return
			}
			switch frame := frame.(type) {
			case *HeadersFrame:
				streamID = frame.StreamID
			case *DataFrame:
				if frame.StreamID != streamID {
					continue
				}
				observed = append(observed, observedDataFrame{
					frameLength: int(frame.Header().Length),
					dataLength:  len(frame.Data()),
				})
				if frame.StreamEnded() {
					var hbuf bytes.Buffer
					enc := hpack.NewEncoder(&hbuf)
					if err := enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"}); err != nil {
						serverErr <- err
						return
					}
					if err := fr.WriteHeaders(HeadersFrameParam{
						StreamID:      streamID,
						BlockFragment: hbuf.Bytes(),
						EndStream:     true,
						EndHeaders:    true,
					}); err != nil {
						serverErr <- err
						return
					}
					frames <- observed
					serverErr <- nil
					return
				}
			}
		}
	}()

	tr := &Transport{
		ExperimentalDataPadding: policy,
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", ln.Addr().String())
		},
	}
	body := bytes.Repeat([]byte{0x16}, bodySize)
	req, err := http.NewRequest(http.MethodConnect, "https://example.com:443", bytes.NewReader(body))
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
	observed := <-frames
	var dataBytes int
	for _, frame := range observed {
		dataBytes += frame.dataLength
	}
	if dataBytes != bodySize {
		t.Fatalf("server observed %d body bytes, want %d", dataBytes, bodySize)
	}
	return observed
}

func dataFrameSizes(frames []observedDataFrame) []int {
	sizes := make([]int, len(frames))
	for i, frame := range frames {
		sizes[i] = frame.frameLength
	}
	return sizes
}

func uniqueFrameSizes(frames []observedDataFrame) int {
	unique := make(map[int]struct{}, len(frames))
	for _, frame := range frames {
		unique[frame.frameLength] = struct{}{}
	}
	return len(unique)
}

func totalFrameBytes(frames []observedDataFrame) int {
	total := 0
	for _, frame := range frames {
		total += frame.frameLength + frameHeaderLen
	}
	return total
}

func minObservedFrameSize(frames []observedDataFrame) int {
	if len(frames) == 0 {
		return 0
	}
	result := frames[0].frameLength
	for _, frame := range frames[1:] {
		result = min(result, frame.frameLength)
	}
	return result
}

func maxObservedFrameSize(frames []observedDataFrame) int {
	if len(frames) == 0 {
		return 0
	}
	result := frames[0].frameLength
	for _, frame := range frames[1:] {
		result = max(result, frame.frameLength)
	}
	return result
}

func (f observedDataFrame) String() string {
	return fmt.Sprintf("%d/%d", f.frameLength, f.dataLength)
}
