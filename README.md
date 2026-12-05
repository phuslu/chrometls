# chrometls

`chrometls` provides Chrome-compatible TLS handshakes for Go while keeping the
application data plane under your control.

It exposes a `net.Dialer` / `crypto/tls` style API:

- `chrometls.Dial` and `chrometls.DialWithDialer`
- `chrometls.Dialer` with `Dial`, `DialContext`, `Client`, and `Close`
- Standard Go `net.Conn`, `net/http`, and HTTP/2 integration
- No CGO required

The native TLS library is embedded in the Go module and loaded automatically.
Supported platforms are:

- Linux amd64 / arm64 / arm (GOARM=7)
- macOS amd64 / arm64
- Windows amd64 / arm64

For Linux ARM builds, set `GOOS=linux GOARCH=arm GOARM=7`.

## Install

```sh
go get github.com/phuslu/chrometls
```

## Quick Start

```go
package main

import (
	"fmt"
	"io"
	"log"

	"github.com/phuslu/chrometls"
)

func main() {
	conn, err := chrometls.Dial("tcp", "example.com:443", &chrometls.Config{
		NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	_, _ = conn.Write([]byte(
		"GET / HTTP/1.1\r\n" +
			"Host: example.com\r\n" +
			"Connection: close\r\n\r\n",
	))

	body, err := io.ReadAll(conn)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(body))
}
```

## Using Dialer

`Dialer` is constructed directly as a struct value. It can be reused for
multiple connections.

```go
dialer := chrometls.Dialer{
	NetDialer: &net.Dialer{
		Timeout: 10 * time.Second,
	},
	Config: &chrometls.Config{
		ServerName:         "example.com",
		NextProtos:         []string{"http/1.1"},
		ClientSessionCache: chrometls.NewLRUClientSessionCache(64),
	},
}
defer dialer.Close()

conn, err := dialer.DialContext(ctx, "tcp", "example.com:443")
```

Call `Close` when the dialer is no longer needed. Existing connections remain
valid after the dialer is closed.

## Standard net/http

For HTTP/1.1, use `DialContext` as `http.Transport.DialTLSContext`:

```go
dialer := chrometls.Dialer{
	Config: &chrometls.Config{
		NextProtos: []string{"http/1.1"},
	},
}
defer dialer.Close()

client := &http.Client{
	Transport: &http.Transport{
		DialTLSContext: dialer.DialContext,
	},
}

resp, err := client.Get("https://example.com/")
```

Go's standard HTTP transport only auto-enables HTTP/2 for `*crypto/tls.Conn`.
Set `NextProtos` to HTTP/1.1 when using the standard transport with
`chrometls`.

## HTTP/2

Use `github.com/phuslu/chrometls/http2.Transport` for HTTP/2:

```go
import (
	"context"
	"crypto/tls"
	"net"
	"net/http"

	"github.com/phuslu/chrometls"
	"github.com/phuslu/chrometls/http2"
)

dialer := chrometls.Dialer{
	Config: &chrometls.Config{
		NextProtos: []string{"h2"},
	},
}
defer dialer.Close()

client := &http.Client{
	Transport: &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
	},
}

resp, err := client.Get("https://www.google.com/")
```

HTTP/2 framing is handled by the repository's fork of Go's HTTP/2 implementation.

The repository includes an experimental fork of `golang.org/x/net/http2` under
`github.com/phuslu/chrometls/http2`. It supports batching flow-control updates
to reduce tiny TLS writes:

```go
transport := &http2.Transport{
	DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
		return dialer.DialContext(ctx, network, addr)
	},
	WindowUpdateThreshold: 256 << 10,
}
```

See [http2/README.md](http2/README.md) for the provenance, benchmark results,
and current Chrome HTTP/2 fingerprint gaps.

## Performance

The following results represent a representative loopback benchmark and are
intended as a regression reference, not a universal throughput guarantee.
Measurements used
Go 1.27.4 on Linux/arm64 with four CPUs, TLS 1.3 with ECDSA P-256
certificates, persistent connections, and the same Go `net/http` server for
both clients. H1 uses persistent HTTP/1.1 connections; the H2 rows predate the
vendored HTTP/2 fork and use upstream `golang.org/x/net/http2.Transport` for
both clients. Values are medians from three two-second benchmark runs. See
[`BenchmarkHTTP2WindowUpdate`](http2_benchmark_test.go) for fork-specific
flow-control batching results.

| Protocol | Response | Concurrency | chrometls | crypto/tls | Relative |
|---|---:|---:|---:|---:|---:|
| HTTP/1.1 | 1 KiB | 1 | 12.55 MB/s | 14.10 MB/s | 89% |
| HTTP/1.1 | 1 KiB | 4 | 41.1 MB/s | 47.2 MB/s | 87% |
| HTTP/1.1 | 1 MiB | 1 | 980 MB/s | 1009 MB/s | 97% |
| HTTP/1.1 | 1 MiB | 4 | 2428 MB/s | 2650 MB/s | 92% |
| HTTP/2 | 1 KiB | 1 | 7.34 MB/s | 8.33 MB/s | 88% |
| HTTP/2 | 1 KiB | 4 | 19.4 MB/s | 21.6 MB/s | 90% |
| HTTP/2 | 1 MiB | 1 | 503 MB/s | 552 MB/s | 91% |
| HTTP/2 | 1 MiB | 4 | 586 MB/s | 763 MB/s | 77% |

Go allocation rates are effectively equal for the larger transfers. For the
H2 1 MiB case, chrometls reports approximately 15.1 KiB and 337 allocations per
operation, compared with 14.9 KiB and 337 allocations for `crypto/tls`.

The raw TLS full-duplex benchmark, with 512 KiB sent in each direction on one
connection, reaches approximately 1225 MB/s with chrometls and 1319 MB/s with
`crypto/tls` (93%). The remaining H2 gap primarily reflects multiplexed streams
sharing one TLS connection and the serialization required by one BoringSSL
connection object.

## Wrapping an Existing Connection

`Dialer.Client` wraps an existing `net.Conn`, which is useful with SOCKS5, HTTP
proxies, or custom transports.

```go
dialer := chrometls.Dialer{
	Config: &chrometls.Config{
		ServerName: "example.com",
	},
}
defer dialer.Close()

tlsConn, err := dialer.Client(rawConn, nil)
if err != nil {
	return err
}
if err := tlsConn.HandshakeContext(ctx); err != nil {
	return err
}
```

## Configuration

Common `Config` fields:

- `ServerName` sets SNI and certificate hostname verification.
- `NextProtos` configures ALPN.
- `RootCAs` overrides the system root certificate pool.
- `InsecureSkipVerify` disables certificate verification and should be used
  only for controlled testing.
- `VerifyPeerCertificate` adds custom certificate verification.
- `ClientSessionCache` enables TLS session resumption.

Chrome-specific options include post-quantum key exchange, ALPS, ECH GREASE,
extension permutation, trust anchor IDs, and TLS 1.3-only mode.

## Native Library

The matching native library is selected automatically for the current OS and
architecture. On Linux it is loaded from a sealed `memfd` through
`/proc/self/fd`, avoiding an executable file in the cache or `tmpfs`. If
`memfd` loading is unavailable, it falls back to a file in the user's cache
directory that is verified by SHA-256.

The Go loader and platform-specific embedding files are kept as flat `bssl_*`
files in the repository root. Their package-level symbols are unexported so the
`chrometls` implementation can use them directly without adding public API.
Embedded native artifacts use the canonical
`chrometls-<os>-<arch>.<ext>` filename.

The native libraries are built with Zig from the `native` directory. Build the
host library:

```sh
cd native
zig build
```

Build every bundled cross-compilation target:

```sh
zig build all
```

All artifacts are written flat into `native/zig-out/lib/` using the
platform-qualified name `chrometls-<os>-<arch>.<ext>`. A single target can also
be built with its named step, for example `zig build linux_arm64`.

Builds default to speed-optimized, stripped libraries. Use
`-Doptimize=ReleaseSmall` when minimum artifact size is more important than
throughput, or `-Doptimize=debug -Dstrip=false` when debug symbols are required.

To rebuild all bundled native libraries and flatten them into the repository
root as `chrometls-<os>-<arch>.<ext>`:

```sh
zig build embed
```

For custom deployments, override the library with `Config.LibraryPath` or
`CHROMETLS_LIB_PATH`. `CHROMETLS_CACHE_DIR` changes the fallback cache
location.

## License

MIT License. See [LICENSE](LICENSE).
