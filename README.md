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
GOARM=5 and GOARM=6 builds compile, but do not embed the ARMv7 native library;
`Init` and `Dial` return a load error unless a compatible library is supplied
explicitly.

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
		Control: chrometls.TCPDialerControl,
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

`TCPDialerControl` applies the local platform TCP fingerprint and can also
be used directly with a plain `net.Dialer`.

Call `Close` when the dialer is no longer needed. Existing connections remain
valid after the dialer is closed.

## TCP fingerprints

Chrome inherits the host TCP/IP stack's TTL, MSS, receive window scaling, and
TCP option ordering. `Dialer` applies representative Chrome-on-Linux,
Chrome-on-Windows, or Chrome-on-macOS socket settings before connecting. The
platform is selected at build time, so the TCP fingerprint always comes from
the matching local network stack.

TCP fingerprinting is enabled by default. It can be disabled when diagnosing
socket behaviour:

```go
config := &chrometls.Config{
	DisableTCPFingerprint: true,
}
```

An existing `net.Dialer.Control` or `ControlContext` is preserved and runs
after the built-in TCP fingerprint control.

The controls are intentionally best-effort: per-option `setsockopt` failures
(for example on MPTCP sockets, restricted sandboxes, or lower kernel buffer
limits) are ignored so dialing continues with host defaults.

- Linux sets TTL/hop limit, `TCP_MAXSEG`, and `TCP_WINDOW_CLAMP` (`65535 << 7`).
  Linux derives the advertised window scale from `ilog2(space) - 15`, so
  `TCP_WINDOW_CLAMP` selects the requested scale only when
  `max(tcp_rmem[2], rmem_max)` is at least `1 << (15 + WindowScale)` (4 MiB for
  the default scale of 7); otherwise the kernel selects a smaller scale.
- macOS sets TTL/hop limit and approximates window scaling through `SO_RCVBUF`
  (`65535 << 6`, ~4 MiB). Setting `SO_RCVBUF` fixes the per-socket receive
  buffer ceiling and disables XNU receive-buffer auto-tuning as an intentional
  fingerprint/throughput tradeoff; if the kernel rejects the size (such as a
  lower `kern.ipc.maxsockbuf`), the socket keeps the OS default. XNU does not
  let `TCP_MAXSEG` change the MSS in the outgoing SYN.
- Windows sets TTL/hop limit. Winsock has no documented per-socket MSS or
  window-scale override; those fields are left to the native Windows stack.

Because each profile is built only for its matching host, TCP option ordering,
IP ID selection, SYN retransmission, and other stack-specific behaviour come
from the same kernel as local Chrome. Exact values can still vary with OS
version, interface MTU, and kernel network sysctls.

To validate native-library loading during process startup, call `Init` before
serving traffic:

```go
if err := dialer.Init(); err != nil {
	log.Fatalf("initialize chrometls: %v", err)
}
```

`Init` is idempotent and shares the same native library and `SSL_CTX` used by
subsequent dials.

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

When using `http2.Transport` directly, `ResponseHeaderTimeout` limits how long
an active stream waits for response headers. The receive flow-control windows
can also be selected without creating a wrapper `http.Transport`:

```go
transport := &http2.Transport{
	DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
		return dialer.DialContext(ctx, network, addr)
	},
	ResponseHeaderTimeout:         15 * time.Second,
	MaxReceiveBufferPerConnection: 15 << 20,
	MaxReceiveBufferPerStream:     6 << 20,
}
```

All three fields are optional. Zero values retain the active profile defaults.
Changing either receive-window field changes the default Chrome HTTP/2
fingerprint; `ResponseHeaderTimeout` does not. In Chrome fingerprint mode,
DATA payloads are capped at 16375 bytes so each DATA frame and its 9-byte
header fit in one TLS record, matching Chromium's `kMaxSpdyFrameChunkSize`.
`DefaultRequestPriority` exposes the transport-wide RFC 7540 priority; its zero
value keeps Chromium's `LOWEST`, while per-request `RequestOptions.Priority`
takes precedence. Regular CONNECT requests use `DefaultConnectUserAgent`, which
defaults to a Chrome 158 user agent for the current platform. Set an explicit
empty `User-Agent` header on the request to omit it. In Chrome fingerprint
mode, POST and CONNECT receive Chromium 158 navigation defaults for
`Sec-CH-UA*`, `Sec-Fetch-*`, `Accept`, `Accept-Language`,
`Upgrade-Insecure-Requests`, and `Priority`; CONNECT deliberately mirrors POST.
GET receives the low-entropy client hints and `Accept-Language` without
assuming a navigation context. Set `RequestOptions.ChromeProfile` to
`ChromeRequestProfileNavigation` for a top-level GET navigation, or use
`ChromeNavigationHeaders()` directly. `DefaultAcceptLanguage` overrides the
language default, and explicit request values take precedence.

The repository includes an experimental fork of `golang.org/x/net/http2` under
`github.com/phuslu/chrometls/http2`. Its client transport uses the pinned
Chromium 158 HTTP/2 fingerprint by default. Set
`DisableChromeFingerprint: true` to restore legacy Go wire behavior.

The fork also supports explicitly batching flow-control updates to reduce tiny
TLS writes. An explicit threshold replaces Chromium's half-window update rule,
so this option trades fingerprint compatibility for throughput:

```go
transport := &http2.Transport{
	DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
		return dialer.DialContext(ctx, network, addr)
	},
	WindowUpdateThreshold: 256 << 10,
}
```

See [http2/README.md](http2/README.md) for the Chrome profile, ordered-header
request options, provenance, and benchmark results.

## Performance

The following results represent a representative loopback benchmark and are
intended as a regression reference, not a universal throughput guarantee.
Measurements used
Go 1.27.4 on Linux/arm64 with four CPUs, TLS 1.3 with ECDSA P-256
certificates, persistent connections, and the same Go `net/http` server for
both clients. H1 uses persistent HTTP/1.1 connections. H2 uses
`chrometls/http2.Transport` with the legacy wire profile and a 256 KiB
WINDOW_UPDATE threshold. Values are medians from three two-second benchmark
runs.

| Protocol | Response | Concurrency | chrometls | crypto/tls | Relative |
|---|---:|---:|---:|---:|---:|
| HTTP/1.1 | 1 KiB | 1 | 13.38 MB/s | 14.51 MB/s | 92% |
| HTTP/1.1 | 1 KiB | 4 | 45.01 MB/s | 49.31 MB/s | 91% |
| HTTP/1.1 | 1 MiB | 1 | 1026 MB/s | 1006 MB/s | 102% |
| HTTP/1.1 | 1 MiB | 4 | 2540 MB/s | 2675 MB/s | 95% |
| HTTP/2 | 1 KiB | 1 | 7.11 MB/s | 7.70 MB/s | 92% |
| HTTP/2 | 1 KiB | 4 | 19.77 MB/s | 21.39 MB/s | 92% |
| HTTP/2 | 1 MiB | 1 | 546 MB/s | 555 MB/s | 98% |
| HTTP/2 | 1 MiB | 4 | 641 MB/s | 662 MB/s | 97% |

Go allocation rates are effectively equal for the larger transfers. For the
H2 1 MiB case, chrometls reports approximately 22-25 KiB and 334-338 allocations
per operation, compared with 22-23 KiB and 334-338 allocations for `crypto/tls`.

After the handshake, chrometls enables direct I/O by default on 64-bit
platforms. It replaces the intermediate BoringSSL BIO pair with BIOs over the
caller's I/O buffers. Application-data records are sealed directly from the
pinned BoringSSL record implementation when no control record, KeyUpdate
acknowledgment, shutdown, or retry state is pending. Other cases automatically
fall back to `SSL_write`. This removes the old BIO-ring copies and the
`SSL_write` staging buffer from the normal data path. Thirty-two-bit builds and
older shared libraries without the direct-I/O symbols continue to use the
compatible BIO-pair path.

Run the HTTP/2 response benchmark with:

```sh
go test -run '^$' -bench '^BenchmarkHTTP2Responses$' -benchmem -count=3 -benchtime=2s
```

The raw TLS full-duplex benchmark, with 512 KiB sent in each direction on one
connection, reaches approximately 1275 MB/s with chrometls and 1310 MB/s with
`crypto/tls` (97%). A 512 KiB unidirectional write reaches approximately
1.65 GB/s with chrometls versus 1.23 GB/s with `crypto/tls` because it avoids
the intermediate write buffer and BIO copies. Tiny request/response round trips
remain the limiting case: a 1 KiB TLS ping-pong is approximately 15.5 µs with
chrometls versus 13.8 µs with `crypto/tls`. Multiplexed streams still share one
TLS connection and the serialization required by one BoringSSL connection
object.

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
extension permutation, trust anchor IDs, and TLS 1.3-only mode. By default,
the requested Trust Anchor IDs are generated from the Chromium 158 compiled-in
Chrome Root Store. Set `DisableTrustAnchorIDs` to omit the extension.

`NewLRUClientSessionCache` follows Chromium's cache semantics: it retains two
sessions per key and removes TLS 1.3 sessions when they are used.

## Native Library

The matching native library is selected automatically for the current OS and
architecture. On Linux it is loaded from a sealed `memfd` through
`/proc/self/fd`, avoiding an executable file in the cache or `tmpfs`. If
`memfd` loading is unavailable, or on Darwin and Windows, the embedded library
is installed with its original filename in the executable directory. An
existing file is loaded directly only when its full SHA-256 digest matches;
otherwise it is atomically replaced. If the executable directory is not
writable, the same mechanism falls back to the user's cache directory.

`CGO_ENABLED=0` removes the need for a C compiler, but the process still loads
a native shared object through the host dynamic loader and libc. The bundled
Linux artifacts target glibc 2.17 or newer and are not known to support musl
directly. Kernels before 6.3 automatically retry `memfd_create` without
`MFD_EXEC`. If `/proc` is unavailable, the executable directory is used when
writable. Cache fallback must also support executable mappings; set
`CHROMETLS_CACHE_DIR` to a suitable location when the default cache cannot be
used.

The Go loader and platform-specific embedding files are kept as flat `bssl_*`
files in the repository root. Their package-level symbols are unexported so the
`chrometls` implementation can use them directly without adding public API.
Embedded native artifacts use the canonical
`chrometls-<os>-<arch>.<ext>` filename.

The native libraries are built with Zig from the `libchrometls` directory. Build the
host library:

```sh
cd libchrometls
zig build
```

Build every bundled cross-compilation target:

```sh
zig build all
```

All artifacts are written flat into `libchrometls/zig-out/lib/` using the
platform-qualified name `chrometls-<os>-<arch>.<ext>`. A single target can also
be built with its named step, for example `zig build linux_arm64`.

Builds default to speed-optimized, stripped libraries. Use
`-Doptimize=ReleaseSmall` when minimum artifact size is more important than
throughput, or `-Doptimize=debug -Dstrip=false` when debug symbols are required.

Native artifacts derive their version from `CHROMIUM_VERSION`, and compile
BoringSSL and Brotli directly from the `boringssl` and `brotli` submodules.
Use `libchrometls/sync_chromium.py` to upgrade to a new Chromium release tag:

```sh
# 1. Inspect upstream BoringSSL/Brotli pins and review TLS/HTTP2/UA diffs:
python3 libchrometls/sync_chromium.py <version> --check
python3 libchrometls/sync_chromium.py <version> --diff-audit

# 2. Update CHROMIUM_VERSION, submodules, and Chrome Root Store Go files:
python3 libchrometls/sync_chromium.py <version> --apply

# 3. Update the audited snapshot header in libchrometls/chrome_tls.cc and
#    http2.ChromeFingerprintVersion (User-Agent and Sec-CH-UA GREASE are
#    derived from it automatically), then rebuild all embedded libraries:
cd libchrometls && zig build embed && cd ..

# 4. Verify pins, embedded binary version metadata, and test suite:
python3 libchrometls/sync_chromium.py --verify
go test -count=1 ./...
```

Windows DLLs embed a standard `VERSIONINFO` resource containing the four-part
file/product version, product name, file description, and copyright. Darwin
dylibs set `LC_ID_DYLIB` `current_version` to the stable Chromium major/minor
line (for example, `158.0.0`); Mach-O cannot represent the 4-digit build
component in that load command. A standalone dylib has no standard Product Name
or Copyright slot, so those fields are only embedded in the Windows resource.
Both `sync_chromium.py --verify` and `TestChromiumVersionSync` enforce that
`CHROMIUM_VERSION`, `http2.ChromeFingerprintVersion`, `libchrometls/chrome_tls.cc`,
Chrome Root Store files, and all embedded binary version headers stay in sync.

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
