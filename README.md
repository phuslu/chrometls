# chrometls

Chrome-compatible TLS for Go with CGO-free builds, embedded BoringSSL and
Brotli libraries, and a Chrome-fingerprinted HTTP/2 transport.

Supported embedded targets:

| Platform | `amd64` | `arm64` | `arm` |
|---|:---:|:---:|:---:|
| Linux | ✅ | ✅ | ✅ |
| macOS | ✅ | ✅ | — |
| Windows | ✅ | ✅ | — |

Linux `arm` builds require `GOARM=7` and glibc 2.17 or newer.

On Windows, the embedded DLL is mapped and relocated directly in memory through
Kernel32/ntdll `syscall` calls. It is not extracted to the executable directory
or user cache before loading.

## Install

```sh
go get github.com/phuslu/chrometls
```

## Usage

### Quick Start

```go
conn, err := chrometls.Dial("tcp", "example.com:443", &chrometls.Config{
	NextProtos: []string{"http/1.1"},
})
if err != nil {
	log.Fatal(err)
}
defer conn.Close()
```

### Reusable `Dialer`

```go
dialer := chrometls.Dialer{
	NetDialer: &net.Dialer{
		Timeout: 10 * time.Second,
		Control: chrometls.TCPDialerControl, // TCP Fingerprint in local platform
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

### Wrapping an Existing `net.Conn`

```go
dialer := chrometls.Dialer{
	Config: &chrometls.Config{ServerName: "example.com"},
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

Runtime overrides: `Config.LibraryPath` / `CHROMETLS_LIB_PATH` (custom shared
library path), `CHROMETLS_CACHE_DIR` (fallback extract directory on platforms
that cannot load the embedded image directly), `dialer.Init()` (eager load
check).

### Raw HTTP/1.1 CONNECT

`DialHTTPConnect` writes the CONNECT request directly to the outer TLS connection
instead of using `net/http.Transport`. This preserves exact control over
request bytes, response parsing, buffered tunnel bytes, and connection
ownership.

```go
tunnel, err := dialer.DialHTTPConnect(ctx, "tcp", proxyAddr, &chrometls.HTTPConnectOptions{
	Authority: "example.com:443",
	Header: map[string][]string{
		"Proxy-Authorization": []string{"Bearer " + token},
	},
})
if err != nil {
	return err
}

// Use tunnel as an opaque stream, or call tunnel.Detach after both peers
// coordinate the exact switch point and outer TLS is no longer needed.
rawConn, err := tunnel.Detach()
if err != nil {
	return err
}
defer rawConn.Close()
```

The outer TLS connection must negotiate `http/1.1` (or omit ALPN). To preserve
Chrome's ClientHello ALPN/ALPS fingerprint, keep the default `NextProtos`
(`["h2", "http/1.1"]`) on the client and configure the proxy server to select
`http/1.1`. `Detach` is irreversible, does not send TLS `close_notify`, and
transfers ownership of the underlying network connection to the caller (with any
untouched post-switch raw bytes preserved as a read prefix).

For the usual nested-TLS workflow, `DialHTTPConnectChromeTLS` / `StartChromeTLS`
(BoringSSL Chrome TLS 1.3 end-to-end) or `DialHTTPConnectTLS` / `StartTLS`
(Go `crypto/tls` TLS 1.3) keeps the inner TLS 1.3 handshake inside the outer
TLS 1.3 tunnel, then switches the same TCP connection to raw inner TLS 1.3
application data in **2 RTT total** (coalescing `CONNECT` with the first `CTH1`
DATA frame and switching the write side to raw mode immediately after
`SWITCH_REQUEST`):

```go
inner, err := dialer.DialHTTPConnectChromeTLS(
	ctx, "tcp", proxyAddr,
	&chrometls.HTTPConnectOptions{
		Authority: "example.com:443",
		Header: map[string][]string{
			"Proxy-Authorization": {"Bearer " + token},
		},
	},
	&chrometls.Config{
		ServerName: "example.com",
		RootCAs:    roots,
		NextProtos: []string{"h2", "http/1.1"},
	},
)
if err != nil {
	return err
}
defer inner.Close()
```

Both outer and inner connections must negotiate TLS 1.3 so post-switch records
remain wire-compatible with the outer session. The proxy server stays pure Go
standard library (`crypto/tls` + `net/http`, zero `chrometls` or `unsafe`
dependency). Wrapping the TCP `net.Listener` with a ~40-line single-TLS-record
`net.Conn` reader prevents `crypto/tls.Conn` from pre-reading past
`SWITCH_REQUEST`, enabling lossless 2-RTT / 0-RTT switching with automatic
Linux `splice(2)` via `io.Copy` on the unwrapped `*net.TCPConn`:

```go
// Pure Go stdlib 2-RTT / 0-RTT proxy server (crypto/tls + net/http):
rawLn, err := net.Listen("tcp", ":443")
ln := tls.NewListener(&tlsSingleRecordListener{Listener: rawLn}, &tls.Config{
	Certificates: []tls.Certificate{cert},
	MinVersion:   tls.VersionTLS13,
	NextProtos:   []string{"http/1.1"},
})
// Inside http.HandlerFunc for CONNECT:
conn, rw, err := http.NewResponseController(w).Hijack()
_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n" +
	"Date: " + time.Now().UTC().Format(http.TimeFormat) + "\r\n" +
	"Connection: keep-alive\r\n\r\n")
_ = rw.Flush()
tlsConn := conn.(*tls.Conn)
// Read pipelined CTH1 DATA frames from rw.Reader until SWITCH_REQUEST, send
// SWITCH_ACK, then unwrap the bare *net.TCPConn and splice raw TCP:
rawConn := tlsConn.NetConn().(*tlsSingleRecordConn).DetachRaw()
```

`StartTLS` / `StartChromeTLS` use the 18-byte `CTH1` v2 framing and
`SWITCH_REQUEST`/`SWITCH_ACK` protocol defined in `http_connect.go` (see
`tlsSingleRecordListener` and `serveStdlibHTTPConnectBridge` in
`http_connect_test.go` for a complete pure stdlib implementation). Set
`HTTPConnectOptions.SyncSwitch = true` only when talking to a plain
`tls.Listen` server without a single-record listener wrapper. The low-level
`Detach` API remains available for applications that coordinate a switch
themselves.

By default, `DialHTTPConnect` sends Chrome-ordered `Proxy-Connection` and
`User-Agent` headers, the first eight inner-handshake DATA frames are shaped
with realistic 1400–4096 B chunks and up to 1024 B of random padding, and
switch control records (and small handshake frames) are padded into a
browser-like 256–1024 B range. Use `HTTPConnectOptions.Padding` when a
different shaping policy is required.

### Server / Listener

```go
ln, err := chrometls.NewListener(tcpLn, &chrometls.ServerConfig{
	NextProtos: []string{"h2", "http/1.1"},
	GetConfigForClient: func(hello *chrometls.ClientHelloInfo) (*chrometls.ServerConfig, error) {
		// hello.Context() returns http.Server.ConnContext's context;
		// &hello.ClientHelloInfo works with acme/autocert and JA4 helpers.
		return &chrometls.ServerConfig{
			Certificates:   []tls.Certificate{cert},
			NextProtos:     []string{"h2", "http/1.1"},
			PreferChaCha20: true,
		}, nil
	},
})
if err != nil {
	log.Fatal(err)
}
defer ln.Close()

// *chrometls.Conn implements ConnectionState() tls.ConnectionState and
// HandshakeContext(context.Context) error, so net/http.Server handles
// both HTTP/1.1 and HTTP/2 directly.
log.Fatal(httpServer.Serve(ln))
```

For custom `net.Listener` wrappers (such as `TCPListener` with `MirrorHeaderConn`),
use `chrometls.Server(rawConn, cfg)` or a reusable `chrometls.Acceptor` to share
a single BoringSSL server `SSL_CTX`, stateless session ticket keys, and compiled
credential cache across connections.

### HTTP/2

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
	Config: &chrometls.Config{NextProtos: []string{"h2"}},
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

See [http2/README.md](http2/README.md) for HTTP/2 profile options (`RequestOptions`,
`ChromeNavigationHeaders`, `DisableChromeFingerprint`, `WindowUpdateThreshold`).

### HTTP Statistics CLI

`cmd/httpstat` measures an HTTPS URL over Chrome-like TCP, TLS, and HTTP/2. It
prints the standard `httpstat` terminal report with a colored timing chart:

```sh
go run ./cmd/httpstat https://www.google.com/
go run ./cmd/httpstat -H "Accept-Language: zh-CN" -timeout 5s example.com
go run ./cmd/httpstat -v https://phus.lu/get
```

The command intentionally supports HTTPS with ALPN `h2` only. It accepts `-X`,
`-H`, `-d`, `-timeout`, `-v`, and `-k`/`-insecure`. `-v` prints the complete
response body to stdout. All report output, including headers and the timing
chart, is written to stderr. ANSI colors are enabled only when stderr is a
terminal and can be disabled with `NO_COLOR`.

### HTTPie-style CLI

`cmd/httpie` is a terminal client with an HTTPie-style request syntax. Every
request uses Chrome-compatible TCP/IP, TLS, HTTP/2 framing, header ordering,
client hints, and User-Agent values through `chrometls`.

```sh
go -C cmd/httpie run . https://example.com/
go -C cmd/httpie run . POST https://example.com/api name=alice count:=3 X-Token:secret
```

Supported request items include `Header:value`, `name=value`, `name:=json`,
`name==query`, `name@file`, and `@file`. JSON is the default body format; use
`-f`/`--form` for `application/x-www-form-urlencoded`. Response headers and
JSON bodies are printed to stdout. Use `--print`, `-h`, `-b`, `-v`, or `-q` to
select output parts.

Cookies are loaded from and atomically saved back to `./cookies.txt` by default
in Netscape cookie-file format. `--cookies FILE` selects another file, and
`--no-cookies` disables loading and persistence. Cookies received from
responses or redirects are merged into the same file without removing unrelated
entries.

The command supports HTTPS with ALPN `h2` only. `-k`/`--insecure` disables
certificate verification.

`cmd/httpie` is a separate Go module so CLI dependencies stay out of the core
`chrometls` module. Its `go.mod` uses
`replace github.com/phuslu/chrometls => ../..` to build against the checkout.

---

## Maintenance

### Repository Map

| Path | Role |
|---|---|
| `CHROMIUM_VERSION` | Canonical 4-part Chromium release tag (`major.minor.build.patch`). |
| `boringssl/`, `brotli/` | Git submodules pinned to the exact commits referenced by `CHROMIUM_VERSION`. |
| `libchrometls/chrome_tls.cc` | C ABI wrapper over BoringSSL + Brotli; mirrors Chromium's `SSL_CTX`/`SSL` setup and direct-I/O `bssl::tls_seal_record()` fast path. Contains the `Last audited snapshot` header. |
| `libchrometls/build.zig` | Zig cross-build for all 7 native libraries. |
| `libchrometls/sync_chromium.py` | Upstream Chromium pin checker, audit differ, Root Store generator, and offline consistency verifier (`--verify`). |
| `chrome_defaults.go`, `chrome_trust_anchors.go` | **Generated** by `sync_chromium.py` from upstream Chrome Root Store (`root_store.textproto` + `additional.certs`). Do not hand-edit. |
| `http2/chrome_fingerprint.go` | HTTP/2 fingerprint defaults. `ChromeFingerprintVersion` is the single version pin in `http2`; `User-Agent` and GREASEd `Sec-CH-UA` are derived from it automatically. |
| `chrometls-<os>-<arch>.<ext>` | Embedded native libraries in the repository root, refreshed by `zig build embed`. |
| `bssl_memorymodule_windows.go` | Pure-Go Windows PE loader used by the embedded DLL path: relocations, imports, TLS, exception tables, and loading without file extraction. |
| `chromium_version_sync_test.go` | `TestChromiumVersionSync`: enforces cross-file and binary version alignment during `go test`. |
| `dialer_test.go` | `TestClientHelloChromeFingerprint`: TLS ClientHello wire-shape regression tripwire. |

### Building Native Libraries

Requires Zig (tested with 0.17.1) and initialized `boringssl`/`brotli` submodules.
Run commands from `libchrometls/`:

```sh
cd libchrometls
zig build              # Host target -> libchrometls/zig-out/lib/
zig build linux_arm64  # Single cross target (linux_amd64, linux_arm64, linux_arm,
                       # darwin_amd64, darwin_arm64, windows_amd64, windows_arm64)
zig build all          # All 7 targets -> libchrometls/zig-out/lib/
zig build embed        # Build all 7 targets and copy into repo root
```

`CHROMIUM_VERSION`, the submodule commits, `ChromeFingerprintVersion`, and the
audited snapshot header must remain aligned.

- Optional Zig flags: `-Dopenssl-small=true`, `-Doptimize=ReleaseSmall`,
  `-Doptimize=debug -Dstrip=false`.

### Upgrading Chromium

Use this flow when bumping to a new Chromium release tag:

```sh
# 1. Inspect target version (or pass --latest-stable) and review upstream diffs:
python3 libchrometls/sync_chromium.py <version> --check
python3 libchrometls/sync_chromium.py <version> --diff-audit

# 2. Update CHROMIUM_VERSION, boringssl/brotli submodules, and Root Store Go files:
python3 libchrometls/sync_chromium.py <version> --apply
```

Review the `--diff-audit` output for wire-shape changes, including Chromium TLS
and HTTP/2 behavior and BoringSSL changes affecting ClientHello or the direct-I/O
`tls_seal_record()` path. The audit file list is maintained by
`sync_chromium.py`; it is intentionally not duplicated here.

After `--apply`, update the `Last audited snapshot` header and
`ChromeFingerprintVersion`. `User-Agent` and GREASEd `Sec-CH-UA` are derived from
the fingerprint version automatically. Then rebuild and test:

```sh
(cd libchrometls && zig build embed)
go test -count=1 ./...
```

`python3 libchrometls/sync_chromium.py --verify` is a focused offline
diagnostic; `go test -count=1 ./...` also runs `TestChromiumVersionSync`.
Fingerprint-sensitive notes:

- Do not hardcode or search-replace `Sec-CH-UA` brand/version strings on major
  version bumps. Chromium derives GREASE characters, versions, and brand order
  from the major version.
- Regenerate `chrome_defaults.go` and `chrome_trust_anchors.go` with
  `sync_chromium.py --apply` or `--regen-trust-anchors`; do not hand-edit them.

## License

MIT License. See [LICENSE](LICENSE).
