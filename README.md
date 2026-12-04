# chrometls

Go `net.Dialer` / `net.Conn` wrapper that borrows **Chrome / NaiveProxy's authentic BoringSSL TLS 1.3 handshake fingerprint** (X25519MLKEM768 PQ, GREASE, extension permutation, ALPS, ECH GREASE, Brotli cert compression, ML-DSA sigalgs) via **`purego` (`CGO_ENABLED=0`)**, while keeping **100% of network I/O and application data-plane control in Go**.

## Architecture

- **Zero modifications to `naiveproxy/`**: directly builds `naiveproxy/src/third_party/boringssl/src` + `third_party/brotli` + `native/chrome_tls.cc` into a ~2 MiB shared library (`libchrometls.so` / `.dylib` / `.dll`) exporting only `chrome_tls_*` symbols.
- **In-memory BIO (`BIO_new_bio_pair`)**: C code never touches sockets, threads, or blocking syscalls. Go owns `net.Conn`, `netpoller`, `DialContext`, deadlines, and full-duplex I/O.
- **Pre-Finished Go X.509 verification**: uses BoringSSL's `SSL_ERROR_WANT_CERTIFICATE_VERIFY` pause so Go verifies certificates via standard `crypto/x509` *before* `Client Finished` is sent (and lets BoringSSL emit the exact TLS alert on failure).
- **TLS vs L7 scope**: BoringSSL provides authentic Chrome **TLS** handshake and record-layer behavior; application protocols above TLS (HTTP/1.1, HTTP/2, custom protocols) run in Go.
- **Zero-config library loading**: native libraries with their original `.so` / `.dylib` extensions are embedded in the Go package with platform build tags. The first use writes the matching library into the user's cache directory and verifies it by SHA-256.

## Zero-Config Usage

Import the package normally; no separate native library download or build step is required:

```go
import "github.com/phuslu/chrometls"
```

The embedded library is selected by `GOOS`/`GOARCH`, so a Go binary only contains its own platform's native library. The extracted file is cached at `os.UserCacheDir()/chrometls/` (or `CHROMETLS_CACHE_DIR` when set). Explicit `Config.LibraryPath` and `CHROMETLS_LIB_PATH` still take precedence for development and custom deployments.

## Build

Initialize the `naiveproxy` submodule first:

```sh
git submodule update --init --depth=1
```

### Cross-Compile All 4 Platforms with Zig

Supported platforms:
- `linux_amd64` (`x86_64-linux-gnu.2.17` -> `libchrometls.so`)
- `linux_arm64` (`aarch64-linux-gnu.2.17` -> `libchrometls.so`)
- `darwin_amd64` (`x86_64-macos.11.0` -> `libchrometls.dylib`)
- `darwin_arm64` (`aarch64-macos.11.0`, `apple_m1` -> `libchrometls.dylib`)

Using `build.zig` through `native/Makefile` (outputs to `internal/bssl/lib/<os>_<arch>/`):

```sh
# Build all 4 platforms at once
make -C native zig-all

# Or build a single platform
make -C native zig-linux-amd64
make -C native zig-linux-arm64
make -C native zig-darwin-amd64
make -C native zig-darwin-arm64

# Or invoke Zig directly with the same install prefix
cd native && zig build all -Doptimize=ReleaseFast -p ../internal/bssl
```

Or via `native/Makefile` / `native/build.py` (uses `zig cc` / `zig c++`, works across Zig 0.11+ versions; outputs to `internal/bssl/lib/<os>_<arch>/`):

```sh
# Cross-compile all 4 platforms via zig cc/c++
make -C native cross
# Or selected platforms:
python3 native/build.py --platform linux_amd64,darwin_arm64

# Host build (auto-uses zig if on PATH, otherwise system cc/c++) & test
make -C native lib
make -C native test

# Rebuild all four libraries and refresh the embedded assets
make -C native embed
```

### Library Discovery

By default `chrometls` looks for `libchrometls.so` / `libchrometls.dylib` / `chrometls.dll` in order:
1. `Config.LibraryPath` (if set)
2. `CHROMETLS_LIB_PATH` environment variable
3. Executable directory, `./internal/bssl/lib/<os>_<arch>/`, `./internal/bssl/lib/`, legacy `./build/` and `./zig-out/lib/` locations, current working directory
4. Platform-specific embedded library written into the cache directory
5. System dynamic library search path

## Usage

### 1. Basic `net.Dialer` / `net.Conn`

```go
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"time"

	"github.com/phuslu/chrometls"
)

func main() {
	dialer := chrometls.Dialer{
		Config: &chrometls.Config{
			// Defaults to []string{"h2", "http/1.1"} with Chrome 154 TLS fingerprint.
			NextProtos:         []string{"http/1.1"},
			ClientSessionCache: chrometls.NewLRUClientSessionCache(64),
		},
	}
	defer dialer.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Matches standard net.Dialer shape; returns a Go net.Conn.
	conn, err := dialer.DialContext(ctx, "tcp", "example.com:443")
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	st := conn.(*chrometls.Conn).ConnectionState()
	fmt.Printf("TLS=0x%04x Cipher=0x%04x ALPN=%s Resumed=%v\n",
		st.Version, st.CipherSuite, st.NegotiatedProtocol, st.DidResume)

	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"))
	body, _ := io.ReadAll(conn)
	fmt.Println(len(body))
}
```

For one-off connections, the package-level API follows `crypto/tls`:

```go
conn, err := chrometls.Dial("tcp", "example.com:443", &chrometls.Config{
	NextProtos: []string{"http/1.1"},
})
```

You can also wrap any existing `net.Conn` (e.g., over a SOCKS5/HTTP proxy or custom transport) via `dialer.Client`:

```go
tlsConn, err := dialer.Client(rawConn, &chrometls.Config{
	ServerName: "example.com",
})
if err != nil {
	log.Fatal(err)
}
if err := tlsConn.HandshakeContext(ctx); err != nil {
	log.Fatal(err)
}
```

### 2. Standard `net/http` (HTTP/1.1)

> **Note:** Go's standard `net/http.Transport` only auto-upgrades to HTTP/2 when `DialTLSContext` returns `*crypto/tls.Conn`. For a custom `net.Conn` such as `*chrometls.Conn`, `http.Transport` speaks **HTTP/1.1**, so set `NextProtos: []string{"http/1.1"}` to avoid an ALPN mismatch.

```go
dialer := chrometls.Dialer{
	Config: &chrometls.Config{
		NextProtos:         []string{"http/1.1"},
		ClientSessionCache: chrometls.NewLRUClientSessionCache(64),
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

### 3. HTTP/2 (`golang.org/x/net/http2`)

HTTP/2 runs on **Go's HTTP/2 stack** on top of BoringSSL's Chrome TLS handshake. Use `golang.org/x/net/http2.Transport`, which accepts any `net.Conn`:

```go
package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"

	"github.com/phuslu/chrometls"
	"golang.org/x/net/http2"
)

func main() {
	dialer := chrometls.Dialer{
		Config: &chrometls.Config{
			// Keep default Chrome ALPN ("h2", "http/1.1") + ALPS for "h2".
			NextProtos:         []string{"h2"},
			ClientSessionCache: chrometls.NewLRUClientSessionCache(64),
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
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("proto=%s status=%s bytes=%d\n", resp.Proto, resp.Status, len(body))
}
```

#### ALPN Auto-Fallback (`h2` + `http/1.1`)

If your targets may negotiate either `h2` or `http/1.1`, inspect `ConnectionState().NegotiatedProtocol` after dialing and dispatch to `http2.Transport` or `http.Transport`:

```go
// Keep Chrome's default NextProtos: []string{"h2", "http/1.1"}.
conn, err := dialer.DialContext(ctx, "tcp", addr)
if err != nil {
	return nil, err
}

nc := conn.(*chrometls.Conn)
if nc.ConnectionState().NegotiatedProtocol == "h2" {
	// Hand nc to an http2.Transport (e.g. via NewClientConn).
	cc, err := h2Transport.NewClientConn(nc)
	if err != nil {
		nc.Close()
		return nil, err
	}
	return cc.RoundTrip(req)
}

// Otherwise fall back to HTTP/1.1 on nc (e.g. via http.Transport with a single-use dialer).
```

> **HTTP/2 Fingerprint Note:** `golang.org/x/net/http2` sends Go's default HTTP/2 `SETTINGS` and `WINDOW_UPDATE` frames. If you also need Chrome-like L7 HTTP/2 framing, pair `chrometls`'s `DialContext` with a customizable Go HTTP/2 client library.

## License

MIT License. See [LICENSE](LICENSE).
