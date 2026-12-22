# chrometls

Chrome-native TLS for Go, and a Chrome-fingerprinted HTTP/2 transport.

| Platform | `amd64` | `arm64` | `armv7` |
|---|:---:|:---:|:---:|
| Linux | ✅ | ✅ | ✅ |
| macOS | ✅ | ✅ | — |
| Windows | ✅ | ✅ | — |

### Quick Start

```go
package main

import (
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
}
```

### Reusable `Dialer`

```go
package main

import (
	"context"
	"log"
	"net"
	"time"

	"github.com/phuslu/chrometls"
)

func main() {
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

	conn, err := dialer.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
}
```

### Wrapping an Existing `net.Conn`

```go
package main

import (
	"context"
	"log"
	"net"
	"time"

	"github.com/phuslu/chrometls"
)

func main() {
	ctx := context.Background()
	rawConn, err := (&net.Dialer{
		Timeout: 10 * time.Second,
	}).DialContext(ctx, "tcp", "example.com:443")
	if err != nil {
		log.Fatal(err)
	}
	defer rawConn.Close()

	dialer := chrometls.Dialer{
		Config: &chrometls.Config{ServerName: "example.com"},
	}
	defer dialer.Close()

	tlsConn, err := dialer.Client(rawConn, nil)
	if err != nil {
		log.Fatal(err)
	}
	defer tlsConn.Close()

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		log.Fatal(err)
	}
}
```

Runtime overrides: `Config.LibraryPath` / `CHROMETLS_LIB_PATH` (custom shared
library path), `CHROMETLS_CACHE_DIR` (fallback extract directory on platforms
that cannot load the embedded image directly), `dialer.Init()` (eager load
check).

### HTTP/2

```go
package main

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"

	"github.com/phuslu/chrometls"
	"github.com/phuslu/chrometls/http2"
)

func main() {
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
	defer client.CloseIdleConnections()

	resp, err := client.Get("https://www.google.com/")
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()

	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		log.Fatal(err)
	}
}
```

See [http2/README.md](http2/README.md) for HTTP/2 profile options (`RequestOptions`,
`ChromeNavigationHeaders`, `DisableChromeFingerprint`, `WindowUpdateThreshold`).

## Benchmarks

Measured on Linux `arm64` (4-core Neoverse-N1, Go `1.27.4`, `CGO_ENABLED=0`,
embedded BoringSSL library) with `go test -run=^$ -bench=... -benchmem -benchtime=1s .`:

### `crypto/tls` vs `chrometls`

| Benchmark | `crypto/tls` | `chrometls` | Delta |
|---|---:|---:|---:|
| TLS Encrypt Only (4 KiB) | 2092 MB/s (`1958 ns/op`) | **2467 MB/s** (`1660 ns/op`) | **+17.9%** |
| TLS Encrypt Only (512 KiB) | 2230 MB/s (`235.2 µs/op`) | **2936 MB/s** (`178.6 µs/op`) | **+31.7%** |
| TLS Read Only (16 B) | 301 MB/s (`53.1 ns/op`) | **449 MB/s** (`35.7 ns/op`) | **+48.9%** |
| TLS Read Only (1 KiB) | 1300 MB/s (`788 ns/op`) | **1305 MB/s** (`785 ns/op`) | **+0.4%** |
| TLS Write Only (512 KiB) | 1241 MB/s (`422.4 µs/op`) | **1575 MB/s** (`332.9 µs/op`) | **+26.9%** |
| TLS Full Duplex (1 MiB) | 1375 MB/s (`762.8 µs/op`) | 1253 MB/s (`837.1 µs/op`) | -8.9% |
| HTTP/1.1 GET 1 KiB (1 worker) | 69.0 µs/op (69 allocs) | 74.6 µs/op (69 allocs) | -7.5% |
| HTTP/1.1 GET 1 KiB (4 workers) | 20.8 µs/op (69 allocs) | 22.5 µs/op (69 allocs) | -7.8% |
| HTTP/1.1 GET 1 MiB (1 worker) | 1043 MB/s (70 allocs) | **1052 MB/s** (69 allocs) | **+0.8%** |
| HTTP/1.1 GET 1 MiB (4 workers) | 2663 MB/s (70 allocs) | **2688 MB/s** (69 allocs) | **+0.9%** |
| HTTP/2 GET 1 KiB (1 worker, stdlib server) | 112.0 µs/op (54 allocs) | 117.8 µs/op (54 allocs) | -5.0% |
| HTTP/2 GET 1 KiB (4 workers, stdlib server) | 40.2 µs/op (53 allocs) | 42.7 µs/op (53 allocs) | -5.7% |
| HTTP/2 GET 1 MiB (1 worker, stdlib server) | 586 MB/s (255 allocs) | 540 MB/s (254 allocs) | -7.8% |
| HTTP/2 GET 1 MiB (4 workers, stdlib server) | 733 MB/s (252 allocs) | 694 MB/s (252 allocs) | -5.4% |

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
| `bssl_memmod_linux.go` | Linux sealed-memfd loader used by the embedded shared-library path: creates a sealed memfd, loads it through `/proc/self/fd`, and resolves symbols through the retained `dlopen` handle. |
| `bssl_memmod_darwin.go` | Darwin Mach-O loader used by the embedded dylib path: maps segments in memory, registers the image with dyld, binds imports, and runs initializers without file extraction. |
| `bssl_memmod_windows.go` | Pure-Go Windows PE loader used by the embedded DLL path: relocations, imports, TLS, exception tables, and loading without file extraction. |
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
