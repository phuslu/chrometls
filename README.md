# chrometls

Chrome-compatible TLS handshakes for Go (`CGO_ENABLED=0`) with embedded native
libraries (BoringSSL + Brotli) and a Chrome-fingerprinted HTTP/2 transport.

Supported embedded targets:
- Linux: `amd64`, `arm64`, `arm` (`GOARM=7`, glibc >= 2.17)
- macOS: `amd64`, `arm64`
- Windows: `amd64`, `arm64`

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

### Reusable `Dialer` & TCP Fingerprint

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

### `net/http` (HTTP/1.1)

```go
dialer := chrometls.Dialer{
	Config: &chrometls.Config{NextProtos: []string{"http/1.1"}},
}
defer dialer.Close()

client := &http.Client{
	Transport: &http.Transport{DialTLSContext: dialer.DialContext},
}
resp, err := client.Get("https://example.com/")
```

### HTTP/2 (`chrometls/http2`)

```go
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
library path), `CHROMETLS_CACHE_DIR` (fallback extract directory), `dialer.Init()`
(eager load check).

---

## Maintainer & AI Agent Guide

### Repository Map & Sources of Truth

| Path | Role |
|---|---|
| `CHROMIUM_VERSION` | Canonical 4-part Chromium release tag (`major.minor.build.patch`). |
| `boringssl/`, `brotli/` | Git submodules pinned to the exact commits referenced by `CHROMIUM_VERSION`. |
| `libchrometls/chrome_tls.cc` | C ABI wrapper over BoringSSL + Brotli; mirrors Chromium's `SSL_CTX`/`SSL` setup and direct-I/O `bssl::tls_seal_record()` fast path. Contains the `Last audited snapshot` header. |
| `libchrometls/build.zig` | Zig cross-build for all 7 native libraries; reads `../CHROMIUM_VERSION` and `../boringssl/gen/sources.json`. |
| `libchrometls/sync_chromium.py` | Upstream Chromium pin checker, audit differ, Root Store generator, and offline consistency verifier (`--verify`). |
| `chrome_defaults.go`, `chrome_trust_anchors.go` | **Generated** by `sync_chromium.py` from upstream Chrome Root Store (`root_store.textproto` + `additional.certs`). Do not hand-edit. |
| `http2/chrome_fingerprint.go` | HTTP/2 fingerprint defaults. `ChromeFingerprintVersion` is the single version pin in `http2`; `User-Agent` and GREASEd `Sec-CH-UA` are derived from it automatically. |
| `chrometls-<os>-<arch>.<ext>` | Embedded native libraries in repo root (`0644` mode), refreshed by `zig build embed`. |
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

Build invariants:
- `readConfigFile()` in `libchrometls/build.zig` calls `b.dependOnFileContents(b.path(path))`
  so Zig 0.17+'s configure cache invalidates whenever `../CHROMIUM_VERSION` or
  `../boringssl/gen/sources.json` changes. Never read external build inputs
  without registering them.
- `zig build embed` emits executable files (`0755`); restore `0644` before
  committing embedded artifacts so git history stays clean:
  ```sh
  chmod 644 chrometls-*.so chrometls-*.dylib chrometls-*.dll
  ```
- Version metadata embedded into binaries:
  - Windows DLLs embed 4-part `VERSIONINFO` (`FILEVERSION`, `PRODUCTVERSION`,
    UTF-16LE strings) from `libchrometls/version.rc`.
  - Darwin dylibs embed `LC_ID_DYLIB` `current_version` as `<major>.<minor>.0`
    (Mach-O cannot represent 4-digit Chromium build numbers).
- Windows `amd64` builds with `-DOPENSSL_NO_ASM` (BoringSSL's Win64 ASM uses
  NASM syntax); Windows `arm64` uses GNU ASM.
- Optional Zig flags: `-Doptimize=ReleaseSmall`, `-Doptimize=debug -Dstrip=false`.

### Upgrading Chromium

Follow this exact sequence when bumping to a new Chromium release tag:

```sh
# 1. Inspect target version (or pass --latest-stable) and review upstream diffs:
python3 libchrometls/sync_chromium.py <version> --check
python3 libchrometls/sync_chromium.py <version> --diff-audit

# 2. Update CHROMIUM_VERSION, boringssl/brotli submodules, and Root Store Go files:
python3 libchrometls/sync_chromium.py <version> --apply
```

3. **Audit upstream changes before rebuilding** (treat any wire-shape change as
   deliberate, never routine maintenance):
   - **Chromium TLS & HTTP/2 & UA files** (covered by `--diff-audit`):
     - `net/socket/ssl_client_socket_impl.cc`
     - `net/ssl/ssl_config_service.cc`
     - `net/ssl/cert_compression.cc`
     - `net/base/features.cc`
     - `net/http/http_network_session.cc`
     - `net/spdy/spdy_session.cc`
     - `components/embedder_support/user_agent_utils.cc`
   - **BoringSSL commits** (`git -C boringssl log <old>..<new> -- ssl/ include/openssl/ssl.h`):
     - Check ClientHello extensions, GREASE toggles, Trust Anchor IDs, cipher/group/sigalg defaults.
     - Revalidate `bssl::SSLImpl` record-state fields and `bssl::tls_seal_record()`
       used by `chrome_tls_conn_seal_app_data()` in `libchrometls/chrome_tls.cc`.
4. **Update pinned version anchors**:
   - Update `Last audited snapshot` (Chromium / BoringSSL / Brotli) and any
     required TLS setup changes in `libchrometls/chrome_tls.cc`.
   - Update `ChromeFingerprintVersion` in `http2/chrome_fingerprint.go` (and
     version assertions/examples in `http2/chrome_fingerprint_test.go`,
     `http2/README.md`, `http2_connect_test.go`, `data_padding_experiment_test.go`).
     `User-Agent` (`Chrome/<major>.0.0.0`) and GREASEd `Sec-CH-UA` are computed
     automatically from `ChromeFingerprintVersion`.
5. **Rebuild embedded libraries and verify**:

```sh
(cd libchrometls && zig build embed)
chmod 644 chrometls-*.so chrometls-*.dylib chrometls-*.dll
python3 libchrometls/sync_chromium.py --verify
go test -count=1 ./...
```

### Drift Prevention & Verification Gates

Never skip these two gates before committing a Chromium or native-library change:

1. **`python3 libchrometls/sync_chromium.py --verify`** (offline) and
   **`TestChromiumVersionSync`** (`chromium_version_sync_test.go`):
   - `CHROMIUM_VERSION` matches `http2.ChromeFingerprintVersion`.
   - `libchrometls/chrome_tls.cc` `Last audited snapshot` matches
     `CHROMIUM_VERSION` and checked-out `boringssl`/`brotli` submodule HEADs.
   - `chrome_defaults.go` and `chrome_trust_anchors.go` reference the current
     Chromium major version.
   - All 7 embedded binaries exist, are non-empty, and carry matching Darwin
     `LC_ID_DYLIB` (`<major>.<minor>.0`) and Windows `VERSIONINFO`
     (`major.minor.build.patch` fixed + UTF-16LE strings).
2. **`go test -count=1 ./...`**:
   - `TestClientHelloChromeFingerprint`: guards GREASE, `X25519MLKEM768`
     (`0x11ec`), Brotli cert compression (`0x0002`), ALPS (`0x44cd`), ECH GREASE
     (`0xfe0d`), Trust Anchor IDs (`0xca34`), and extension permutation.
   - `TestChromeSecCHUAGrease` & `http2` tests: guard GREASE brand/version
     shuffling, HTTP/2 SETTINGS/window sizes, header order, and priority frames.
   - Direct-I/O and TLS 1.2/1.3 round-trip tests guard `chrome_tls_conn_seal_app_data()`.

Common pitfalls to avoid:
- Do **not** hardcode or search-replace `Sec-CH-UA` brand/version strings on
  major version bumps; Chromium rotates GREASE characters (`mod 11`), GREASE
  versions (`mod 3`), and brand order (`mod 2`) by major version.
- Do **not** hand-edit `chrome_defaults.go` or `chrome_trust_anchors.go`; always
  regenerate via `sync_chromium.py --apply` or `--regen-trust-anchors`.
- Do **not** rely on stale cached test results (`go test ./...`); use
  `go test -count=1 ./...` after rebuilding native libraries.

## License

MIT License. See [LICENSE](LICENSE).
