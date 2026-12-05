# HTTP/2 fork

This package is a local fork of `golang.org/x/net/http2` from
`golang.org/x/net@v0.63.0`, including the `hpack`, `httpguts`, `httpcommon`,
`httpsfv`, and `idna` support code needed by the transport. The copied files
retain their original BSD copyright headers.

The fork exists to control HTTP/2 behavior that is not configurable through the
upstream public API. It is experimental and must be treated as a protocol
implementation with its own compatibility and security review requirements.

## Legacy implementation

Upstream v0.63.0 delegates to the standard library HTTP/2 implementation on
Go 1.27 unless built with `http2legacy`. That wrapper does not expose the frame
writer or flow-control implementation for modification. This copy always builds
the legacy implementation so callers do not need a build tag.

The upstream package version and copied support packages should be recorded and
reviewed when updating the fork.

This initial import contains production sources plus targeted flow-control and
end-to-end tests. The complete upstream test suite has not yet been adapted to
the local import paths, so that remains a release blocker for treating the fork
as a fully supported replacement.

## Window-update batching

`Transport.WindowUpdateThreshold` and `Server.WindowUpdateThreshold` control how
many received bytes accumulate before WINDOW_UPDATE frames are emitted. Zero
keeps the upstream 4 KiB behavior.

For chrometls, the HTTP/2 client normally sends two WINDOW_UPDATE frames per
response body read. Each such update becomes a tiny TLS write, and all writes
must share BoringSSL's single `SSL` object with response decryption. Batching the
updates reduces both TLS writes and contention on the chrometls `sslMu`.

The checked-in `BenchmarkHTTP2WindowUpdate` compares thresholds from 4 KiB to
1 MiB. On the repository benchmark host, a 1 MiB response produced:

| Threshold | chrometls, 1 request | chrometls, 4 requests | TLS writes/op, 1 request |
|---|---:|---:|---:|
| 4 KiB | 410 MB/s | 465 MB/s | 129 |
| 64 KiB | 518 MB/s | 589 MB/s | 17 |
| 128 KiB | 523 MB/s | 608 MB/s | 9 |
| 256 KiB | 533 MB/s | 641 MB/s | 5 |
| 512 KiB | 547 MB/s | 664 MB/s | 3 |
| 1 MiB | 574 MB/s | 672 MB/s | 2 |

The curve has mostly flattened by 256 KiB. The 1 MiB row is also biased by the
1 MiB response size, so 256 KiB is the more conservative throughput setting for
general use.

This is a throughput tradeoff, not yet a Chrome fingerprint profile. Large
thresholds increase flow-control replenishment latency and should not exceed
the relevant receive window.

## Chrome HTTP/2 fingerprint assessment

Copying the implementation makes frame-level fingerprint work possible, but the
current fork is not a Chrome HTTP/2 fingerprint.

The observable differences that still need work are:

1. Initial SETTINGS values and ordering. Go emits its own fixed order and sends
   values at protocol defaults, notably a 1 MiB maximum frame size. Chromium
   sorts settings by identifier, omits protocol defaults, and uses values from
   `net/http/http_network_session.cc`.
2. Initial flow-control windows. Stock Chromium advertises a 6 MiB initial
   stream window, a 15 MiB session receive window, and updates after half of
   those windows are consumed. Naiveproxy deliberately overrides the stream
   window to 64 MiB and the session window to 128 MiB.
3. Pseudo-header order. Go currently emits `:authority`, `:method`, `:path`,
   `:scheme`; Chromium emits `:method`, `:authority`, `:scheme`, `:path`.
4. Regular-header order. `http.Request.Header` is a map and Go currently emits
   it in randomized iteration order. Chromium preserves its ordered request
   header list. An exact implementation needs an ordered-header extension or a
   deterministic adapter tuned to the desired Chrome version.
5. Priority behavior. Chromium can put priority data in HEADERS and emit
   PRIORITY/PRIORITY_UPDATE frames according to the selected Chromium feature
   set. Go's transport currently does not reproduce this model.
6. HPACK state. Header indexing, dynamic-table updates, Huffman choices, and
   header values must be validated across a request sequence, not only for the
   first request.
7. ALPS coupling. `native/chrome_tls.cc` currently advertises empty h2 ALPS
   settings. If ALPS HTTP/2 settings are added later, they must be derived from
   the same profile as the cleartext HTTP/2 SETTINGS and receive windows.

Relevant values pinned by the current Chromium snapshot are:

| Profile | SETTINGS_HEADER_TABLE_SIZE | SETTINGS_INITIAL_WINDOW_SIZE | Session receive window | SETTINGS_MAX_HEADER_LIST_SIZE |
|---|---:|---:|---:|---:|
| Stock Chromium | 64 KiB | 6 MiB | 15 MiB | 256 KiB |
| Naiveproxy override | 64 KiB | 64 MiB | 128 MiB | 256 KiB |

Chromium omits settings equal to their protocol defaults and may add a GREASE
setting. Naiveproxy's large window values are an intentional throughput choice
but are themselves a visible fingerprint.

An exact profile should therefore start as a pinned `ChromeH2Profile` with
wire-level golden tests for the first request and follow-up requests. The
profile should capture at least initial settings, initial windows, update
thresholds, pseudo/header ordering, priority behavior, GREASE policy, and the
associated Chromium commit.
