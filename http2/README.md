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
end-to-end tests, including a full-duplex `CONNECT` tunnel over chrometls. The
complete upstream test suite has not yet been adapted to the local import paths,
so that remains a release blocker for treating the fork as a fully supported
replacement.

## Window-update batching

`Transport.WindowUpdateThreshold` and `Server.WindowUpdateThreshold` control how
many received bytes accumulate before WINDOW_UPDATE frames are emitted. On the
client, zero keeps Chromium's half-window rule with the default fingerprint and
uses the upstream 4 KiB threshold when `DisableChromeFingerprint` is set. On the
server, zero uses a 256 KiB threshold to reduce small flow-control writes during
request uploads.

For chrometls, the HTTP/2 client normally sends two WINDOW_UPDATE frames per
response body read. Each such update used to become a tiny TLS write, and all
writes must share BoringSSL's single `SSL` object with response decryption.
The client now queues flow-control credits to a dedicated per-connection writer.
The writer coalesces updates over a short window, merges connection-level and
stream-level increments, and flushes each batch once. This removes the
synchronous TLS write from `Response.Body.Read` while retaining a single writer
and the existing ciphertext ordering.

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

On the same benchmark host, the asynchronous writer changed the 1 MiB result to:

| Threshold | Before, 1 request | After, 1 request | Before, 4 requests | After, 4 requests |
|---|---:|---:|---:|---:|
| 4 KiB | 389 MB/s | 494 MB/s | 478 MB/s | 625 MB/s |
| 256 KiB | 514 MB/s | 508 MB/s | 651 MB/s | 648 MB/s |

These are medians from repeated localhost runs. At 4 KiB, coalescing reduced
underlying TLS writes per request from 129 to about 10. The 256 KiB difference is
within run-to-run noise. This makes the low-threshold path substantially less
expensive without changing the recommended 256 KiB setting.

This is a throughput tradeoff. Setting `WindowUpdateThreshold` explicitly for
the client also disables Chromium's half-window replenishment rule, so it should
be used only when fingerprint compatibility is not required.

## Transport timeouts and receive windows

When the HTTP/2 Transport is used directly, these fields remove the need to
create a wrapper `http.Transport`:

- `ResponseHeaderTimeout` limits the wait for response headers after the request
  body has been written.
- `MaxReceiveBufferPerConnection` sets the connection-level receive window.
- `MaxReceiveBufferPerStream` sets the per-stream receive window.

Zero values retain the profile defaults. Explicit receive-window values change
the Chrome fingerprint. A wrapped `http.Transport` continues to use its
`HTTP2` configuration and `ResponseHeaderTimeout`.

## Chrome HTTP/2 fingerprint

The client Transport uses the stock Chromium 158.0.8127.108 HTTP/2 profile by
default. The implemented wire behavior includes:

1. Sorted initial SETTINGS with protocol defaults omitted.
2. Chromium's 6 MiB stream and 15 MiB connection receive windows.
3. Half-window receive-window replenishment and the 5 second slow-reader rule.
4. Chromium pseudo-header ordering and deterministic request-header ordering.
5. Chromium's HPACK pseudo-header indexing policy and peer-controlled encoder
   table size.
6. Chromium-compatible RFC 7540 priority data in initial HEADERS frames and the
   associated dependency tree.
7. Chromium's 10 second idle preface PING before subsequent HEADERS or DATA.
8. Chromium low-entropy client hints and configurable `Accept-Language` on
   requests, plus navigation fetch metadata, `Accept`, `Priority`, and
   `Upgrade-Insecure-Requests` on POST, CONNECT, and explicitly marked
   navigation requests.

The pinned values are:

| Profile | SETTINGS_HEADER_TABLE_SIZE | SETTINGS_INITIAL_WINDOW_SIZE | Session receive window | SETTINGS_MAX_HEADER_LIST_SIZE |
|---|---:|---:|---:|---:|
| Default Chrome profile | 64 KiB | 6 MiB | 15 MiB | 256 KiB |

Chromium omits settings equal to their protocol defaults and may add a GREASE
setting or use PRIORITY_UPDATE when the corresponding Chromium feature flags are
enabled. Those features are disabled by the pinned network-stack configuration
used by this profile.

To restore the legacy Go wire behavior:

```go
transport := &http2.Transport{
	DisableChromeFingerprint: true,
}
```

`http.Request.Header` is a map, so it cannot retain the original header order.
The transport uses a common Chromium navigation order for known headers and a
stable case-insensitive order for the remainder. Applications that need exact
ordering can attach per-request metadata. `RequestOptions.Priority` overrides
the transport-level priority:

```go
transport := &http2.Transport{
	DefaultRequestPriority: http2.RequestPriorityHighest,
}
```

The zero value of `DefaultRequestPriority` selects Chromium's
`RequestPriorityLowest`. Setting HIGHEST changes the fingerprint and is not the
Chromium default.

Regular CONNECT requests receive a platform-specific Chrome 158 user agent by
default. `Transport.DefaultConnectUserAgent` overrides it; an explicit empty
`User-Agent` header disables it for one request.

All requests receive Chromium's low-entropy client hints and a default
`Accept-Language` when the caller did not provide those headers.
`Transport.DefaultAcceptLanguage` changes the language value; an explicit empty
`Accept-Language` header disables it for one request.

POST and CONNECT requests also receive the Chromium 158 navigation values below.
CONNECT deliberately uses the same regular-header profile as POST so tunnel
traffic has a POST-like header set. GET and other methods do not infer a
navigation context from the method alone. For a top-level GET navigation, set
`RequestOptions.ChromeProfile` to `ChromeRequestProfileNavigation` or merge
`ChromeNavigationHeaders()` into the request.

| Header | Value |
|---|---|
| `Sec-CH-UA` | `"Not.A/Brand";v="24", "Chromium";v="158"` |
| `Sec-CH-UA-Mobile` | `?0` |
| `Sec-CH-UA-Platform` | `"Linux"`, `"macOS"`, or `"Windows"` |
| `Accept-Language` | `en-US,en;q=0.9` |
| `Upgrade-Insecure-Requests` | `1` |
| `Sec-Fetch-Site` | `none` |
| `Sec-Fetch-Mode` | `navigate` |
| `Sec-Fetch-User` | `?1` |
| `Sec-Fetch-Dest` | `document` |
| `Accept` | `text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7` |
| `Priority` | `u=0, i` |

An explicit request header takes precedence, so callers can select a different
navigation type without disabling the rest of the profile.
`ChromeNavigationHeaders` returns an independent copy of the preset for
inspection or for use outside `Transport`. The preset does not change
`RequestPriority`; `Priority` is the RFC 9218 request header, while
`DefaultRequestPriority` controls RFC 7540 HEADERS priority.

```go
ctx := http2.WithRequestOptions(req.Context(), http2.RequestOptions{
	HeaderOrder: []string{
		"sec-ch-ua",
		"sec-ch-ua-mobile",
		"sec-ch-ua-platform",
		"user-agent",
		"accept",
		"accept-encoding",
		"accept-language",
		"cookie",
	},
	Priority:       http2.RequestPriorityHighest,
	ChromeProfile: http2.ChromeRequestProfileNavigation,
})
req = req.WithContext(ctx)
```

The profile must move together with the pinned Chromium and BoringSSL snapshot.
HTTP/2 ALPS is currently empty, matching the pinned Chromium network session.
