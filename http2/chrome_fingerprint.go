// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package http2

import (
	"context"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// ChromeFingerprintVersion is the Chromium version whose HTTP/2 wire behavior
// is implemented by the default client profile.
const ChromeFingerprintVersion = "158.0.8127.108"

var (
	chromeMajorVersion     = parseChromeMajorVersion(ChromeFingerprintVersion)
	chromeUserAgentVersion = strconv.Itoa(chromeMajorVersion) + ".0.0.0"
	chromeDefaultSecCHUA   = chromeSecCHUA(chromeMajorVersion)
	chromeDefaultUA        = buildDefaultChromeUserAgent()
	chromePlatformHeader   = `"` + chromeNavigationPlatform() + `"`

	chromeDefaultHeaderValuesMap       = buildChromeHeaderValues(false, chromeDefaultAcceptLanguage)
	chromeDefaultHeaderValuesNoLangMap = buildChromeHeaderValues(false, "")
	chromeNavHeaderValuesMap           = buildChromeHeaderValues(true, chromeDefaultAcceptLanguage)
	chromeNavHeaderValuesNoLangMap     = buildChromeHeaderValues(true, "")
)

const chromeDefaultAcceptLanguage = "en-US,en;q=0.9"

func parseChromeMajorVersion(version string) int {
	majorStr, _, _ := strings.Cut(version, ".")
	major, err := strconv.Atoi(majorStr)
	if err != nil || major <= 0 {
		panic("http2: invalid ChromeFingerprintVersion: " + version)
	}
	return major
}

// chromeSecCHUA computes Chromium's GREASEd Sec-CH-UA header for a
// Chromium-branded build (2 entries: GREASE brand + "Chromium"), mirroring
// GetGreasedUserAgentBrandVersion() and ShuffleBrandList() in Chromium's
// components/embedder_support/user_agent_utils.cc.
func chromeSecCHUA(major int) string {
	greaseyChars := [...]string{" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"}
	greasedVersions := [...]string{"8", "99", "24"}
	greaseBrand := "Not" + greaseyChars[major%len(greaseyChars)] +
		"A" + greaseyChars[(major+1)%len(greaseyChars)] + "Brand"
	greaseVersion := greasedVersions[major%len(greasedVersions)]

	brands := [2][2]string{
		{greaseBrand, greaseVersion},
		{"Chromium", strconv.Itoa(major)},
	}
	var shuffled [2][2]string
	shuffled[major%2] = brands[0]
	shuffled[(major+1)%2] = brands[1]
	return `"` + shuffled[0][0] + `";v="` + shuffled[0][1] + `", "` +
		shuffled[1][0] + `";v="` + shuffled[1][1] + `"`
}

func buildDefaultChromeUserAgent() string {
	var platform string
	switch runtime.GOOS {
	case "darwin":
		platform = "Macintosh; Intel Mac OS X 10_15_7"
	case "windows":
		platform = "Windows NT 10.0; Win64; x64"
	default:
		// Mirror Chromium 158's GetUnifiedPlatform(): all desktop Linux
		// builds freeze the reduced User-Agent platform token to x86_64.
		platform = "X11; Linux x86_64"
	}
	return "Mozilla/5.0 (" + platform + ") AppleWebKit/537.36 " +
		"(KHTML, like Gecko) Chrome/" + chromeUserAgentVersion + " Safari/537.36"
}

func defaultChromeUserAgent() string {
	return chromeDefaultUA
}

func defaultChromeConnectUserAgent() string {
	return chromeDefaultUA
}

func chromeNavigationPlatform() string {
	switch runtime.GOOS {
	case "darwin":
		return "macOS"
	case "windows":
		return "Windows"
	default:
		return "Linux"
	}
}

func buildChromeHeaderValues(navigation bool, acceptLanguage string) map[string]string {
	values := make(map[string]string, 11)
	values["sec-ch-ua"] = chromeDefaultSecCHUA
	values["sec-ch-ua-mobile"] = "?0"
	values["sec-ch-ua-platform"] = chromePlatformHeader
	if acceptLanguage != "" {
		values["accept-language"] = acceptLanguage
	}
	if navigation {
		values["upgrade-insecure-requests"] = "1"
		values["sec-fetch-site"] = "none"
		values["sec-fetch-mode"] = "navigate"
		values["sec-fetch-user"] = "?1"
		values["sec-fetch-dest"] = "document"
		values["accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"
		values["priority"] = "u=0, i"
	}
	return values
}

func chromeHeaderValues(navigation bool, acceptLanguage string) map[string]string {
	switch acceptLanguage {
	case chromeDefaultAcceptLanguage:
		if navigation {
			return chromeNavHeaderValuesMap
		}
		return chromeDefaultHeaderValuesMap
	case "":
		if navigation {
			return chromeNavHeaderValuesNoLangMap
		}
		return chromeDefaultHeaderValuesNoLangMap
	default:
		return buildChromeHeaderValues(navigation, acceptLanguage)
	}
}

func chromeNavigationHeaderValues() map[string]string {
	return chromeHeaderValues(true, chromeDefaultAcceptLanguage)
}

// ChromeNavigationHeaders returns a copy of the low-entropy client hints,
// navigation fetch metadata, Accept, and Priority values sent by a Chromium
// 158 top-level navigation. It also includes the default Accept-Language and
// Upgrade-Insecure-Requests values. Explicit request headers take precedence
// when this preset is merged into a request.
//
// The returned map includes only values that are safe to apply independently
// of request body encoding and response decompression support.
func ChromeNavigationHeaders() http.Header {
	values := chromeNavigationHeaderValues()
	headers := make(http.Header, len(values))
	for name, value := range values {
		headers.Set(name, value)
	}
	return headers
}

// Chromium 158.0.8127.108 HTTP/2 defaults.
const (
	chromeHeaderTableSize           = 64 << 10
	chromeMaxEncoderHeaderTableSize = 1 << 20
	chromeInitialStreamWindow       = 6 << 20
	chromeInitialSessionWindow      = 15 << 20
	chromeMaxHeaderListSize         = 256 << 10
	chromeDefaultMaxFrameSize       = 16 << 10
	// Chromium caps DATA payloads so the frame header and payload fit in one
	// TLS record: kMaxSpdyFrameChunkSize = 16 KiB - 9.
	chromeMaxDataFramePayload   = chromeDefaultMaxFrameSize - frameHeaderLen
	chromeWindowUpdateDelay     = 5
	chromePrefacePingIdlePeriod = 10
	chromeHungInterval          = 10
)

// RequestPriority controls the RFC 7540 priority carried in the initial
// HEADERS frame when Chrome fingerprinting is enabled.
//
// Chromium's DEFAULT_PRIORITY is RequestPriorityLowest.
type RequestPriority uint8

const (
	// RequestPriorityDefault uses Chromium's DEFAULT_PRIORITY.
	RequestPriorityDefault RequestPriority = iota
	RequestPriorityThrottled
	RequestPriorityIdle
	RequestPriorityLowest
	RequestPriorityLow
	RequestPriorityMedium
	RequestPriorityHighest
)

// ChromeRequestProfile selects request-context headers that cannot be inferred
// from the HTTP method alone.
type ChromeRequestProfile uint8

const (
	// ChromeRequestProfileDefault applies Chromium navigation headers to POST
	// and CONNECT requests. CONNECT deliberately uses the POST-like profile so
	// tunnel traffic does not expose a distinctive header set. GET and other
	// methods receive only low-entropy client hints and the default
	// Accept-Language.
	ChromeRequestProfileDefault ChromeRequestProfile = iota

	// ChromeRequestProfileNavigation applies the complete navigation profile,
	// including for a top-level GET navigation.
	ChromeRequestProfileNavigation

	// ChromeRequestProfileNone disables navigation headers while retaining
	// low-entropy client hints and the default Accept-Language.
	ChromeRequestProfileNone
)

// RequestOptions supplies HTTP/2 metadata that cannot be represented by
// net/http.Request without losing wire-order information.
//
// HeaderOrder lists normal header names in the order in which they should be
// encoded. Names not present in the request are ignored. Headers omitted from
// HeaderOrder are appended in a stable, case-insensitive order.
type RequestOptions struct {
	HeaderOrder   []string
	Priority      RequestPriority
	ChromeProfile ChromeRequestProfile
}

type requestOptionsKey struct{}

// WithRequestOptions returns a context carrying per-request HTTP/2 wire
// options. The request must use the returned context when it is passed to a
// Transport.
func WithRequestOptions(ctx context.Context, opts RequestOptions) context.Context {
	if opts.HeaderOrder != nil {
		opts.HeaderOrder = append([]string(nil), opts.HeaderOrder...)
	}
	return context.WithValue(ctx, requestOptionsKey{}, opts)
}

func requestOptionsFromContext(ctx context.Context) RequestOptions {
	opts, _ := ctx.Value(requestOptionsKey{}).(RequestOptions)
	return opts
}

func (t *Transport) requestPriority(ctx context.Context) RequestPriority {
	opts := requestOptionsFromContext(ctx)
	if opts.Priority != RequestPriorityDefault {
		return opts.Priority
	}
	if t.DefaultRequestPriority != RequestPriorityDefault {
		return t.DefaultRequestPriority
	}
	return RequestPriorityDefault
}

func effectiveRequestPriority(p RequestPriority) RequestPriority {
	if p == RequestPriorityDefault {
		return RequestPriorityLowest
	}
	if p > RequestPriorityHighest {
		return RequestPriorityHighest
	}
	return p
}

func chromePriorityParam(p RequestPriority) PriorityParam {
	p = effectiveRequestPriority(p)
	// Chromium maps RequestPriority 0..5 to SPDY priority 5..0.
	spdyPriority := 5 - int(p-1)
	const steps = float32(255.9) / 7
	weight := int(steps*float32(7-spdyPriority)) + 1
	return PriorityParam{
		Exclusive: true,
		Weight:    uint8(weight - 1),
	}
}

func chromeClientSettings(conf http2Config, maxHeaderListSize uint32) []Setting {
	settings := make([]Setting, 0, 5)
	if conf.MaxDecoderHeaderTableSize != initialHeaderTableSize {
		settings = append(settings, Setting{ID: SettingHeaderTableSize, Val: conf.MaxDecoderHeaderTableSize})
	}
	// Chromium disables server push. ENABLE_PUSH defaults to 1, so zero is
	// always present.
	settings = append(settings, Setting{ID: SettingEnablePush, Val: 0})
	if conf.MaxUploadBufferPerStream != initialWindowSize {
		settings = append(settings, Setting{ID: SettingInitialWindowSize, Val: uint32(conf.MaxUploadBufferPerStream)})
	}
	if conf.MaxReadFrameSize != chromeDefaultMaxFrameSize {
		settings = append(settings, Setting{ID: SettingMaxFrameSize, Val: conf.MaxReadFrameSize})
	}
	if maxHeaderListSize != 0 {
		settings = append(settings, Setting{ID: SettingMaxHeaderListSize, Val: maxHeaderListSize})
	}
	return settings
}

type chromePriorityEntry struct {
	id       uint32
	priority RequestPriority
}

// chromePriorityDependencies mirrors net::Http2PriorityDependencies.
type chromePriorityDependencies struct {
	mu    sync.Mutex
	lists [8][]chromePriorityEntry
	byID  map[uint32]RequestPriority
}

func (d *chromePriorityDependencies) onStreamCreation(id uint32, priority RequestPriority) PriorityParam {
	priority = effectiveRequestPriority(priority)
	spdyPriority := 5 - int(priority-1)

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.byID == nil {
		d.byID = make(map[uint32]RequestPriority)
	}
	var parent uint32
	// Depend on the last stream in the lowest-priority band at least as
	// important as the new stream.
	for i := spdyPriority; i >= 0; i-- {
		if n := len(d.lists[i]); n > 0 {
			parent = d.lists[i][n-1].id
			break
		}
	}
	d.lists[spdyPriority] = append(d.lists[spdyPriority], chromePriorityEntry{id: id, priority: priority})
	d.byID[id] = priority

	p := chromePriorityParam(priority)
	p.StreamDep = parent
	return p
}

func (d *chromePriorityDependencies) onStreamDestruction(id uint32) {
	d.mu.Lock()
	defer d.mu.Unlock()
	priority, ok := d.byID[id]
	if !ok {
		return
	}
	spdyPriority := 5 - int(priority-1)
	list := d.lists[spdyPriority]
	for i := range list {
		if list[i].id == id {
			copy(list[i:], list[i+1:])
			list[len(list)-1] = chromePriorityEntry{}
			d.lists[spdyPriority] = list[:len(list)-1]
			break
		}
	}
	delete(d.byID, id)
}

// chromeDefaultHeaderOrder is the common order used by a Chromium navigation.
// Callers needing request-specific fidelity should provide RequestOptions.HeaderOrder.
var chromeDefaultHeaderOrder = []string{
	"sec-ch-ua",
	"sec-ch-ua-mobile",
	"sec-ch-ua-platform",
	"upgrade-insecure-requests",
	"user-agent",
	"accept",
	"sec-fetch-site",
	"sec-fetch-mode",
	"sec-fetch-user",
	"sec-fetch-dest",
	"referer",
	"authorization",
	"cookie",
	"accept-encoding",
	"accept-language",
	"priority",
	"content-type",
	"content-length",
	"origin",
	"range",
	"if-match",
	"if-modified-since",
	"if-none-match",
	"if-range",
	"if-unmodified-since",
}
