// Command httpstat measures an HTTPS request over Chrome-like TCP, TLS, and
// HTTP/2 connections. Its terminal report follows reorx/httpstat (MIT).
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/phuslu/chrometls"
	"github.com/phuslu/chrometls/http2"
)

const maxRedirects = 5

var errRedirect = errors.New("redirects must use HTTPS")

type timing struct {
	mu         sync.Mutex
	remoteAddr string
	localAddr  string
	start      time.Time
	dnsEnd     time.Time
	tcpEnd     time.Time
	tlsEnd     time.Time
	waitEnd    time.Time
}

type report struct {
	dns           time.Duration
	connect       time.Duration
	tls           time.Duration
	server        time.Duration
	transfer      time.Duration
	nameLookup    time.Duration
	initialConn   time.Duration
	pretransfer   time.Duration
	startTransfer time.Duration
	total         time.Duration
	remoteAddr    string
	localAddr     string
}

func (t *timing) report(now time.Time) report {
	t.mu.Lock()
	defer t.mu.Unlock()

	nameLookup := elapsed(t.start, t.dnsEnd)
	initialConn := elapsed(t.start, t.tcpEnd)
	pretransfer := initialConn
	if !t.tlsEnd.IsZero() {
		pretransfer = elapsed(t.start, t.tlsEnd)
	}
	startTransfer := pretransfer
	if !t.waitEnd.IsZero() {
		startTransfer = elapsed(t.start, t.waitEnd)
	}
	total := elapsed(t.start, now)
	if total < startTransfer {
		total = startTransfer
	}

	return report{
		dns:           nameLookup,
		connect:       between(initialConn, nameLookup),
		tls:           between(pretransfer, initialConn),
		server:        between(startTransfer, pretransfer),
		transfer:      between(total, startTransfer),
		nameLookup:    nameLookup,
		initialConn:   initialConn,
		pretransfer:   pretransfer,
		startTransfer: startTransfer,
		total:         total,
		remoteAddr:    t.remoteAddr,
		localAddr:     t.localAddr,
	}
}

type traceSet struct {
	mu      sync.Mutex
	current *timing
	traces  []*timing
}

func (s *traceSet) clientTrace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		GetConn: func(string) {
			s.mu.Lock()
			s.current = &timing{start: time.Now()}
			s.mu.Unlock()
		},
		GotConn: func(info httptrace.GotConnInfo) {
			s.mu.Lock()
			if info.Reused || s.current == nil {
				s.current = &timing{start: time.Now()}
			}
			if info.Conn != nil {
				s.current.mu.Lock()
				s.current.remoteAddr = info.Conn.RemoteAddr().String()
				s.current.localAddr = info.Conn.LocalAddr().String()
				s.current.mu.Unlock()
			}
			s.traces = append(s.traces, s.current)
			s.mu.Unlock()
		},
		DNSDone: func(httptrace.DNSDoneInfo) {
			s.update(func(t *timing) { t.dnsEnd = time.Now() })
		},
		ConnectDone: func(_, _ string, _ error) {
			s.update(func(t *timing) { t.tcpEnd = time.Now() })
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
			s.update(func(t *timing) { t.tlsEnd = time.Now() })
		},
		GotFirstResponseByte: func() {
			s.update(func(t *timing) { t.waitEnd = time.Now() })
		},
	}
}

func (s *traceSet) update(fn func(*timing)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current != nil {
		s.current.mu.Lock()
		fn(s.current)
		s.current.mu.Unlock()
	}
}

func (s *traceSet) snapshot(now time.Time) []*timing {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*timing(nil), s.traces...)
}

func elapsed(start, end time.Time) time.Duration {
	if start.IsZero() || end.IsZero() || end.Before(start) {
		return 0
	}
	return end.Sub(start)
}

func between(end, start time.Duration) time.Duration {
	if end <= start {
		return 0
	}
	return end - start
}

type options struct {
	method   string
	rawURL   string
	body     string
	headers  headerFlags
	timeout  time.Duration
	insecure bool
	verbose  bool
}

type response struct {
	statusLine string
	header     http.Header
	body       string
	traces     []*timing
}

func (r *response) report(now time.Time) report {
	if len(r.traces) == 0 {
		return report{}
	}
	return r.traces[len(r.traces)-1].report(now)
}

func request(ctx context.Context, opts options) (*response, error) {
	target, err := parseURL(opts.rawURL)
	if err != nil {
		return nil, err
	}

	var body io.Reader
	if opts.body != "" {
		body = strings.NewReader(opts.body)
	}
	req, err := http.NewRequestWithContext(ctx, opts.method, target, body)
	if err != nil {
		return nil, err
	}
	for _, h := range opts.headers {
		if strings.EqualFold(h.name, "Host") {
			req.Host = h.value
		} else {
			req.Header.Add(h.name, h.value)
		}
	}

	traces := new(traceSet)
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), traces.clientTrace()))
	req = req.WithContext(http2.WithRequestOptions(req.Context(), http2.RequestOptions{
		ChromeProfile: http2.ChromeRequestProfileNavigation,
	}))

	rawDialer := &net.Dialer{
		Timeout:   opts.timeout,
		KeepAlive: -1,
		Control:   chrometls.TCPDialerControl,
	}
	tlsDialer := &chrometls.Dialer{Config: &chrometls.Config{
		NextProtos:         []string{http2.NextProtoTLS},
		InsecureSkipVerify: opts.insecure,
	}}
	if err := tlsDialer.Init(); err != nil {
		return nil, err
	}
	defer tlsDialer.Close()

	transport := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			raw, err := rawDialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				_ = raw.Close()
				return nil, err
			}

			conn, err := tlsDialer.Client(raw, &chrometls.Config{
				ServerName:         host,
				NextProtos:         []string{http2.NextProtoTLS},
				InsecureSkipVerify: opts.insecure,
			})
			if err == nil {
				err = conn.HandshakeContext(ctx)
			}
			trace := httptrace.ContextClientTrace(ctx)
			if trace != nil && trace.TLSHandshakeDone != nil {
				state := tls.ConnectionState{}
				if conn != nil {
					state = conn.TLSConnectionState()
				}
				trace.TLSHandshakeDone(state, err)
			}
			if err != nil {
				_ = raw.Close()
				return nil, err
			}
			if conn.NegotiatedProtocol() != http2.NextProtoTLS {
				_ = conn.Close()
				return nil, fmt.Errorf("server negotiated %q instead of h2", conn.NegotiatedProtocol())
			}
			return conn, nil
		},
		ResponseHeaderTimeout: opts.timeout,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   opts.timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			if req.URL.Scheme != "https" {
				return errRedirect
			}
			return nil
		},
	}
	defer client.CloseIdleConnections()

	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.ProtoMajor != 2 || res.TLS == nil || res.TLS.NegotiatedProtocol != http2.NextProtoTLS {
		return nil, errors.New("request did not use HTTP/2")
	}

	out := &response{
		statusLine: fmt.Sprintf("HTTP/%d %d", res.ProtoMajor, res.StatusCode),
		header:     res.Header.Clone(),
		traces:     traces.snapshot(time.Now()),
	}
	var bodyWriter io.Writer = io.Discard
	var shownBody *bytes.Buffer
	if opts.verbose {
		shownBody = new(bytes.Buffer)
		bodyWriter = shownBody
	}
	_, err = io.Copy(bodyWriter, res.Body)
	if err != nil {
		return nil, err
	}
	if shownBody != nil {
		out.body = shownBody.String()
	}
	return out, nil
}

type colorizer struct {
	enabled bool
}

func newColorizer(w io.Writer) colorizer {
	if _, disabled := os.LookupEnv("NO_COLOR"); disabled {
		return colorizer{}
	}
	f, ok := w.(*os.File)
	if !ok {
		return colorizer{}
	}
	info, err := f.Stat()
	return colorizer{enabled: err == nil && info.Mode()&os.ModeCharDevice != 0}
}

func (c colorizer) paint(code, value string) string {
	if !c.enabled {
		return value
	}
	return "\x1b[" + code + "m" + value + "\x1b[0m"
}

func (c colorizer) green(value string) string {
	return c.paint("32", value)
}

func (c colorizer) cyan(value string) string {
	return c.paint("36", value)
}

func (c colorizer) gray14(value string) string {
	return c.paint("38;5;246", value)
}

func (c colorizer) gray16(value string) string {
	return c.paint("38;5;248", value)
}

func (c colorizer) centered(value string, width int) string {
	if len(value) >= width {
		return c.cyan(value)
	}
	padding := width - len(value)
	left := padding / 2
	return c.cyan(strings.Repeat(" ", left) + value + strings.Repeat(" ", padding-left))
}

func (c colorizer) leftAligned(value string, width int) string {
	if len(value) >= width {
		return c.cyan(value)
	}
	return c.cyan(value + strings.Repeat(" ", width-len(value)))
}

func printResult(w io.Writer, res *response, c colorizer) {
	r := res.report(time.Now())
	printConnection(w, r, c)
	printStatusLine(w, res.statusLine, c)

	names := make([]string, 0, len(res.header))
	for name := range res.header {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, value := range res.header[name] {
			fmt.Fprintf(w, "%s%s\n", c.gray14(strings.ToLower(name)+":"), c.cyan(" "+value))
		}
	}

	fmt.Fprintln(w)
	printTiming(w, r, c)
}

func printConnection(w io.Writer, r report, c colorizer) {
	if r.remoteAddr == "" {
		return
	}
	remoteHost, remotePort := splitAddress(r.remoteAddr)
	fmt.Fprintf(w, "Connected to %s:%s", c.cyan(remoteHost), c.cyan(remotePort))
	if r.localAddr != "" {
		localHost, localPort := splitAddress(r.localAddr)
		fmt.Fprintf(w, " from %s:%s", c.cyan(localHost), c.cyan(localPort))
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w)
}

func splitAddress(addr string) (string, string) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, ""
	}
	return host, port
}

func printStatusLine(w io.Writer, statusLine string, c colorizer) {
	protocol, status, ok := strings.Cut(statusLine, "/")
	if !ok {
		fmt.Fprintln(w, c.cyan(statusLine))
		return
	}
	fmt.Fprintf(w, "%s%s%s\n", c.green(protocol), c.gray14("/"), c.cyan(status))
}

func printTiming(w io.Writer, r report, c colorizer) {
	fmt.Fprintln(w)
	fmt.Fprintln(w, c.gray16("  DNS Lookup   TCP Connection   TLS Handshake   Server Processing   Content Transfer"))
	fmt.Fprintf(w, "[   %s  |     %s    |    %s    |      %s      |      %s     ]\n",
		c.centered(ms(r.dns), 7),
		c.centered(ms(r.connect), 7),
		c.centered(ms(r.tls), 7),
		c.centered(ms(r.server), 7),
		c.centered(ms(r.transfer), 7),
	)
	fmt.Fprintln(w, "             |                |               |                   |                  |")
	fmt.Fprintf(w, "    namelookup:%s        |               |                   |                  |\n",
		c.leftAligned(ms(r.nameLookup), 7))
	fmt.Fprintf(w, "                        connect:%s       |                   |                  |\n",
		c.leftAligned(ms(r.initialConn), 7))
	fmt.Fprintf(w, "                                    pretransfer:%s           |                  |\n",
		c.leftAligned(ms(r.pretransfer), 7))
	fmt.Fprintf(w, "                                                      starttransfer:%s          |\n",
		c.leftAligned(ms(r.startTransfer), 7))
	fmt.Fprintf(w, "                                                                                 total:%s\n",
		c.leftAligned(ms(r.total), 7))
}

func ms(d time.Duration) string {
	return fmt.Sprintf("%.0fms", float64(d)/float64(time.Millisecond))
}

func parseURL(raw string) (string, error) {
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "https" || u.Host == "" {
		return "", errors.New("URL must be an absolute HTTPS URL")
	}
	return u.String(), nil
}

type header struct {
	name  string
	value string
}

type headerFlags []header

func (h *headerFlags) String() string {
	var values []string
	for _, item := range *h {
		values = append(values, item.name+": "+item.value)
	}
	return strings.Join(values, ", ")
}

func (h *headerFlags) Set(value string) error {
	name, val, ok := strings.Cut(value, ":")
	name = strings.TrimSpace(name)
	if !ok || name == "" {
		return errors.New("header must be in 'Name: value' form")
	}
	*h = append(*h, header{name: name, value: strings.TrimSpace(val)})
	return nil
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("httpstat", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts options
	fs.StringVar(&opts.method, "X", http.MethodGet, "request method")
	fs.StringVar(&opts.body, "d", "", "request body")
	fs.Var(&opts.headers, "H", "request header in 'Name: value' form (repeatable)")
	fs.DurationVar(&opts.timeout, "timeout", 10*time.Second, "overall request timeout")
	fs.BoolVar(&opts.insecure, "k", false, "skip TLS certificate verification")
	fs.BoolVar(&opts.insecure, "insecure", false, "skip TLS certificate verification")
	fs.BoolVar(&opts.verbose, "v", false, "include the complete response body")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: httpstat [options] URL")
		fmt.Fprintln(stderr)
		fmt.Fprintln(stderr, "Measures HTTPS over Chrome-like TCP, TLS, and HTTP/2.")
		fmt.Fprintln(stderr)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	if opts.method == "" || opts.timeout <= 0 {
		fmt.Fprintln(stderr, "httpstat: method must be non-empty and timeout must be positive")
		return 2
	}
	opts.rawURL = fs.Arg(0)

	ctx, cancel := context.WithTimeout(context.Background(), opts.timeout)
	defer cancel()
	res, err := request(ctx, opts)
	if err != nil {
		fmt.Fprintf(stderr, "httpstat: %v\n", err)
		return 1
	}

	printResult(stderr, res, newColorizer(stderr))
	if opts.verbose {
		if _, err := io.WriteString(stdout, res.body); err != nil {
			fmt.Fprintf(stderr, "httpstat: %v\n", err)
			return 1
		}
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
