// Command httpie is a terminal HTTP client with an HTTPie-style command line.
// Requests use Chrome-like TCP, TLS, and HTTP/2 behavior through chrometls.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const defaultCookiesFile = "cookies.txt"

type options struct {
	method       string
	body         string
	headers      headerFlags
	timeout      time.Duration
	insecure     bool
	cookiesFile  string
	noCookies    bool
	syncChrome   bool
	chromeDir    string
	auth         string
	output       string
	printWhat    string
	headersOnly  bool
	bodyOnly     bool
	quiet        bool
	verbose      bool
	form         bool
	json         bool
	noRedirect   bool
	maxRedirects int
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var opts options
	fs := flag.NewFlagSet("httpie", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.method, "X", "", "request method (default: GET, or POST with data)")
	fs.StringVar(&opts.body, "d", "", "raw request body (use @file to read a file)")
	fs.Var(&opts.headers, "H", "request header in 'Name: value' form (repeatable)")
	fs.DurationVar(&opts.timeout, "timeout", 30*time.Second, "overall request timeout")
	fs.BoolVar(&opts.insecure, "k", false, "skip TLS certificate verification")
	fs.BoolVar(&opts.insecure, "insecure", false, "skip TLS certificate verification")
	fs.StringVar(&opts.cookiesFile, "cookies", defaultCookiesFile, "Netscape cookies file")
	fs.StringVar(&opts.cookiesFile, "cookie-file", defaultCookiesFile, "Netscape cookies file")
	fs.BoolVar(&opts.noCookies, "no-cookies", false, "disable loading and saving cookies")
	fs.BoolVar(&opts.syncChrome, "sync-chrome", false, "merge cookies from the local Chrome user directory")
	fs.BoolVar(&opts.syncChrome, "sync-cookies", false, "alias for --sync-chrome")
	fs.StringVar(&opts.chromeDir, "chrome-dir", "", "Chrome user-data or profile directory to sync (implies --sync-chrome)")
	fs.StringVar(&opts.auth, "a", "", "basic authentication in 'user:password' form")
	fs.StringVar(&opts.auth, "auth", "", "basic authentication in 'user:password' form")
	fs.StringVar(&opts.output, "o", "", "write the response body to a file")
	fs.StringVar(&opts.output, "output", "", "write the response body to a file")
	fs.StringVar(&opts.printWhat, "print", "", "response parts: H=request headers, B=request body, h=response headers, b=response body")
	fs.BoolVar(&opts.headersOnly, "h", false, "print response headers only")
	fs.BoolVar(&opts.bodyOnly, "b", false, "print response body only")
	fs.BoolVar(&opts.quiet, "q", false, "do not print the exchange")
	fs.BoolVar(&opts.verbose, "v", false, "print request and response headers and bodies")
	fs.BoolVar(&opts.json, "j", false, "send data as JSON (the default)")
	fs.BoolVar(&opts.json, "json", false, "send data as JSON (the default)")
	fs.BoolVar(&opts.form, "f", false, "send data as application/x-www-form-urlencoded")
	fs.BoolVar(&opts.form, "form", false, "send data as application/x-www-form-urlencoded")
	fs.BoolVar(&opts.noRedirect, "no-redirect", false, "do not follow redirects")
	fs.IntVar(&opts.maxRedirects, "max-redirects", 10, "maximum redirects to follow")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: httpie [options] [METHOD] URL [ITEM ...]")
		fmt.Fprintln(stderr)
		fmt.Fprintln(stderr, "HTTPS-only HTTP/2 client using Chrome-compatible TCP, TLS, and H2.")
		fmt.Fprintln(stderr, "Items: Name:value, name=value, name:=json, name==query, name@file, @file")
		fmt.Fprintln(stderr)
		fmt.Fprintln(stderr, "Cookies are loaded from and saved to ./cookies.txt by default.")
		fmt.Fprintln(stderr, "Use --sync-chrome to merge local Chrome cookies before requesting, or")
		fmt.Fprintln(stderr, "--chrome-dir DIR to select a Chrome user-data/profile directory.")
		fmt.Fprintln(stderr)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() < 1 {
		fs.Usage()
		return 2
	}
	if opts.timeout <= 0 {
		fmt.Fprintln(stderr, "httpie: --timeout must be positive")
		return 2
	}
	if opts.maxRedirects < 0 {
		fmt.Fprintln(stderr, "httpie: --max-redirects must not be negative")
		return 2
	}
	if opts.json && opts.form {
		fmt.Fprintln(stderr, "httpie: --json and --form are mutually exclusive")
		return 2
	}
	if opts.noCookies && (opts.syncChrome || opts.chromeDir != "") {
		fmt.Fprintln(stderr, "httpie: --no-cookies cannot be combined with Chrome cookie sync")
		return 2
	}
	if opts.auth != "" && !strings.Contains(opts.auth, ":") {
		fmt.Fprintln(stderr, "httpie: --auth must be in 'user:password' form")
		return 2
	}
	if opts.chromeDir != "" {
		opts.syncChrome = true
	}
	printWhat, err := resolvePrintMode(opts)
	if err != nil {
		fmt.Fprintf(stderr, "httpie: %v\n", err)
		return 2
	}

	spec, err := parseRequest(opts, fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "httpie: %v\n", err)
		return 2
	}

	var jar *cookieJar
	if !opts.noCookies {
		jar, err = loadCookieJar(opts.cookiesFile)
		if err != nil {
			fmt.Fprintf(stderr, "httpie: load cookies: %v\n", err)
			return 1
		}
		if opts.syncChrome {
			result, syncErr := syncChromeCookies(context.Background(), jar, opts.chromeDir, stderr)
			if syncErr != nil {
				fmt.Fprintf(stderr, "httpie: sync Chrome cookies: %v\n", syncErr)
				return 1
			}
			if !opts.quiet {
				fmt.Fprintf(stderr, "Synced %d Chrome cookies from %s (%d added, %d updated)\n",
					result.total, result.source, result.added, result.updated)
			}
		}
		if err := jar.save(); err != nil {
			fmt.Fprintf(stderr, "httpie: save cookies: %v\n", err)
			return 1
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), opts.timeout)
	defer cancel()
	req, err := spec.newHTTPRequest(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "httpie: build request: %v\n", err)
		return 1
	}
	req = withChromeRequestProfile(req)

	client, closeClient, err := newHTTPClient(opts, jar)
	if err != nil {
		fmt.Fprintf(stderr, "httpie: initialize Chrome TLS: %v\n", err)
		return 1
	}
	defer closeClient()

	if printWhat.contains('H') || printWhat.contains('B') {
		printRequest(stdout, req, spec.body, printWhat, newColorizer(stdout))
	}
	resp, err := client.Do(req)
	if err != nil {
		if jar != nil {
			_ = jar.save()
		}
		fmt.Fprintf(stderr, "httpie: request failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.TLS == nil || resp.TLS.NegotiatedProtocol != "h2" {
		if jar != nil {
			_ = jar.save()
		}
		fmt.Fprintln(stderr, "httpie: server did not negotiate HTTPS with HTTP/2 (ALPN h2)")
		return 1
	}

	body, err := io.ReadAll(resp.Body)
	if jar != nil {
		if saveErr := jar.save(); err == nil {
			err = saveErr
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "httpie: read response: %v\n", err)
		return 1
	}
	if opts.output != "" {
		if err := os.WriteFile(opts.output, body, 0o600); err != nil {
			fmt.Fprintf(stderr, "httpie: write %s: %v\n", opts.output, err)
			return 1
		}
	}
	printResponse(stdout, resp, body, opts.output != "", printWhat, newColorizer(stdout))
	return 0
}

func resolvePrintMode(opts options) (printMode, error) {
	if opts.quiet {
		return "", nil
	}
	if opts.verbose {
		return "HBhb", nil
	}
	if opts.printWhat != "" {
		mode := printMode(strings.TrimSpace(opts.printWhat))
		if err := mode.validate(); err != nil {
			return "", err
		}
		return mode, nil
	}
	switch {
	case opts.headersOnly && !opts.bodyOnly:
		return "h", nil
	case opts.bodyOnly && !opts.headersOnly:
		return "b", nil
	default:
		return "hb", nil
	}
}

type printMode string

func (m printMode) contains(part byte) bool {
	return strings.ContainsRune(string(m), rune(part))
}

func (m printMode) validate() error {
	for _, part := range m {
		if !strings.ContainsRune("HBhb", part) {
			return fmt.Errorf("invalid --print value %q", m)
		}
	}
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
