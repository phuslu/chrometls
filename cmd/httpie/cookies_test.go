package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCookieJarMergePreservesUnrelatedEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cookies.txt")
	initial := strings.Join([]string{
		netscapeCookieHeader,
		"# user comment",
		".example.com\tTRUE\t/\tFALSE\t0\tsid\told",
		".example.com\tTRUE\t/\tFALSE\t0\tkeep\tunchanged",
		"#HttpOnly_other.test\tFALSE\t/\tTRUE\t0\tauth\ttoken",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	jar, err := loadCookieJar(path)
	if err != nil {
		t.Fatal(err)
	}
	added, updated := jar.merge([]cookieRecord{{
		Domain:   "example.com",
		Path:     "/",
		Name:     "sid",
		Value:    "new",
		HostOnly: false,
	}})
	if added != 0 || updated != 1 {
		t.Fatalf("merge counts = (%d, %d), want (0, 1)", added, updated)
	}
	if err := jar.save(); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{"# user comment", "keep\tunchanged", "sid\tnew", "#HttpOnly_other.test"} {
		if !strings.Contains(text, want) {
			t.Fatalf("saved cookies do not contain %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "sid\told") {
		t.Fatalf("old cookie was not replaced:\n%s", text)
	}

	reloaded, err := loadCookieJar(path)
	if err != nil {
		t.Fatal(err)
	}
	got := cookieValues(reloaded.Cookies(mustURL(t, "https://sub.example.com/")))
	if got["sid"] != "new" || got["keep"] != "unchanged" {
		t.Fatalf("reloaded cookies = %#v", got)
	}
	got = cookieValues(reloaded.Cookies(mustURL(t, "https://other.test/")))
	if got["auth"] != "token" {
		t.Fatalf("HttpOnly cookie = %#v", got)
	}
}

func TestCookieJarSetCookiesAndExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cookies.txt")
	jar, err := loadCookieJar(path)
	if err != nil {
		t.Fatal(err)
	}
	target := mustURL(t, "https://api.example.com/v1/login")
	jar.SetCookies(target, []*http.Cookie{
		{Name: "host", Value: "one", Path: "/", Secure: true},
		{Name: "domain", Value: "two", Domain: ".example.com", Path: "/v1"},
		{Name: "temporary", Value: "three", Path: "/", MaxAge: 60},
	})
	jar.SetCookies(target, []*http.Cookie{{Name: "host", Value: "replaced", Path: "/", Secure: true}})
	jar.SetCookies(target, []*http.Cookie{{Name: "temporary", Path: "/", MaxAge: -1}})
	if err := jar.save(); err != nil {
		t.Fatal(err)
	}

	reloaded, err := loadCookieJar(path)
	if err != nil {
		t.Fatal(err)
	}
	got := cookieValues(reloaded.Cookies(target))
	if got["host"] != "replaced" {
		t.Fatalf("host cookie = %q, want replaced", got["host"])
	}
	if got["domain"] != "two" {
		t.Fatalf("domain cookie = %q, want two", got["domain"])
	}
	if _, ok := got["temporary"]; ok {
		t.Fatal("MaxAge=-1 cookie was not removed")
	}
	got = cookieValues(reloaded.Cookies(mustURL(t, "http://api.example.com/v1/login")))
	if _, ok := got["host"]; ok {
		t.Fatal("secure cookie was sent over HTTP")
	}
}

func TestFindChromeCookieDatabases(t *testing.T) {
	root := t.TempDir()
	files := []string{
		filepath.Join(root, "Default", "Network", "Cookies"),
		filepath.Join(root, "Profile 1", "Cookies"),
	}
	for _, filename := range files {
		if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte("database"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	got, err := findChromeCookieDatabases(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("found %d databases, want 2: %#v", len(got), got)
	}
	for _, want := range files {
		absolute, _ := filepath.Abs(want)
		if !containsString(got, absolute) {
			t.Fatalf("database %s missing from %#v", absolute, got)
		}
	}
}

func TestFindDefaultChromeRootFromXDGConfig(t *testing.T) {
	configHome := t.TempDir()
	root := filepath.Join(configHome, "google-chrome")
	cookieDB := filepath.Join(root, "Default", "Network", "Cookies")
	if err := os.MkdirAll(filepath.Dir(cookieDB), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cookieDB, []byte("database"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CHROME_CONFIG_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", configHome)

	got, err := findDefaultChromeRoot()
	if err != nil {
		t.Fatal(err)
	}
	if got != root {
		t.Fatalf("root = %q, want %q", got, root)
	}
}

func TestCookieJarMergeCountsAddsAndUpdates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cookies.txt")
	if err := os.WriteFile(path, []byte(netscapeCookieHeader+"\n"+".example.com\tTRUE\t/\tFALSE\t0\tkeep\tvalue\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	jar, err := loadCookieJar(path)
	if err != nil {
		t.Fatal(err)
	}
	result := syncResult{source: "/profile"}
	added, updated := jar.merge([]cookieRecord{
		{Domain: "example.com", Path: "/", Name: "new", Value: "cookie", HostOnly: false},
		{Domain: "example.com", Path: "/", Name: "keep", Value: "replaced", HostOnly: false},
	})
	result.added, result.updated = added, updated
	if result.added != 1 || result.updated != 1 {
		t.Fatalf("counts = %#v", result)
	}
	if err := jar.save(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "new\tcookie") || !strings.Contains(string(data), "keep\treplaced") {
		t.Fatalf("merged cookies:\n%s", data)
	}
}

func TestChromeLikeHTTP2RequestPersistsCookies(t *testing.T) {
	var seenCookie, seenUA string
	server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCookie = r.Header.Get("Cookie")
		seenUA = r.UserAgent()
		if r.ProtoMajor != 2 {
			t.Errorf("protocol = %s, want HTTP/2", r.Proto)
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "response",
			Value:    "saved",
			Path:     "/",
			Secure:   true,
			HttpOnly: true,
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"ok":true}`)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()

	target, err := url.Parse(server.URL + "/api")
	if err != nil {
		t.Fatal(err)
	}
	cookiePath := filepath.Join(t.TempDir(), "cookies.txt")
	initial := fmt.Sprintf("%s\tFALSE\t/\tTRUE\t0\texisting\tyes\n", target.Hostname())
	if err := os.WriteFile(cookiePath, []byte(netscapeCookieHeader+"\n"+initial), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr strings.Builder
	code := run([]string{
		"-k",
		"--cookies", cookiePath,
		"--print", "b",
		server.URL + "/api",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run exit = %d\nstderr:\n%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "\"ok\": true") {
		t.Fatalf("stdout does not contain pretty JSON:\n%s", stdout.String())
	}
	if !strings.Contains(seenCookie, "existing=yes") {
		t.Fatalf("request Cookie header = %q", seenCookie)
	}
	if !strings.Contains(seenUA, "Chrome/") {
		t.Fatalf("User-Agent = %q, want Chrome", seenUA)
	}

	data, err := os.ReadFile(cookiePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "response\tsaved") {
		t.Fatalf("response cookie was not persisted:\n%s", data)
	}
}

func TestParseRequestHTTPieItems(t *testing.T) {
	spec, err := parseRequest(options{}, []string{
		"POST",
		"example.com/api?old=1",
		"X-Test:yes",
		"name=alice",
		"count:=3",
		"q==hello world",
		"homepage=https://example.com/path",
		"from_file@-",
	}, strings.NewReader("file data"))
	if err != nil {
		t.Fatal(err)
	}
	if spec.method != http.MethodPost {
		t.Fatalf("method = %q", spec.method)
	}
	if got := spec.target.Query().Get("old"); got != "1" {
		t.Fatalf("old query = %q", got)
	}
	if got := spec.target.Query().Get("q"); got != "hello world" {
		t.Fatalf("q query = %q", got)
	}
	if got := spec.header.Get("X-Test"); got != "yes" {
		t.Fatalf("X-Test = %q", got)
	}
	if got := spec.header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	body := string(spec.body)
	for _, want := range []string{
		`"name": "alice"`,
		`"count": 3`,
		`"homepage": "https://example.com/path"`,
		`"from_file": "file data"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("body does not contain %q:\n%s", want, body)
		}
	}

	req, err := spec.newHTTPRequest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if req.Host != "example.com" {
		t.Fatalf("Host = %q", req.Host)
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	target, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func cookieValues(cookies []*http.Cookie) map[string]string {
	values := make(map[string]string, len(cookies))
	for _, cookie := range cookies {
		values[cookie.Name] = cookie.Value
	}
	return values
}

func containsString(values []string, value string) bool {
	for _, existing := range values {
		if existing == value {
			return true
		}
	}
	return false
}
