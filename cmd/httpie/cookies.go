package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

const netscapeCookieHeader = "# HTTP Cookie File"

type cookieRecord struct {
	Domain   string
	Path     string
	Secure   bool
	Expires  time.Time
	Name     string
	Value    string
	HTTPOnly bool
	HostOnly bool
	order    int
}

func (c cookieRecord) key() string {
	return strings.ToLower(c.Domain) + "\x00" + c.Path + "\x00" + c.Name + "\x00" + strconv.FormatBool(c.HostOnly)
}

type cookieJar struct {
	mu      sync.Mutex
	path    string
	records map[string]cookieRecord
	extras  []string
	next    int
}

func loadCookieJar(path string) (*cookieJar, error) {
	jar := &cookieJar{
		path:    path,
		records: make(map[string]cookieRecord),
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return jar, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "#HttpOnly_") {
			if line != netscapeCookieHeader && line != "# HTTP Cookie File" && line != "# Netscape HTTP Cookie File" {
				jar.extras = append(jar.extras, line)
			}
			continue
		}
		record, ok := parseNetscapeLine(line)
		if !ok {
			jar.extras = append(jar.extras, line)
			continue
		}
		record.order = jar.next
		jar.next++
		jar.records[record.key()] = record
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return jar, nil
}

func parseNetscapeLine(line string) (cookieRecord, bool) {
	httpOnly := false
	if strings.HasPrefix(line, "#HttpOnly_") {
		httpOnly = true
		line = strings.TrimPrefix(line, "#HttpOnly_")
	}
	fields := strings.Split(line, "\t")
	if len(fields) != 7 {
		return cookieRecord{}, false
	}
	domain := strings.ToLower(strings.TrimSpace(fields[0]))
	if domain == "" {
		return cookieRecord{}, false
	}
	hostOnly := !strings.HasPrefix(domain, ".") && !strings.EqualFold(fields[1], "TRUE")
	domain = strings.TrimPrefix(domain, ".")
	if domain == "" || fields[3] == "" || fields[5] == "" {
		return cookieRecord{}, false
	}
	expiresUnix, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil {
		return cookieRecord{}, false
	}
	var expires time.Time
	if expiresUnix != 0 {
		expires = time.Unix(expiresUnix, 0)
	}
	path := fields[2]
	if path == "" {
		path = "/"
	}
	return cookieRecord{
		Domain:   domain,
		Path:     path,
		Secure:   strings.EqualFold(fields[3], "TRUE"),
		Expires:  expires,
		Name:     fields[5],
		Value:    fields[6],
		HTTPOnly: httpOnly,
		HostOnly: hostOnly,
	}, true
}

func (j *cookieJar) Cookies(target *url.URL) []*http.Cookie {
	j.mu.Lock()
	defer j.mu.Unlock()

	now := time.Now()
	host := strings.ToLower(target.Hostname())
	requestPath := target.Path
	if requestPath == "" {
		requestPath = "/"
	}
	secureScheme := target.Scheme == "https"
	records := make([]cookieRecord, 0, len(j.records))
	for _, record := range j.records {
		if !record.Expires.IsZero() && !record.Expires.After(now) {
			continue
		}
		if record.Secure && !secureScheme {
			continue
		}
		if !cookieDomainMatch(host, record.Domain, record.HostOnly) {
			continue
		}
		if !cookiePathMatch(requestPath, record.Path) {
			continue
		}
		records = append(records, record)
	}
	sort.Slice(records, func(i, k int) bool {
		if len(records[i].Path) != len(records[k].Path) {
			return len(records[i].Path) > len(records[k].Path)
		}
		return records[i].order < records[k].order
	})

	cookies := make([]*http.Cookie, 0, len(records))
	for _, record := range records {
		cookies = append(cookies, &http.Cookie{
			Name:     record.Name,
			Value:    record.Value,
			Path:     record.Path,
			Domain:   record.Domain,
			Expires:  record.Expires,
			Secure:   record.Secure,
			HttpOnly: record.HTTPOnly,
		})
	}
	return cookies
}

func (j *cookieJar) SetCookies(target *url.URL, cookies []*http.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()

	now := time.Now()
	host := strings.ToLower(target.Hostname())
	for _, cookie := range cookies {
		if cookie == nil || cookie.Name == "" {
			continue
		}
		expired := (cookie.MaxAge < 0) ||
			(cookie.MaxAge == 0 && !cookie.Expires.IsZero() && !cookie.Expires.After(now))
		record := cookieRecord{
			Domain:   host,
			Path:     defaultCookiePath(target.Path),
			Name:     cookie.Name,
			Value:    cookie.Value,
			Secure:   cookie.Secure,
			HTTPOnly: cookie.HttpOnly,
			HostOnly: true,
		}
		if cookie.Path != "" {
			record.Path = cookie.Path
		}
		if cookie.Domain != "" {
			domain := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(cookie.Domain)), ".")
			if !validResponseCookieDomain(host, domain) {
				continue
			}
			record.Domain = domain
			record.HostOnly = false
		}
		switch {
		case cookie.MaxAge > 0:
			record.Expires = now.Add(time.Duration(cookie.MaxAge) * time.Second)
		case !cookie.Expires.IsZero():
			record.Expires = cookie.Expires
		}
		if expired {
			delete(j.records, record.key())
			continue
		}
		record.order = j.next
		j.next++
		j.records[record.key()] = record
	}
}

func defaultCookiePath(requestPath string) string {
	if requestPath == "" || !strings.HasPrefix(requestPath, "/") {
		return "/"
	}
	index := strings.LastIndex(requestPath, "/")
	if index <= 0 {
		return "/"
	}
	return requestPath[:index]
}

func validResponseCookieDomain(host, domain string) bool {
	if domain == "" || !cookieDomainMatch(host, domain, false) {
		return false
	}
	if net.ParseIP(host) != nil {
		return domain == host
	}
	suffix, _ := publicsuffix.PublicSuffix(domain)
	return suffix != "" && suffix != domain
}

func cookieDomainMatch(host, domain string, hostOnly bool) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	domain = strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(domain, "."), "."))
	if hostOnly {
		return host == domain
	}
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func cookiePathMatch(requestPath, cookiePath string) bool {
	if cookiePath == "" {
		cookiePath = "/"
	}
	if requestPath == cookiePath {
		return true
	}
	if !strings.HasPrefix(requestPath, cookiePath) {
		return false
	}
	return strings.HasSuffix(cookiePath, "/") ||
		(len(requestPath) > len(cookiePath) && requestPath[len(cookiePath)] == '/')
}

func (j *cookieJar) save() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return writeCookieFile(j.path, j.extras, j.records)
}

func writeCookieFile(path string, extras []string, records map[string]cookieRecord) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	mode := os.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	tmp, err := os.CreateTemp(dir, ".httpie-cookies-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	w := bufio.NewWriter(tmp)
	if _, err := fmt.Fprintln(w, netscapeCookieHeader); err != nil {
		_ = tmp.Close()
		return err
	}
	for _, line := range extras {
		if _, err := fmt.Fprintln(w, line); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	keys := make([]string, 0, len(records))
	for key := range records {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := writeNetscapeCookie(w, records[key]); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := w.Flush(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func writeNetscapeCookie(w io.Writer, record cookieRecord) error {
	if strings.ContainsAny(record.Domain+record.Path+record.Name+record.Value, "\r\n\t") {
		return nil
	}
	domain := record.Domain
	if record.HTTPOnly {
		domain = "#HttpOnly_" + domain
	}
	if !record.HostOnly {
		domain = strings.TrimPrefix(domain, "#HttpOnly_")
		if record.HTTPOnly {
			domain = "#HttpOnly_." + record.Domain
		} else {
			domain = "." + record.Domain
		}
	}
	expires := int64(0)
	if !record.Expires.IsZero() {
		expires = record.Expires.Unix()
	}
	_, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
		domain,
		strings.ToUpper(strconv.FormatBool(!record.HostOnly)),
		record.Path,
		strings.ToUpper(strconv.FormatBool(record.Secure)),
		expires,
		record.Name,
		record.Value,
	)
	return err
}
