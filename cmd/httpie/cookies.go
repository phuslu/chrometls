package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/browserutils/kooky/browser/chrome"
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

func (j *cookieJar) merge(records []cookieRecord) (added, updated int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, record := range records {
		key := record.key()
		if _, exists := j.records[key]; exists {
			updated++
		} else {
			added++
		}
		record.order = j.next
		j.next++
		j.records[key] = record
	}
	return added, updated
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

type syncResult struct {
	total   int
	added   int
	updated int
	source  string
}

func syncChromeCookies(ctx context.Context, jar *cookieJar, requestedDir string, warningWriter io.Writer) (syncResult, error) {
	var root string
	var err error
	if requestedDir != "" {
		root, err = expandHome(requestedDir)
		if err != nil {
			return syncResult{}, err
		}
	} else {
		root, err = findDefaultChromeRoot()
		if err != nil {
			return syncResult{}, err
		}
	}
	databaseFiles, err := findChromeCookieDatabases(root)
	if err != nil {
		return syncResult{}, err
	}
	if len(databaseFiles) == 0 {
		return syncResult{}, fmt.Errorf("no Chrome Cookies database found under %s", root)
	}

	var result syncResult
	result.source = root
	for _, filename := range databaseFiles {
		cookies, readErr := chrome.ReadCookies(ctx, filename)
		if readErr != nil && len(cookies) == 0 {
			return syncResult{}, fmt.Errorf("%s: %w", filename, readErr)
		}
		if readErr != nil && warningWriter != nil {
			fmt.Fprintf(warningWriter, "Warning: Chrome cookie read was partial for %s: %v\n", filename, readErr)
		}
		var records []cookieRecord
		for _, cookie := range cookies {
			if cookie == nil || cookie.Name == "" {
				continue
			}
			if !cookie.Expires.IsZero() && !cookie.Expires.After(time.Now()) {
				continue
			}
			domain := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(cookie.Domain)), ".")
			if domain == "" || cookie.Path == "" {
				continue
			}
			record := cookieRecord{
				Domain:   domain,
				Path:     cookie.Path,
				Secure:   cookie.Secure,
				Expires:  cookie.Expires,
				Name:     cookie.Name,
				Value:    cookie.Value,
				HTTPOnly: cookie.HttpOnly,
				HostOnly: !strings.HasPrefix(cookie.Domain, "."),
			}
			records = append(records, record)
		}
		added, updated := jar.merge(records)
		result.total += len(records)
		result.added += added
		result.updated += updated
	}
	return result, nil
}

func expandHome(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "~" || strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		if path == "~" {
			return home, nil
		}
		return filepath.Join(home, path[2:]), nil
	}
	return path, nil
}

func findDefaultChromeRoot() (string, error) {
	candidates := chromeRootCandidates()
	var existing []string
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			files, findErr := findChromeCookieDatabases(candidate)
			if findErr == nil && len(files) > 0 {
				return candidate, nil
			}
			existing = append(existing, candidate)
		}
	}
	if len(existing) == 0 {
		return "", fmt.Errorf("Chrome user directory not found; tried %s", strings.Join(candidates, ", "))
	}
	return "", fmt.Errorf("Chrome user directory exists but contains no Cookies database: %s", strings.Join(existing, ", "))
}

func chromeRootCandidates() []string {
	home, _ := os.UserHomeDir()
	var roots []string
	switch runtime.GOOS {
	case "darwin":
		roots = append(roots,
			filepath.Join(home, "Library", "Application Support", "Google", "Chrome"),
			filepath.Join(home, "Library", "Application Support", "Google", "Chrome Canary"),
			filepath.Join(home, "Library", "Application Support", "Chromium"),
		)
	case "windows":
		for _, base := range []string{os.Getenv("LOCALAPPDATA"), os.Getenv("APPDATA")} {
			if base == "" {
				continue
			}
			roots = append(roots,
				filepath.Join(base, "Google", "Chrome", "User Data"),
				filepath.Join(base, "Google", "Chrome SxS", "User Data"),
				filepath.Join(base, "Chromium", "User Data"),
			)
		}
	default:
		configHome := os.Getenv("CHROME_CONFIG_HOME")
		if configHome == "" {
			configHome = os.Getenv("XDG_CONFIG_HOME")
		}
		if configHome == "" && home != "" {
			configHome = filepath.Join(home, ".config")
		}
		if configHome != "" {
			roots = append(roots,
				filepath.Join(configHome, "google-chrome"),
				filepath.Join(configHome, "google-chrome-beta"),
				filepath.Join(configHome, "google-chrome-unstable"),
				filepath.Join(configHome, "chromium"),
			)
		}
	}
	return roots
}

func findChromeCookieDatabases(root string) ([]string, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		if info.Mode().IsRegular() && strings.EqualFold(filepath.Base(root), "Cookies") {
			return []string{root}, nil
		}
		return nil, fmt.Errorf("%s is not a Chrome user directory or Cookies database", root)
	}

	var files []string
	add := func(path string) {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			return
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			absolute = path
		}
		for _, existing := range files {
			if existing == absolute {
				return
			}
		}
		files = append(files, absolute)
	}
	add(filepath.Join(root, "Network", "Cookies"))
	add(filepath.Join(root, "Cookies"))

	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, k int) bool { return entries[i].Name() < entries[k].Name() })
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() == "Network" {
			continue
		}
		profileDir := filepath.Join(root, entry.Name())
		add(filepath.Join(profileDir, "Network", "Cookies"))
		add(filepath.Join(profileDir, "Cookies"))
	}
	sort.Strings(files)
	return files, nil
}
