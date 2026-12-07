package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"strings"
)

type headerFlag struct {
	name  string
	value string
}

type headerFlags []headerFlag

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
	*h = append(*h, headerFlag{name: name, value: strings.TrimSpace(val)})
	return nil
}

type requestSpec struct {
	method      string
	target      *url.URL
	header      http.Header
	body        []byte
	contentType string
	auth        string
}

type jsonFields map[string]json.RawMessage

func parseRequest(opts options, args []string, stdin io.Reader) (*requestSpec, error) {
	if len(args) == 0 {
		return nil, errors.New("URL is required")
	}

	method := strings.TrimSpace(opts.method)
	if method == "" && len(args) >= 2 && isHTTPMethod(args[0]) {
		method = strings.ToUpper(args[0])
		args = args[1:]
	}
	if len(args) == 0 {
		return nil, errors.New("URL is required")
	}
	target, err := parseTargetURL(args[0])
	if err != nil {
		return nil, err
	}

	spec := &requestSpec{
		method: strings.ToUpper(method),
		target: target,
		header: make(http.Header),
		auth:   opts.auth,
	}
	jsonBody := make(jsonFields)
	formBody := make(url.Values)
	query := target.Query()
	var rawBody []byte
	var rawBodySet bool

	for _, item := range args[1:] {
		switch {
		case strings.HasPrefix(item, "@"):
			if rawBodySet {
				return nil, errors.New("multiple raw body items")
			}
			rawBody, err = readBodyFile(strings.TrimPrefix(item, "@"), stdin)
			if err != nil {
				return nil, err
			}
			rawBodySet = true
		case strings.Contains(item, ":="):
			name, value, _ := strings.Cut(item, ":=")
			if err := addJSONField(jsonBody, name, value, true); err != nil {
				return nil, err
			}
		case strings.Contains(item, "=="):
			name, value, _ := strings.Cut(item, "==")
			if name == "" {
				return nil, fmt.Errorf("invalid query item %q", item)
			}
			query.Add(name, value)
		case isHeaderItem(item):
			name, value, _ := strings.Cut(item, ":")
			name = strings.TrimSpace(name)
			value = strings.TrimSpace(value)
			if name == "" {
				return nil, fmt.Errorf("invalid header item %q", item)
			}
			if strings.HasPrefix(value, "@") {
				data, err := readBodyFile(strings.TrimPrefix(value, "@"), stdin)
				if err != nil {
					return nil, err
				}
				value = string(data)
			}
			spec.header.Add(name, value)
		case strings.Contains(item, "="):
			name, value, _ := strings.Cut(item, "=")
			if name == "" {
				return nil, fmt.Errorf("invalid data item %q", item)
			}
			if opts.form {
				formBody.Add(name, value)
			} else if err := addJSONField(jsonBody, name, value, false); err != nil {
				return nil, err
			}
		case strings.Contains(item, "@"):
			name, filename, _ := strings.Cut(item, "@")
			data, err := readBodyFile(filename, stdin)
			if err != nil {
				return nil, err
			}
			if opts.form {
				formBody.Add(name, string(data))
			} else if err := addJSONField(jsonBody, name, string(data), false); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unsupported request item %q", item)
		}
	}
	target.RawQuery = query.Encode()

	switch {
	case rawBodySet && (len(jsonBody) > 0 || len(formBody) > 0):
		return nil, errors.New("raw body cannot be combined with JSON or form fields")
	case rawBodySet:
		spec.body = rawBody
	case opts.form:
		spec.body = []byte(formBody.Encode())
		if len(formBody) > 0 {
			spec.contentType = "application/x-www-form-urlencoded"
		}
	case len(jsonBody) > 0:
		data, err := json.MarshalIndent(jsonBody, "", "  ")
		if err != nil {
			return nil, err
		}
		spec.body = append(data, '\n')
		spec.contentType = "application/json"
	}

	if opts.body != "" {
		if rawBodySet || len(jsonBody) > 0 || len(formBody) > 0 {
			return nil, errors.New("-d cannot be combined with body items")
		}
		if strings.HasPrefix(opts.body, "@") {
			spec.body, err = readBodyFile(strings.TrimPrefix(opts.body, "@"), stdin)
			if err != nil {
				return nil, err
			}
		} else {
			spec.body = []byte(opts.body)
		}
	}
	if spec.contentType == "" && len(spec.body) > 0 && json.Valid(spec.body) {
		spec.contentType = "application/json"
	}
	if spec.contentType != "" && spec.header.Get("Content-Type") == "" {
		spec.header.Set("Content-Type", spec.contentType)
	}
	if strings.HasPrefix(spec.header.Get("Content-Type"), "application/json") &&
		spec.header.Get("Accept") == "" {
		spec.header.Set("Accept", "application/json, */*;q=0.5")
	}
	for _, item := range opts.headers {
		spec.header.Add(item.name, item.value)
	}

	if spec.method == "" {
		if len(spec.body) > 0 {
			spec.method = http.MethodPost
		} else {
			spec.method = http.MethodGet
		}
	}
	return spec, nil
}

func addJSONField(fields jsonFields, name, value string, raw bool) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("JSON field name must not be empty")
	}
	if raw {
		if !json.Valid([]byte(value)) {
			return fmt.Errorf("JSON field %q has invalid raw JSON value", name)
		}
		fields[name] = json.RawMessage(value)
		return nil
	}
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	fields[name] = data
	return nil
}

func readBodyFile(filename string, stdin io.Reader) ([]byte, error) {
	if filename == "" || filename == "-" {
		if stdin == nil {
			stdin = os.Stdin
		}
		return io.ReadAll(stdin)
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", filename, err)
	}
	return data, nil
}

func parseTargetURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	target, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if target.Scheme != "https" {
		return nil, errors.New("only HTTPS URLs are supported")
	}
	if target.Host == "" {
		return nil, errors.New("URL host is required")
	}
	target.Fragment = ""
	return target, nil
}

func isHTTPMethod(value string) bool {
	switch strings.ToUpper(value) {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodConnect:
		return true
	}
	if value == "" {
		return false
	}
	for _, char := range value {
		if char < 'A' || char > 'Z' {
			return false
		}
	}
	return true
}

func isHeaderItem(item string) bool {
	colon := strings.IndexByte(item, ':')
	if colon <= 0 {
		return false
	}
	equal := strings.IndexByte(item, '=')
	return equal < 0 || colon < equal
}

func (s *requestSpec) newHTTPRequest(ctx context.Context) (*http.Request, error) {
	var body io.Reader
	if len(s.body) > 0 {
		body = bytes.NewReader(s.body)
	}
	req, err := http.NewRequestWithContext(ctx, s.method, s.target.String(), body)
	if err != nil {
		return nil, err
	}
	for name, values := range s.header {
		if strings.EqualFold(name, "Host") {
			if len(values) > 0 {
				req.Host = values[len(values)-1]
			}
			continue
		}
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	if req.Host == "" {
		req.Host = req.URL.Host
	}
	if s.auth != "" {
		user, password, ok := strings.Cut(s.auth, ":")
		if !ok {
			return nil, errors.New("--auth must be in 'user:password' form")
		}
		req.SetBasicAuth(user, password)
	}
	return req, nil
}

func responseContentType(header http.Header) (mediaType string, params map[string]string) {
	value := header.Get("Content-Type")
	if value == "" {
		return "", nil
	}
	mediaType, params, err := mime.ParseMediaType(value)
	if err != nil {
		return "", nil
	}
	return mediaType, params
}

func isJSONContentType(header http.Header) bool {
	mediaType, _ := responseContentType(header)
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

func isTextContentType(header http.Header) bool {
	mediaType, _ := responseContentType(header)
	if strings.HasPrefix(mediaType, "text/") {
		return true
	}
	switch mediaType {
	case "application/json", "application/xml", "application/javascript",
		"application/x-www-form-urlencoded", "application/graphql":
		return true
	default:
		return strings.HasSuffix(mediaType, "+json") || strings.HasSuffix(mediaType, "+xml")
	}
}
