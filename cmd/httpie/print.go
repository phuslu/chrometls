package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
)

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

func printRequest(w io.Writer, req *http.Request, body []byte, mode printMode, colors colorizer) {
	if mode.contains('H') {
		protocol := "HTTP/2"
		fmt.Fprintf(w, "%s %s %s\n", colors.paint("36", req.Method), req.URL.RequestURI(), protocol)
		fmt.Fprintf(w, "%s: %s\n", colors.paint("38;5;246", "Host"), req.Host)
		names := make([]string, 0, len(req.Header))
		for name := range req.Header {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			for _, value := range req.Header[name] {
				fmt.Fprintf(w, "%s: %s\n", colors.paint("38;5;246", name), value)
			}
		}
		if mode.contains('B') {
			fmt.Fprintln(w)
		}
	}
	if mode.contains('B') && len(body) > 0 {
		_, _ = w.Write(body)
		if body[len(body)-1] != '\n' {
			fmt.Fprintln(w)
		}
	}
	if mode.contains('H') || mode.contains('B') {
		fmt.Fprintln(w)
	}
}

func printResponse(w io.Writer, resp *http.Response, body []byte, bodyWasSaved bool, mode printMode, colors colorizer) {
	if mode.contains('h') {
		status := fmt.Sprintf("HTTP/%d %s", resp.ProtoMajor, resp.Status)
		fmt.Fprintln(w, colors.paint("32", strings.TrimSpace(status)))
		names := make([]string, 0, len(resp.Header))
		for name := range resp.Header {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			for _, value := range resp.Header[name] {
				fmt.Fprintf(w, "%s: %s\n", colors.paint("38;5;246", name), value)
			}
		}
		if mode.contains('b') && !bodyWasSaved {
			fmt.Fprintln(w)
		}
	}
	if !mode.contains('b') || bodyWasSaved || len(body) == 0 {
		return
	}
	printBody(w, resp.Header, body)
}

func printBody(w io.Writer, header http.Header, body []byte) {
	if isJSONContentType(header) {
		var formatted bytes.Buffer
		if err := json.Indent(&formatted, body, "", "  "); err == nil {
			_, _ = w.Write(formatted.Bytes())
			if formatted.Len() == 0 || formatted.Bytes()[formatted.Len()-1] != '\n' {
				fmt.Fprintln(w)
			}
			return
		}
	}
	_, _ = w.Write(body)
	if isTextContentType(header) && body[len(body)-1] != '\n' {
		fmt.Fprintln(w)
	}
}
