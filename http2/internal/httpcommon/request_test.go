package httpcommon

import (
	"net/http"
	"testing"
)

func TestIsRequestGzipExcludesConnect(t *testing.T) {
	for _, method := range []string{http.MethodConnect, http.MethodHead} {
		if IsRequestGzip(method, http.Header{}, false) {
			t.Fatalf("IsRequestGzip(%q) = true, want false", method)
		}
	}
	if !IsRequestGzip(http.MethodGet, http.Header{}, false) {
		t.Fatal("IsRequestGzip(GET) = false, want true")
	}
}
