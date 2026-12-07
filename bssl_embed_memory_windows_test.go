//go:build windows && (amd64 || arm64)

package chrometls

import (
	"os"
	"testing"
)

func TestEmbeddedMemoryCandidateIsFirst(t *testing.T) {
	candidates := bsslEmbeddedLibraryCandidates()
	if len(candidates) == 0 {
		t.Fatal("no embedded library candidates")
	}
	if candidates[0].key != "embedded:memory" {
		t.Fatalf("first embedded candidate = %q, want embedded:memory", candidates[0].key)
	}
	prepared, err := candidates[0].prepare()
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.bsslClose()
	if prepared.open == nil {
		t.Fatal("memory candidate has no open function")
	}
	if prepared.path != "memory:embedded" {
		t.Fatalf("memory candidate path = %q, want memory:embedded", prepared.path)
	}
}

func TestEmbeddedMemoryDLLLoadsWithoutExtraction(t *testing.T) {
	cacheDir := t.TempDir()
	t.Setenv("CHROMETLS_CACHE_DIR", cacheDir)

	candidates := bsslEmbeddedLibraryCandidates()
	lib, err := bsslLoadLibraryCandidate(candidates[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if lib.opened.close != nil {
			lib.opened.close()
		}
	})

	ctx := lib.bsslCtxNew()
	if ctx == 0 {
		t.Fatal("chrome_tls_ctx_new returned a null context")
	}
	t.Cleanup(func() { lib.bsslCtxFree(ctx) })

	conn := lib.bsslConnNew(ctx, "example.com", nil, 0)
	if conn == 0 {
		t.Fatal("chrome_tls_conn_new returned a null connection")
	}
	t.Cleanup(func() { lib.bsslConnFree(conn) })

	if ret := lib.bsslConnHandshake(conn); ret != bsslWantRead {
		t.Fatalf("initial handshake = %d, want CHROME_TLS_WANT_READ (%d)", ret, bsslWantRead)
	}

	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("memory loading wrote files: %v", entries)
	}
}
