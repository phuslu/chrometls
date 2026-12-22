package chrometls

import (
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"
)

const bsslEmbeddedMemfdHelperEnv = "CHROMETLS_EMBEDDED_MEMFD_HELPER"

func TestEmbeddedMemoryCandidateIsFirst(t *testing.T) {
	if !bsslMemoryModuleSupported {
		t.Skip("embedded memory module loading is unsupported")
	}
	candidates := bsslEmbeddedLibraryCandidates()
	if len(candidates) == 0 {
		t.Fatal("no embedded library candidates")
	}
	wantKey := "embedded:memory"
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		wantKey = "embedded:memfd"
	}
	if candidates[0].key != wantKey {
		t.Fatalf("first embedded candidate = %q, want %q", candidates[0].key, wantKey)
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

func TestEmbeddedMemoryLibraryLoadsWithoutExtraction(t *testing.T) {
	if !bsslMemoryModuleSupported {
		t.Skip("embedded memory module loading is unsupported")
	}
	cacheDir := t.TempDir()
	t.Setenv("CHROMETLS_CACHE_DIR", cacheDir)

	candidates := bsslEmbeddedLibraryCandidates()
	if len(candidates) == 0 {
		t.Fatal("no embedded library candidates")
	}
	lib, err := bsslLoadLibraryCandidate(candidates[0])
	if err != nil {
		if runtime.GOOS == "darwin" && strings.Contains(err.Error(), "Rosetta") {
			t.Skip(err)
		}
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

func TestEmbeddedLibraryInstalledWithOriginalName(t *testing.T) {
	library, filename, err := bsslEmbeddedLibraryData()
	if err != nil {
		t.Skip(err)
	}
	digest := sha256.Sum256(library)
	dir := t.TempDir()
	path, err := bsslInstallEmbeddedLibrary(dir, filename, library, digest)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, filename); path != want {
		t.Fatalf("embedded library path = %q, want %q", path, want)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatalf("embedded library mode = %o, want 700", info.Mode().Perm())
	}
}

func TestEmbeddedLibraryReplacesMismatchedFile(t *testing.T) {
	library, filename, err := bsslEmbeddedLibraryData()
	if err != nil {
		t.Skip(err)
	}
	digest := sha256.Sum256(library)
	dir := t.TempDir()
	target := filepath.Join(dir, filename)
	if err := os.WriteFile(target, []byte("stale embedded library"), 0o600); err != nil {
		t.Fatal(err)
	}

	path, err := bsslInstallEmbeddedLibrary(dir, filename, library, digest)
	if err != nil {
		t.Fatal(err)
	}
	if path != target {
		t.Fatalf("embedded library path = %q, want %q", path, target)
	}
	if !bsslFileHasDigest(path, digest) {
		t.Fatal("mismatched embedded library was not replaced")
	}
}

func TestEmbeddedLibraryReusesMatchingFile(t *testing.T) {
	library, filename, err := bsslEmbeddedLibraryData()
	if err != nil {
		t.Skip(err)
	}
	digest := sha256.Sum256(library)
	dir := t.TempDir()
	path, err := bsslInstallEmbeddedLibrary(dir, filename, library, digest)
	if err != nil {
		t.Fatal(err)
	}
	oldTime := time.Unix(1_700_000_000, 0)
	if err := os.Chtimes(path, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	path, err = bsslInstallEmbeddedLibrary(dir, filename, library, digest)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(oldTime) {
		t.Fatalf("matching embedded library was rewritten: modtime = %v, want %v",
			info.ModTime(), oldTime)
	}
}

func TestEmbeddedLibraryFileCandidateOrder(t *testing.T) {
	candidates := bsslEmbeddedLibraryFileCandidates()
	if len(candidates) != 2 {
		t.Fatalf("embedded file candidates = %d, want 2", len(candidates))
	}
	if candidates[0].key != "embedded:app" || candidates[1].key != "embedded:cache" {
		t.Fatalf("embedded file candidate order = %q, %q; want app, cache",
			candidates[0].key, candidates[1].key)
	}
}

func TestEmbeddedLibraryCandidatesIncludeFileFallbacks(t *testing.T) {
	candidates := bsslEmbeddedLibraryCandidates()
	fallbacks := bsslEmbeddedLibraryFileCandidates()
	if len(candidates) < len(fallbacks) {
		t.Fatalf("embedded candidates = %d, want at least %d", len(candidates), len(fallbacks))
	}
	candidates = candidates[len(candidates)-len(fallbacks):]
	for i, fallback := range fallbacks {
		if candidates[i].key != fallback.key {
			t.Fatalf("embedded fallback %d = %q, want %q", i, candidates[i].key, fallback.key)
		}
	}
}

func TestBuildCandidatesDoesNotPrepareEmbeddedLibrary(t *testing.T) {
	cacheDir := t.TempDir()
	t.Setenv("CHROMETLS_CACHE_DIR", cacheDir)

	_ = bsslBuildCandidates("")

	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("building candidates prepared embedded library: %v", entries)
	}
}

func TestBuildCandidatesPrefersEmbeddedLibrary(t *testing.T) {
	t.Setenv("CHROMETLS_LIB_PATH", "")
	candidates := bsslBuildCandidates("")
	if len(candidates) == 0 {
		t.Fatal("no library candidates")
	}
	if !strings.HasPrefix(candidates[0].key, "embedded:") {
		t.Fatalf("first library candidate = %q, want embedded library", candidates[0].key)
	}
}

func TestExecutableLibraryCandidatesUseOnlyPlatformArtifact(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "chrometls")
	tests := []struct {
		goos   string
		goarch string
		want   string
	}{
		{goos: "linux", goarch: "amd64", want: "chrometls-linux-amd64.so"},
		{goos: "linux", goarch: "arm64", want: "chrometls-linux-arm64.so"},
		{goos: "linux", goarch: "arm", want: "chrometls-linux-arm.so"},
		{goos: "darwin", goarch: "amd64", want: "chrometls-darwin-amd64.dylib"},
		{goos: "darwin", goarch: "arm64", want: "chrometls-darwin-arm64.dylib"},
		{goos: "windows", goarch: "amd64", want: "chrometls-windows-amd64.dll"},
		{goos: "windows", goarch: "arm64", want: "chrometls-windows-arm64.dll"},
	}
	for _, tt := range tests {
		t.Run(tt.goos+"_"+tt.goarch, func(t *testing.T) {
			candidates := bsslExecutableLibraryCandidates(exe, tt.goos, tt.goarch)
			want := "path:" + filepath.Join(filepath.Dir(exe), tt.want)
			if len(candidates) != 1 {
				t.Fatalf("executable library candidates = %d, want 1", len(candidates))
			}
			if candidates[0].key != want {
				t.Fatalf("library candidate = %q, want %q", candidates[0].key, want)
			}
		})
	}
}

func TestBuildCandidatesSearchesPlatformArtifactInLocalDirs(t *testing.T) {
	t.Setenv("CHROMETLS_LIB_PATH", "")
	artifact := bsslPlatformLibraryArtifact(runtime.GOOS, runtime.GOARCH)
	if artifact == "" {
		t.Skip("platform has no named library artifact")
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	want := "path:" + filepath.Join(wd, artifact)
	if !slices.ContainsFunc(bsslBuildCandidates(""), func(c bsslLibraryCandidate) bool {
		return c.key == want
	}) {
		t.Fatalf("local directory candidates do not include %q", want)
	}
}

func TestEmbeddedLibraryFilenameMatchesPlatformArtifact(t *testing.T) {
	_, filename, err := bsslEmbeddedLibraryData()
	if err != nil {
		t.Skip(err)
	}
	want := bsslPlatformLibraryArtifact(runtime.GOOS, runtime.GOARCH)
	if want == "" {
		t.Skip("platform has no named library artifact")
	}
	if filename != want {
		t.Fatalf("embedded library filename = %q, want %q", filename, want)
	}
}

func TestEmbeddedLibraryZeroConfig(t *testing.T) {
	if os.Getenv("CHROMETLS_EMBEDDED_HELPER") == "1" {
		lib, err := bsslLoad("")
		if err != nil {
			t.Fatal(err)
		}
		if lib.handle == 0 {
			t.Fatal("embedded library was not loaded")
		}
		if unsafe.Sizeof(uintptr(0)) == 8 &&
			(!lib.bsslSupportsConnReadIO() || !lib.bsslSupportsConnWriteBio()) {
			t.Fatal("64-bit embedded library is missing combined I/O symbols")
		}
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestEmbeddedLibraryZeroConfig$")
	cmd.Dir = t.TempDir()
	cmd.Env = bsslCleanHelperEnv(os.Environ())
	cmd.Env = append(cmd.Env,
		"CHROMETLS_EMBEDDED_HELPER=1",
		"CHROMETLS_CACHE_DIR="+filepath.Join(t.TempDir(), "cache"),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("zero-config embedded load failed: %v\n%s", err, out)
	}
}

func bsslCleanHelperEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		switch {
		case strings.HasPrefix(entry, "CHROMETLS_LIB_PATH="):
		case strings.HasPrefix(entry, "CHROMETLS_CACHE_DIR="):
		case strings.HasPrefix(entry, "CHROMETLS_EMBEDDED_HELPER="):
		case strings.HasPrefix(entry, bsslEmbeddedMemfdHelperEnv+"="):
		default:
			out = append(out, entry)
		}
	}
	return out
}
