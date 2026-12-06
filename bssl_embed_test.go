package chrometls

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unsafe"
)

const bsslEmbeddedMemfdHelperEnv = "CHROMETLS_EMBEDDED_MEMFD_HELPER"

func TestEmbeddedLibraryPermissions(t *testing.T) {
	t.Setenv("CHROMETLS_CACHE_DIR", t.TempDir())
	path, err := bsslEmbeddedLibraryPath()
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatalf("embedded library mode = %o, want 700", info.Mode().Perm())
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
