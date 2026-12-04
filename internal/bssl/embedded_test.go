package bssl

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"
)

const embeddedMemfdHelperEnv = "CHROMETLS_EMBEDDED_MEMFD_HELPER"

func TestEmbeddedLibraryPermissions(t *testing.T) {
	t.Setenv("CHROMETLS_CACHE_DIR", t.TempDir())
	path, err := embeddedLibraryPath()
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

	_ = buildCandidates("")

	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("building candidates prepared embedded library: %v", entries)
	}
}

func TestEmbeddedLibraryZeroConfig(t *testing.T) {
	if os.Getenv("CHROMETLS_EMBEDDED_HELPER") == "1" {
		lib, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		if lib.handle == 0 {
			t.Fatal("embedded library was not loaded")
		}
		if unsafe.Sizeof(uintptr(0)) == 8 &&
			(!lib.SupportsConnReadIO() || !lib.SupportsConnWriteBio()) {
			t.Fatal("64-bit embedded library is missing combined I/O symbols")
		}
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestEmbeddedLibraryZeroConfig$")
	cmd.Dir = t.TempDir()
	cmd.Env = cleanHelperEnv(os.Environ())
	cmd.Env = append(cmd.Env,
		"CHROMETLS_EMBEDDED_HELPER=1",
		"CHROMETLS_CACHE_DIR="+filepath.Join(t.TempDir(), "cache"),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("zero-config embedded load failed: %v\n%s", err, out)
	}
}

func cleanHelperEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		switch {
		case strings.HasPrefix(entry, "CHROMETLS_LIB_PATH="):
		case strings.HasPrefix(entry, "CHROMETLS_CACHE_DIR="):
		case strings.HasPrefix(entry, "CHROMETLS_EMBEDDED_HELPER="):
		case strings.HasPrefix(entry, embeddedMemfdHelperEnv+"="):
		default:
			out = append(out, entry)
		}
	}
	return out
}
