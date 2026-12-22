//go:build linux && (amd64 || arm64 || (arm && arm.7))

package chrometls

import (
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const bsslFGetSeals = 0x040a

func TestEmbeddedMemfdIsDefault(t *testing.T) {
	if os.Getenv(bsslEmbeddedMemfdHelperEnv) == "1" {
		lib, err := bsslLoad("")
		if err != nil {
			t.Fatal(err)
		}
		if lib.handle == 0 {
			t.Fatal("embedded library was not loaded")
		}
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			target, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
			if err == nil && strings.Contains(target, "memfd:"+bsslEmbeddedMemfdName) {
				t.Fatalf("memfd was not closed after loading: %s -> %s", entry.Name(), target)
			}
		}
		return
	}

	cachePath := filepath.Join(t.TempDir(), "cache-is-a-file")
	if err := os.WriteFile(cachePath, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		t.Skipf("memfd loading requires /proc/self/fd: %v", err)
	}
	bsslRunEmbeddedHelper(t, "TestEmbeddedMemfdIsDefault", bsslEmbeddedMemfdHelperEnv, cachePath)
}

func TestEmbeddedMemfdIsSealed(t *testing.T) {
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		t.Skipf("memfd loading requires /proc/self/fd: %v", err)
	}
	library, _, err := bsslEmbeddedLibraryData()
	if err != nil {
		t.Fatal(err)
	}

	original := bsslSealMemfd
	defer func() {
		bsslSealMemfd = original
	}()

	var seals int
	var sealErr error
	bsslSealMemfd = func(fd int) error {
		err := original(fd)
		if err == nil {
			seals, sealErr = bsslGetMemfdSeals(fd)
		}
		return err
	}

	module, err := bsslLoadMemoryModule(library)
	if err != nil {
		t.Fatal(err)
	}
	defer module.bsslFree()
	if sealErr != nil {
		t.Fatal(sealErr)
	}
	want := fSealSeal | fSealShrink | fSealGrow | fSealWrite
	if seals != want {
		t.Fatalf("memfd seals = %#x, want %#x", seals, want)
	}
}

func TestEmbeddedMemfdRetriesWithoutExecFlag(t *testing.T) {
	original := bsslCreateMemfd
	defer func() {
		bsslCreateMemfd = original
	}()

	calls := 0
	bsslCreateMemfd = func(name string, flags int) (int, error) {
		calls++
		if calls == 1 {
			if flags&mfdExec == 0 {
				t.Fatal("first memfd_create call omitted MFD_EXEC")
			}
			return -1, syscall.EINVAL
		}
		if flags&mfdExec != 0 {
			t.Fatal("retry kept unsupported MFD_EXEC")
		}
		return bsslSyscallMemfdCreate(name, flags)
	}

	library, _, err := bsslEmbeddedLibraryData()
	if err != nil {
		t.Fatal(err)
	}
	module, err := bsslLoadMemoryModule(library)
	if err != nil {
		t.Fatal(err)
	}
	module.bsslFree()
	if calls != 2 {
		t.Fatalf("memfd_create calls = %d, want 2", calls)
	}
}

func TestEmbeddedMemfdFallbackPrefersApplicationDirectory(t *testing.T) {
	if os.Getenv(bsslEmbeddedMemfdHelperEnv) == "1" {
		bsslCreateMemfd = func(string, int) (int, error) {
			return -1, errors.New("memfd unavailable")
		}
		lib, err := bsslLoad("")
		if err != nil {
			t.Fatal(err)
		}
		if lib.handle == 0 {
			t.Fatal("embedded library was not loaded")
		}
		library, filename, err := bsslEmbeddedLibraryData()
		if err != nil {
			t.Fatal(err)
		}
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(filepath.Dir(exe), filename)
		if !bsslFileHasDigest(path, sha256.Sum256(library)) {
			t.Fatalf("application directory library %q was not installed", path)
		}
		entries, err := os.ReadDir(os.Getenv("CHROMETLS_CACHE_DIR"))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("application directory fallback unexpectedly used cache: %v", entries)
		}
		return
	}

	bsslRunEmbeddedHelper(t, "TestEmbeddedMemfdFallbackPrefersApplicationDirectory",
		bsslEmbeddedMemfdHelperEnv, t.TempDir())
}

func TestEmbeddedCacheFallbackWhenApplicationDirUnavailable(t *testing.T) {
	if os.Getenv(bsslEmbeddedMemfdHelperEnv) == "1" {
		unavailableAppDir := filepath.Join(t.TempDir(), "application")
		if err := os.WriteFile(unavailableAppDir, []byte("not a directory"), 0o600); err != nil {
			t.Fatal(err)
		}
		bsslEmbeddedApplicationDir = func() (string, error) {
			return unavailableAppDir, nil
		}
		bsslCreateMemfd = func(string, int) (int, error) {
			return -1, errors.New("memfd unavailable")
		}
		lib, err := bsslLoad("")
		if err != nil {
			t.Fatal(err)
		}
		if lib.handle == 0 {
			t.Fatal("embedded library was not loaded")
		}
		library, filename, err := bsslEmbeddedLibraryData()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(os.Getenv("CHROMETLS_CACHE_DIR"), filename)
		if !bsslFileHasDigest(path, sha256.Sum256(library)) {
			entries, _ := os.ReadDir(os.Getenv("CHROMETLS_CACHE_DIR"))
			t.Fatalf("cache fallback library %q was not installed: %v", path, entries)
		}
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), exe,
		"-test.run=^TestEmbeddedCacheFallbackWhenApplicationDirUnavailable$")
	cmd.Dir = t.TempDir()
	cmd.Env = bsslCleanHelperEnv(os.Environ())
	cacheDir := t.TempDir()
	cmd.Env = append(cmd.Env,
		bsslEmbeddedMemfdHelperEnv+"=1",
		"CHROMETLS_CACHE_DIR="+cacheDir,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		cacheEntries, _ := os.ReadDir(cacheDir)
		t.Fatalf("embedded cache fallback failed: %v\n%s\ncache: %v", err, out, cacheEntries)
	}
}

func bsslGetMemfdSeals(fd int) (int, error) {
	seals, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), bsslFGetSeals, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(seals), nil
}

func bsslRunEmbeddedHelper(t *testing.T, testName, helperEnv, cacheDir string) {
	t.Helper()

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^"+testName+"$")
	cmd.Dir = t.TempDir()
	cmd.Env = bsslCleanHelperEnv(os.Environ())
	cmd.Env = append(cmd.Env,
		helperEnv+"=1",
		"CHROMETLS_CACHE_DIR="+cacheDir,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("embedded helper failed: %v\n%s", err, out)
	}
}
