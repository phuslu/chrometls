package chrometls

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

func bsslEmbeddedLibraryCandidates() []bsslLibraryCandidate {
	var candidates []bsslLibraryCandidate
	if bsslMemoryModuleSupported {
		var key string
		switch runtime.GOOS {
		case "linux", "android":
			key = "embedded:memfd"
		case "darwin", "windows":
			key = "embedded:memory"
		}
		if key != "" {
			candidates = append(candidates, bsslLibraryCandidate{
				key: key,
				prepare: func() (bsslPreparedLibrary, error) {
					return bsslPrepareEmbeddedModule("memory:embedded", bsslLoadMemoryModule)
				},
			})
		}
	}
	return append(candidates, bsslEmbeddedLibraryFileCandidates()...)
}

func bsslEmbeddedLibraryData() ([]byte, string, error) {
	if bsslEmbeddedLibraryFilename == "" {
		return nil, "", fmt.Errorf(
			"no embedded chrometls library for %s/%s: %w",
			runtime.GOOS, runtime.GOARCH, errors.ErrUnsupported,
		)
	}
	return bsslEmbeddedLibrary, bsslEmbeddedLibraryFilename, nil
}

type bsslLoadedMemoryModule interface {
	bsslGetProcAddress(string) (uintptr, error)
	bsslFree()
	bsslHandle() uintptr
}

func bsslPrepareEmbeddedModule[M bsslLoadedMemoryModule](
	path string,
	load func([]byte) (M, error),
) (bsslPreparedLibrary, error) {
	library, _, err := bsslEmbeddedLibraryData()
	if err != nil {
		return bsslPreparedLibrary{}, err
	}
	if len(library) == 0 {
		return bsslPreparedLibrary{}, errors.New("embedded library is empty")
	}
	return bsslPreparedLibrary{
		path: path,
		open: func() (bsslOpenedLibrary, error) {
			module, err := load(library)
			if err != nil {
				return bsslOpenedLibrary{}, err
			}
			return bsslOpenedLibrary{
				handle: module.bsslHandle(),
				loadSymbol: func(_ uintptr, name string) (uintptr, error) {
					return module.bsslGetProcAddress(name)
				},
				keepAlive: module,
				close:     module.bsslFree,
			}, nil
		},
	}, nil
}

func bsslEmbeddedLibraryFileCandidates() []bsslLibraryCandidate {
	return []bsslLibraryCandidate{
		{
			key: "embedded:app",
			prepare: func() (bsslPreparedLibrary, error) {
				dir, err := bsslEmbeddedApplicationDir()
				if err != nil {
					return bsslPreparedLibrary{}, err
				}
				return bsslPrepareEmbeddedLibraryInDir(dir)
			},
		},
		{
			key: "embedded:cache",
			prepare: func() (bsslPreparedLibrary, error) {
				dir, err := bsslEmbeddedCacheDir()
				if err != nil {
					return bsslPreparedLibrary{}, err
				}
				return bsslPrepareEmbeddedLibraryInDir(dir)
			},
		},
	}
}

var bsslEmbeddedApplicationDir = bsslExecutableDirectory

func bsslExecutableDirectory() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("find executable path: %w", err)
	}
	return filepath.Dir(exe), nil
}

func bsslPrepareEmbeddedLibraryInDir(dir string) (bsslPreparedLibrary, error) {
	library, filename, err := bsslEmbeddedLibraryData()
	if err != nil {
		return bsslPreparedLibrary{}, err
	}
	if len(library) == 0 {
		return bsslPreparedLibrary{}, fmt.Errorf("embedded library is empty")
	}

	digest := sha256.Sum256(library)
	path, err := bsslInstallEmbeddedLibrary(dir, filename, library, digest)
	if err != nil {
		return bsslPreparedLibrary{}, err
	}
	return bsslPreparedLibraryPath(path), nil
}

func bsslInstallEmbeddedLibrary(
	dir string,
	filename string,
	library []byte,
	digest [sha256.Size]byte,
) (string, error) {
	target := filepath.Join(dir, filename)
	if bsslFileHasDigest(target, digest) {
		return target, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create embedded library directory %q: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, "."+filename+".tmp-*")
	if err != nil {
		return "", fmt.Errorf("create embedded library file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o700); err != nil {
		tmp.Close()
		return "", fmt.Errorf("set embedded library permissions: %w", err)
	}
	if _, err := tmp.Write(library); err != nil {
		tmp.Close()
		return "", fmt.Errorf("write embedded library: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", fmt.Errorf("sync embedded library: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close embedded library: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		if bsslFileHasDigest(target, digest) {
			return target, nil
		}
		return "", fmt.Errorf("install embedded library: %w", err)
	}
	return target, nil
}

func bsslEmbeddedCacheDir() (string, error) {
	if dir := os.Getenv("CHROMETLS_CACHE_DIR"); dir != "" {
		return dir, nil
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("find user cache directory: %w", err)
	}
	return filepath.Join(dir, "chrometls"), nil
}

func bsslFileHasDigest(path string, want [sha256.Size]byte) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	return bytes.Equal(h.Sum(nil), want[:])
}
