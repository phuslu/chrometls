package bssl

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func embeddedLibraryPath() (string, error) {
	compressed, filename, err := embeddedLibraryData()
	if err != nil {
		return "", err
	}

	zr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return "", fmt.Errorf("open embedded gzip resource: %w", err)
	}
	library, err := io.ReadAll(zr)
	closeErr := zr.Close()
	if err != nil {
		return "", fmt.Errorf("decompress embedded library: %w", err)
	}
	if closeErr != nil {
		return "", fmt.Errorf("close embedded gzip resource: %w", closeErr)
	}

	digest := sha256.Sum256(library)
	cacheDir, err := embeddedCacheDir()
	if err != nil {
		return "", err
	}
	ext := filepath.Ext(filename)
	target := filepath.Join(
		cacheDir,
		strings.TrimSuffix(filename, ext)+"-"+hex.EncodeToString(digest[:16])+ext,
	)
	if fileHasDigest(target, digest) {
		return target, nil
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return "", fmt.Errorf("create embedded library cache %q: %w", cacheDir, err)
	}

	tmp, err := os.CreateTemp(cacheDir, "."+filepath.Base(target)+".tmp-*")
	if err != nil {
		return "", fmt.Errorf("create embedded library cache file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", fmt.Errorf("set embedded library cache permissions: %w", err)
	}
	if _, err := tmp.Write(library); err != nil {
		tmp.Close()
		return "", fmt.Errorf("write embedded library cache: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", fmt.Errorf("sync embedded library cache: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close embedded library cache: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		if fileHasDigest(target, digest) {
			return target, nil
		}
		return "", fmt.Errorf("install embedded library cache: %w", err)
	}
	return target, nil
}

func embeddedCacheDir() (string, error) {
	if dir := os.Getenv("NAIVECONN_CACHE_DIR"); dir != "" {
		return dir, nil
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("find user cache directory: %w", err)
	}
	return filepath.Join(dir, "naiveconn", "chrometls"), nil
}

func fileHasDigest(path string, want [sha256.Size]byte) bool {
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
