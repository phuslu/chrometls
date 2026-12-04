//go:build !((linux && amd64) || (linux && arm64) || (darwin && amd64) || (darwin && arm64))

package bssl

import (
	"fmt"
	"runtime"
)

func embeddedLibraryData() ([]byte, string, error) {
	return nil, "", fmt.Errorf("no embedded chrometls library for %s/%s", runtime.GOOS, runtime.GOARCH)
}
