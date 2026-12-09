//go:build !((linux && amd64) || (linux && arm64) || (linux && arm && arm.7) || (darwin && amd64) || (darwin && arm64) || (windows && amd64) || (windows && arm64))

package chrometls

import (
	"errors"
	"fmt"
	"runtime"
)

func bsslEmbeddedLibraryData() ([]byte, string, error) {
	return nil, "", fmt.Errorf(
		"no embedded chrometls library for %s/%s: %w",
		runtime.GOOS, runtime.GOARCH, errors.ErrUnsupported,
	)
}
