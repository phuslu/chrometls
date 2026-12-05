//go:build linux && arm64

package bssl

import _ "embed"

//go:embed chrometls-linux-arm64.so
var embeddedLibrary []byte

func embeddedLibraryData() ([]byte, string, error) {
	return embeddedLibrary, "chrometls-linux-arm64.so", nil
}
