//go:build linux && amd64

package bssl

import _ "embed"

//go:embed chrometls-linux-amd64.so
var embeddedLibrary []byte

func embeddedLibraryData() ([]byte, string, error) {
	return embeddedLibrary, "chrometls-linux-amd64.so", nil
}
