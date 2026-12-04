//go:build linux && amd64

package bssl

import _ "embed"

//go:embed assets/libchrometls_linux_amd64.so
var embeddedLibrary []byte

func embeddedLibraryData() ([]byte, string, error) {
	return embeddedLibrary, "libchrometls.so", nil
}
