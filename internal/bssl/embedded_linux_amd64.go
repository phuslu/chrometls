//go:build linux && amd64

package bssl

import _ "embed"

//go:embed assets/libchrometls_linux_amd64.gz
var embeddedCompressedLibrary []byte

func embeddedLibraryData() ([]byte, string, error) {
	return embeddedCompressedLibrary, "libchrometls.so", nil
}
