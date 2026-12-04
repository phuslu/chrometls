//go:build darwin && amd64

package bssl

import _ "embed"

//go:embed assets/libchrometls_darwin_amd64.gz
var embeddedCompressedLibrary []byte

func embeddedLibraryData() ([]byte, string, error) {
	return embeddedCompressedLibrary, "libchrometls.dylib", nil
}
