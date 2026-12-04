//go:build darwin && amd64

package bssl

import _ "embed"

//go:embed assets/libchrometls_darwin_amd64.dylib
var embeddedLibrary []byte

func embeddedLibraryData() ([]byte, string, error) {
	return embeddedLibrary, "libchrometls.dylib", nil
}
