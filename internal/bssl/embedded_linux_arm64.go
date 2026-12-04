//go:build linux && arm64

package bssl

import _ "embed"

//go:embed assets/libchrometls_linux_arm64.so
var embeddedLibrary []byte

func embeddedLibraryData() ([]byte, string, error) {
	return embeddedLibrary, "libchrometls.so", nil
}
