//go:build linux && arm

package bssl

import _ "embed"

//go:embed libchrometls_linux_arm.so
var embeddedLibrary []byte

func embeddedLibraryData() ([]byte, string, error) {
	return embeddedLibrary, "libchrometls.so", nil
}
