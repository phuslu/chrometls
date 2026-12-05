//go:build linux && arm

package bssl

import _ "embed"

//go:embed chrometls-linux-arm.so
var embeddedLibrary []byte

func embeddedLibraryData() ([]byte, string, error) {
	return embeddedLibrary, "chrometls-linux-arm.so", nil
}
