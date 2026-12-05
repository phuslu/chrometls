//go:build windows && arm64

package bssl

import _ "embed"

//go:embed chrometls-windows-arm64.dll
var embeddedLibrary []byte

func embeddedLibraryData() ([]byte, string, error) {
	return embeddedLibrary, "chrometls-windows-arm64.dll", nil
}
