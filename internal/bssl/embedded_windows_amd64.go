//go:build windows && amd64

package bssl

import _ "embed"

//go:embed chrometls-windows-amd64.dll
var embeddedLibrary []byte

func embeddedLibraryData() ([]byte, string, error) {
	return embeddedLibrary, "chrometls-windows-amd64.dll", nil
}
