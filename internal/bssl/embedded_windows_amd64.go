//go:build windows && amd64

package bssl

import _ "embed"

//go:embed libchrometls_windows_amd64.dll
var embeddedLibrary []byte

func embeddedLibraryData() ([]byte, string, error) {
	return embeddedLibrary, "chrometls.dll", nil
}
