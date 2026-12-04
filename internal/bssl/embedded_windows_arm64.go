//go:build windows && arm64

package bssl

import _ "embed"

//go:embed libchrometls_windows_arm64.dll
var embeddedLibrary []byte

func embeddedLibraryData() ([]byte, string, error) {
	return embeddedLibrary, "chrometls.dll", nil
}
