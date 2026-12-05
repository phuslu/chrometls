//go:build darwin && arm64

package bssl

import _ "embed"

//go:embed chrometls-darwin-arm64.dylib
var embeddedLibrary []byte

func embeddedLibraryData() ([]byte, string, error) {
	return embeddedLibrary, "chrometls-darwin-arm64.dylib", nil
}
