//go:build darwin && amd64

package bssl

import _ "embed"

//go:embed chrometls-darwin-amd64.dylib
var embeddedLibrary []byte

func embeddedLibraryData() ([]byte, string, error) {
	return embeddedLibrary, "chrometls-darwin-amd64.dylib", nil
}
