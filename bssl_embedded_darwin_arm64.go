//go:build darwin && arm64

package chrometls

import _ "embed"

//go:embed bssl_chrometls-darwin-arm64.dylib
var bsslEmbeddedLibrary []byte

func bsslEmbeddedLibraryData() ([]byte, string, error) {
	return bsslEmbeddedLibrary, "chrometls-darwin-arm64.dylib", nil
}
