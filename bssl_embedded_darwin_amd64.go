//go:build darwin && amd64

package chrometls

import _ "embed"

//go:embed bssl_chrometls-darwin-amd64.dylib
var bsslEmbeddedLibrary []byte

func bsslEmbeddedLibraryData() ([]byte, string, error) {
	return bsslEmbeddedLibrary, "chrometls-darwin-amd64.dylib", nil
}
