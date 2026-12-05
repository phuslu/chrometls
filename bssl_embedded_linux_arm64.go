//go:build linux && arm64

package chrometls

import _ "embed"

//go:embed bssl_chrometls-linux-arm64.so
var bsslEmbeddedLibrary []byte

func bsslEmbeddedLibraryData() ([]byte, string, error) {
	return bsslEmbeddedLibrary, "chrometls-linux-arm64.so", nil
}
