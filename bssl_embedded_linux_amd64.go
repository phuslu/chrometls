//go:build linux && amd64

package chrometls

import _ "embed"

//go:embed chrometls-linux-amd64.so
var bsslEmbeddedLibrary []byte

func bsslEmbeddedLibraryData() ([]byte, string, error) {
	return bsslEmbeddedLibrary, "chrometls-linux-amd64.so", nil
}
