//go:build linux && arm

package chrometls

import _ "embed"

//go:embed chrometls-linux-arm.so
var bsslEmbeddedLibrary []byte

func bsslEmbeddedLibraryData() ([]byte, string, error) {
	return bsslEmbeddedLibrary, "chrometls-linux-arm.so", nil
}
