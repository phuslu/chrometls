//go:build linux && arm && arm.7

package chrometls

import _ "embed"

//go:embed chrometls-linux-arm.so
var bsslEmbeddedLibrary []byte

func bsslEmbeddedLibraryData() ([]byte, string, error) {
	return bsslEmbeddedLibrary, "chrometls-linux-arm.so", nil
}
