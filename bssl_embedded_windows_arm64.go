//go:build windows && arm64

package chrometls

import _ "embed"

//go:embed chrometls-windows-arm64.dll
var bsslEmbeddedLibrary []byte

func bsslEmbeddedLibraryData() ([]byte, string, error) {
	return bsslEmbeddedLibrary, "chrometls-windows-arm64.dll", nil
}
