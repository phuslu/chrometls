//go:build windows && amd64

package chrometls

import _ "embed"

//go:embed bssl_chrometls-windows-amd64.dll
var bsslEmbeddedLibrary []byte

func bsslEmbeddedLibraryData() ([]byte, string, error) {
	return bsslEmbeddedLibrary, "chrometls-windows-amd64.dll", nil
}
