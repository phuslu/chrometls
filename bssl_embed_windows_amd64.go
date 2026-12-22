//go:build windows && amd64

package chrometls

import _ "embed"

//go:embed chrometls-windows-amd64.dll
var bsslEmbeddedLibrary []byte

const bsslEmbeddedLibraryFilename = "chrometls-windows-amd64.dll"
