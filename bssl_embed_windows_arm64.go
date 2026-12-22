//go:build windows && arm64

package chrometls

import _ "embed"

//go:embed chrometls-windows-arm64.dll
var bsslEmbeddedLibrary []byte

const bsslEmbeddedLibraryFilename = "chrometls-windows-arm64.dll"
