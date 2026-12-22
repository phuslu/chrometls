//go:build darwin && arm64

package chrometls

import _ "embed"

//go:embed chrometls-darwin-arm64.dylib
var bsslEmbeddedLibrary []byte

const bsslEmbeddedLibraryFilename = "chrometls-darwin-arm64.dylib"
