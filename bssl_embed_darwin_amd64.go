//go:build darwin && amd64

package chrometls

import _ "embed"

//go:embed chrometls-darwin-amd64.dylib
var bsslEmbeddedLibrary []byte

const bsslEmbeddedLibraryFilename = "chrometls-darwin-amd64.dylib"
