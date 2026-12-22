//go:build linux && arm64

package chrometls

import _ "embed"

//go:embed chrometls-linux-arm64.so
var bsslEmbeddedLibrary []byte

const bsslEmbeddedLibraryFilename = "chrometls-linux-arm64.so"
