//go:build linux && arm && arm.7

package chrometls

import _ "embed"

//go:embed chrometls-linux-arm.so
var bsslEmbeddedLibrary []byte

const bsslEmbeddedLibraryFilename = "chrometls-linux-arm.so"
