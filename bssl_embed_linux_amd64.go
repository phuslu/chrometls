//go:build linux && amd64

package chrometls

import _ "embed"

//go:embed chrometls-linux-amd64.so
var bsslEmbeddedLibrary []byte

const bsslEmbeddedLibraryFilename = "chrometls-linux-amd64.so"
