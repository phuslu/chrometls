//go:build windows && amd64

package chrometls

import "debug/pe"

const (
	bsslMemoryMachine             = pe.IMAGE_FILE_MACHINE_AMD64
	bsslMemoryRuntimeFunctionSize = 12
)
