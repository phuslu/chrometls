//go:build windows && arm64

package chrometls

import "debug/pe"

const (
	bsslMemoryMachine             = pe.IMAGE_FILE_MACHINE_ARM64
	bsslMemoryRuntimeFunctionSize = 8
)
