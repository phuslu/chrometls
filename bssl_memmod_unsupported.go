//go:build !((linux && (amd64 || arm64 || (arm && arm.7))) || (darwin && !ios && (amd64 || arm64)) || (windows && (amd64 || arm64)))

package chrometls

import "errors"

const bsslMemoryModuleSupported = false

type bsslUnsupportedMemoryModule struct{}

func bsslLoadMemoryModule([]byte) (*bsslUnsupportedMemoryModule, error) {
	return nil, errors.ErrUnsupported
}

func (*bsslUnsupportedMemoryModule) bsslGetProcAddress(string) (uintptr, error) {
	return 0, errors.ErrUnsupported
}

func (*bsslUnsupportedMemoryModule) bsslFree() {}

func (*bsslUnsupportedMemoryModule) bsslHandle() uintptr {
	return 0
}
