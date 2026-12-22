//go:build darwin && !ios && (amd64 || arm64)

package chrometls

import "errors"

func bsslEmbeddedLibraryCandidates() []bsslLibraryCandidate {
	candidates := []bsslLibraryCandidate{
		{
			key:     "embedded:memory",
			prepare: bsslPrepareEmbeddedMemory,
		},
	}
	return append(candidates, bsslEmbeddedLibraryFileCandidates()...)
}

func bsslPrepareEmbeddedMemory() (bsslPreparedLibrary, error) {
	library, _, err := bsslEmbeddedLibraryData()
	if err != nil {
		return bsslPreparedLibrary{}, err
	}
	if len(library) == 0 {
		return bsslPreparedLibrary{}, errors.New("embedded library is empty")
	}
	return bsslPreparedLibrary{
		path: "memory:embedded",
		open: func() (bsslOpenedLibrary, error) {
			module, err := bsslLoadMemoryModule(library)
			if err != nil {
				return bsslOpenedLibrary{}, err
			}
			return bsslOpenedLibrary{
				handle: module.loadAddress,
				loadSymbol: func(_ uintptr, name string) (uintptr, error) {
					return module.bsslGetProcAddress(name)
				},
				keepAlive: module,
				close:     module.bsslFree,
			}, nil
		},
	}, nil
}
