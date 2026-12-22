//go:build linux && (amd64 || arm64 || (arm && arm.7))

package chrometls

import "errors"

func bsslEmbeddedLibraryCandidates() []bsslLibraryCandidate {
	candidates := []bsslLibraryCandidate{
		{
			key:     "embedded:memfd",
			prepare: bsslPrepareEmbeddedMemfd,
		},
	}
	return append(candidates, bsslEmbeddedLibraryFileCandidates()...)
}

func bsslPrepareEmbeddedMemfd() (bsslPreparedLibrary, error) {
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
				handle: module.handle,
				loadSymbol: func(_ uintptr, name string) (uintptr, error) {
					return module.bsslGetProcAddress(name)
				},
				keepAlive: module,
				close:     module.bsslFree,
			}, nil
		},
	}, nil
}
