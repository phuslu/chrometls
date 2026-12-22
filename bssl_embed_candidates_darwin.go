//go:build darwin && !ios && (amd64 || arm64)

package chrometls

func bsslPlatformEmbeddedLibraryCandidates() []bsslLibraryCandidate {
	return []bsslLibraryCandidate{
		{
			key: "embedded:memory",
			prepare: func() (bsslPreparedLibrary, error) {
				return bsslPrepareEmbeddedModule(
					"memory:embedded",
					bsslLoadMemoryModule,
					func(module *bsslMachOModule) uintptr {
						return module.loadAddress
					},
				)
			},
		},
	}
}
