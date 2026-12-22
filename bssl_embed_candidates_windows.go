//go:build windows && (amd64 || arm64)

package chrometls

func bsslPlatformEmbeddedLibraryCandidates() []bsslLibraryCandidate {
	return []bsslLibraryCandidate{
		{
			key: "embedded:memory",
			prepare: func() (bsslPreparedLibrary, error) {
				return bsslPrepareEmbeddedModule(
					"memory:embedded",
					bsslLoadMemoryModule,
					func(module *bsslMemoryModule) uintptr {
						return module.base
					},
				)
			},
		},
	}
}
