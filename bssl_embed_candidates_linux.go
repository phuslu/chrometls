//go:build linux && (amd64 || arm64 || (arm && arm.7))

package chrometls

func bsslPlatformEmbeddedLibraryCandidates() []bsslLibraryCandidate {
	return []bsslLibraryCandidate{
		{
			key: "embedded:memfd",
			prepare: func() (bsslPreparedLibrary, error) {
				return bsslPrepareEmbeddedModule(
					"memory:embedded",
					bsslLoadMemoryModule,
					func(module *bsslMemfdModule) uintptr {
						return module.handle
					},
				)
			},
		},
	}
}
