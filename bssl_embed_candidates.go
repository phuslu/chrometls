package chrometls

import "runtime"

func bsslPlatformEmbeddedLibraryCandidates() []bsslLibraryCandidate {
	if !bsslMemoryModuleSupported {
		return nil
	}

	var key string
	switch runtime.GOOS {
	case "linux", "android":
		key = "embedded:memfd"
	case "darwin", "windows":
		key = "embedded:memory"
	default:
		return nil
	}
	return []bsslLibraryCandidate{
		{
			key: key,
			prepare: func() (bsslPreparedLibrary, error) {
				return bsslPrepareEmbeddedModule("memory:embedded", bsslLoadMemoryModule)
			},
		},
	}
}
