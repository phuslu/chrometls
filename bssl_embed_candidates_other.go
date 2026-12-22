//go:build !(windows && (amd64 || arm64)) && !(linux && (amd64 || arm64 || (arm && arm.7))) && !(darwin && !ios && (amd64 || arm64))

package chrometls

func bsslPlatformEmbeddedLibraryCandidates() []bsslLibraryCandidate {
	return nil
}
