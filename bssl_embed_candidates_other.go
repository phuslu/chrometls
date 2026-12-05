//go:build !(linux && (amd64 || arm64 || (arm && arm.7)))

package chrometls

func bsslEmbeddedLibraryCandidates() []bsslLibraryCandidate {
	return []bsslLibraryCandidate{bsslEmbeddedCacheLibraryCandidate()}
}
