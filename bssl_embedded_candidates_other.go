//go:build !(linux && (amd64 || arm64 || arm))

package chrometls

func bsslEmbeddedLibraryCandidates() []bsslLibraryCandidate {
	return []bsslLibraryCandidate{bsslEmbeddedCacheLibraryCandidate()}
}
