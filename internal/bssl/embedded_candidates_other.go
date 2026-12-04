//go:build !(linux && (amd64 || arm64 || arm))

package bssl

func embeddedLibraryCandidates() []libraryCandidate {
	return []libraryCandidate{embeddedCacheLibraryCandidate()}
}
