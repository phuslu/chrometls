//go:build !(windows && (amd64 || arm64)) && !(linux && (amd64 || arm64 || (arm && arm.7)))

package chrometls

func bsslEmbeddedLibraryCandidates() []bsslLibraryCandidate {
	return bsslEmbeddedLibraryFileCandidates()
}
