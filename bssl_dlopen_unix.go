//go:build (darwin && !ios && (amd64 || arm64)) || (linux && !android && (386 || amd64 || arm || arm64 || loong64 || ppc64le || riscv64 || s390x)) || (netbsd && (amd64 || arm64)) || (cgo && ((android && (386 || amd64 || arm || arm64)) || (freebsd && (amd64 || arm64)) || (ios && (amd64 || arm64))))

package chrometls

import "github.com/ebitengine/purego"

func bsslOpenLibrary(path string) (uintptr, error) {
	return purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_LOCAL)
}

func bsslLoadSymbol(handle uintptr, name string) (uintptr, error) {
	return purego.Dlsym(handle, name)
}

func bsslCloseLibrary(handle uintptr) {
	_ = purego.Dlclose(handle)
}
