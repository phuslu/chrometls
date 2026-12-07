//go:build unix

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
