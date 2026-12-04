//go:build unix

package bssl

import "github.com/ebitengine/purego"

func openLibrary(path string) (uintptr, error) {
	return purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_LOCAL)
}

func defaultLibNames() []string {
	return []string{"libchrometls.so", "libchrometls.dylib"}
}
