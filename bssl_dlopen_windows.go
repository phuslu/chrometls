//go:build windows

package chrometls

import "syscall"

func bsslOpenLibrary(path string) (uintptr, error) {
	h, err := syscall.LoadLibrary(path)
	return uintptr(h), err
}

func bsslLoadSymbol(handle uintptr, name string) (uintptr, error) {
	return syscall.GetProcAddress(syscall.Handle(handle), name)
}

func bsslCloseLibrary(handle uintptr) {
	_ = syscall.FreeLibrary(syscall.Handle(handle))
}
