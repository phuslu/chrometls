//go:build windows

package bssl

import "syscall"

func openLibrary(path string) (uintptr, error) {
	h, err := syscall.LoadLibrary(path)
	return uintptr(h), err
}

func defaultLibNames() []string {
	return []string{"chrometls.dll"}
}
