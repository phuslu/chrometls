//go:build !windows && !(((linux || darwin) && (amd64 || arm64)) || (linux && arm && arm.7)) && !((linux && !android && (386 || (arm && !arm.7) || loong64 || ppc64le || riscv64 || s390x)) || (netbsd && (amd64 || arm64)) || (cgo && ((android && (386 || arm)) || (freebsd && (amd64 || arm64)))))

package chrometls

import "unsafe"

type bsslCallSlot struct{}

func bsslCallCWithSlot(_ *bsslCallSlot, _ uintptr, _ int, _ uintptr, _ unsafe.Pointer, _ uintptr, _ unsafe.Pointer, _ uintptr) (r1, r2 uintptr) {
	return 0, 0
}

func bsslCallC(_ uintptr, _ int, _ uintptr, _ unsafe.Pointer, _ uintptr, _ unsafe.Pointer, _ uintptr) (r1, r2 uintptr) {
	return 0, 0
}

func bsslCall3Int(_, _, _, _ uintptr) (r1, r2 uintptr) {
	return 0, 0
}

func bsslCall5Ptr23(_ uintptr, _ uintptr, _, _ unsafe.Pointer, _ uintptr, _ uintptr) (r1, r2 uintptr) {
	return 0, 0
}
