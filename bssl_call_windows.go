//go:build windows

package chrometls

import (
	"syscall"
	"unsafe"
)

type bsslCallSlot struct{}

func bsslCallCWithSlot(_ *bsslCallSlot, fn uintptr, n int, a1 uintptr, p2 unsafe.Pointer, a3 uintptr, p4 unsafe.Pointer, a5 uintptr) (r1, r2 uintptr) {
	return bsslCallC(fn, n, a1, p2, a3, p4, a5)
}

// Pointer arguments are converted to uintptr directly inside syscall.SyscallN
// so the compiler's //go:uintptrkeepalive handling pins them across the call.
func bsslCallC(fn uintptr, n int, a1 uintptr, p2 unsafe.Pointer, a3 uintptr, p4 unsafe.Pointer, a5 uintptr) (r1, r2 uintptr) {
	switch n {
	case 0:
		r1, r2, _ = syscall.SyscallN(fn)
	case 1:
		r1, r2, _ = syscall.SyscallN(fn, a1)
	case 2:
		r1, r2, _ = syscall.SyscallN(fn, a1, uintptr(p2))
	case 3:
		r1, r2, _ = syscall.SyscallN(fn, a1, uintptr(p2), a3)
	case 4:
		r1, r2, _ = syscall.SyscallN(fn, a1, uintptr(p2), a3, uintptr(p4))
	default:
		r1, r2, _ = syscall.SyscallN(fn, a1, uintptr(p2), a3, uintptr(p4), a5)
	}
	return r1, r2
}

func bsslCall3Int(fn, a1, a2, a3 uintptr) (r1, r2 uintptr) {
	r1, r2, _ = syscall.SyscallN(fn, a1, a2, a3)
	return r1, r2
}

func bsslCall5Ptr23(fn, a1 uintptr, p2, p3 unsafe.Pointer, a4, a5 uintptr) (r1, r2 uintptr) {
	r1, r2, _ = syscall.SyscallN(fn, a1, uintptr(p2), uintptr(p3), a4, a5)
	return r1, r2
}
