//go:build !windows && !(((linux || darwin) && (amd64 || arm64)) || (linux && arm && arm.7)) && ((linux && !android && (386 || (arm && !arm.7) || loong64 || ppc64le || riscv64 || s390x)) || (netbsd && (amd64 || arm64)) || (cgo && ((android && (386 || arm)) || (freebsd && (amd64 || arm64)))))

package chrometls

import (
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

type bsslSyscallArgs struct {
	args   [5]uintptr
	pA, pB unsafe.Pointer
}

type bsslCallSlot = bsslSyscallArgs

var bsslSyscallArgsPool = sync.Pool{New: func() any { return new(bsslSyscallArgs) }}

func bsslCallCWithSlot(buf *bsslCallSlot, fn uintptr, n int, a1 uintptr, p2 unsafe.Pointer, a3 uintptr, p4 unsafe.Pointer, a5 uintptr) (r1, r2 uintptr) {
	buf.pA, buf.pB = p2, p4
	buf.args[0], buf.args[1], buf.args[2], buf.args[3], buf.args[4] = a1, uintptr(p2), a3, uintptr(p4), a5
	r1, r2, _ = purego.SyscallN(fn, buf.args[:n]...)
	buf.pA, buf.pB = nil, nil
	return r1, r2
}

func bsslCallC(fn uintptr, n int, a1 uintptr, p2 unsafe.Pointer, a3 uintptr, p4 unsafe.Pointer, a5 uintptr) (r1, r2 uintptr) {
	buf := bsslSyscallArgsPool.Get().(*bsslSyscallArgs)
	buf.pA, buf.pB = p2, p4
	buf.args[0], buf.args[1], buf.args[2], buf.args[3], buf.args[4] = a1, uintptr(p2), a3, uintptr(p4), a5
	r1, r2, _ = purego.SyscallN(fn, buf.args[:n]...)
	*buf = bsslSyscallArgs{}
	bsslSyscallArgsPool.Put(buf)
	return r1, r2
}

func bsslCall3Int(fn, a1, a2, a3 uintptr) (r1, r2 uintptr) {
	buf := bsslSyscallArgsPool.Get().(*bsslSyscallArgs)
	buf.args[0], buf.args[1], buf.args[2] = a1, a2, a3
	r1, r2, _ = purego.SyscallN(fn, buf.args[:3]...)
	*buf = bsslSyscallArgs{}
	bsslSyscallArgsPool.Put(buf)
	return r1, r2
}

func bsslCall5Ptr23(fn, a1 uintptr, p2, p3 unsafe.Pointer, a4, a5 uintptr) (r1, r2 uintptr) {
	buf := bsslSyscallArgsPool.Get().(*bsslSyscallArgs)
	buf.pA, buf.pB = p2, p3
	buf.args[0], buf.args[1], buf.args[2], buf.args[3], buf.args[4] = a1, uintptr(p2), uintptr(p3), a4, a5
	r1, r2, _ = purego.SyscallN(fn, buf.args[:5]...)
	*buf = bsslSyscallArgs{}
	bsslSyscallArgsPool.Put(buf)
	return r1, r2
}
