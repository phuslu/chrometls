//go:build !(((linux || darwin) && (amd64 || arm64)) || (linux && arm && arm.7))

package chrometls

import (
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

type bsslSyscallArgs struct {
	args   [5]uintptr
	p2, p4 unsafe.Pointer
}

var bsslSyscallArgsPool = sync.Pool{New: func() any { return new(bsslSyscallArgs) }}

func bsslCallFast(fn uintptr, n int, a1 uintptr, p2 unsafe.Pointer, a3 uintptr, p4 unsafe.Pointer, a5 uintptr) (r1, r2, err uintptr) {
	buf := bsslSyscallArgsPool.Get().(*bsslSyscallArgs)
	buf.p2, buf.p4 = p2, p4
	buf.args[0], buf.args[1], buf.args[2], buf.args[3], buf.args[4] = a1, uintptr(p2), a3, uintptr(p4), a5
	r1, r2, err = purego.SyscallN(fn, buf.args[:n]...)
	*buf = bsslSyscallArgs{}
	bsslSyscallArgsPool.Put(buf)
	return r1, r2, err
}
