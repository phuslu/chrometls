//go:build !(((linux || darwin) && (amd64 || arm64)) || (linux && arm && arm.7))

package chrometls

import (
	"sync"

	"github.com/ebitengine/purego"
)

var bsslSyscallArgsPool = sync.Pool{New: func() any { return new([5]uintptr) }}

func bsslCallFast(fn uintptr, n int, a1, a2, a3, a4, a5 uintptr) (r1, r2, err uintptr) {
	argsPtr := bsslSyscallArgsPool.Get().(*[5]uintptr)
	args := argsPtr[:]
	args[0], args[1], args[2], args[3], args[4] = a1, a2, a3, a4, a5
	r1, r2, err = purego.SyscallN(fn, args[:n]...)
	*argsPtr = [5]uintptr{}
	bsslSyscallArgsPool.Put(argsPtr)
	return r1, r2, err
}
