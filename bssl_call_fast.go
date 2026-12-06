//go:build ((linux || darwin) && (amd64 || arm64)) || (linux && arm && arm.7)

package chrometls

import (
	"sync"
	"unsafe"
)

type bsslCall5Args struct {
	fn, a1, a2, a3, a4, a5 uintptr
	r1, r2                 uintptr
	// Retain pointer arguments on the heap-allocated args struct so Go's
	// escape analysis keeps caller buffers off the movable goroutine stack
	// and alive across runtime.cgocall.
	p2, p4 unsafe.Pointer
}

//go:linkname bsslRuntimeCgocall runtime.cgocall
func bsslRuntimeCgocall(fn uintptr, arg unsafe.Pointer) int32

var bsslCall5XABI0 uintptr

var bsslCall5ArgsPool = sync.Pool{New: func() any { return new(bsslCall5Args) }}

func bsslCallFast(fn uintptr, _ int, a1 uintptr, p2 unsafe.Pointer, a3 uintptr, p4 unsafe.Pointer, a5 uintptr) (r1, r2, err uintptr) {
	args := bsslCall5ArgsPool.Get().(*bsslCall5Args)
	args.p2, args.p4 = p2, p4
	args.fn, args.a1, args.a2, args.a3, args.a4, args.a5 = fn, a1, uintptr(p2), a3, uintptr(p4), a5
	bsslRuntimeCgocall(bsslCall5XABI0, unsafe.Pointer(args))
	r1, r2 = args.r1, args.r2
	*args = bsslCall5Args{}
	bsslCall5ArgsPool.Put(args)
	return r1, r2, 0
}
