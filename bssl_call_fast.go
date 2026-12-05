//go:build ((linux || darwin) && (amd64 || arm64)) || (linux && arm && arm.7)

package chrometls

import (
	"sync"
	"unsafe"
)

type bsslCall5Args struct {
	fn, a1, a2, a3, a4, a5 uintptr
	r1, r2                 uintptr
}

//go:linkname bsslRuntimeCgocall runtime.cgocall
func bsslRuntimeCgocall(fn uintptr, arg unsafe.Pointer) int32

var bsslCall5XABI0 uintptr

var bsslCall5ArgsPool = sync.Pool{New: func() any { return new(bsslCall5Args) }}

func bsslCallFast(fn uintptr, _ int, a1, a2, a3, a4, a5 uintptr) (r1, r2, err uintptr) {
	args := bsslCall5ArgsPool.Get().(*bsslCall5Args)
	args.fn, args.a1, args.a2, args.a3, args.a4, args.a5 = fn, a1, a2, a3, a4, a5
	bsslRuntimeCgocall(bsslCall5XABI0, unsafe.Pointer(args))
	r1, r2 = args.r1, args.r2
	*args = bsslCall5Args{}
	bsslCall5ArgsPool.Put(args)
	return r1, r2, 0
}
