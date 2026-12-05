//go:build (linux || darwin) && (amd64 || arm64 || arm)

package bssl

import (
	"sync"
	"unsafe"
)

type call5Args struct {
	fn, a1, a2, a3, a4, a5 uintptr
	r1, r2                 uintptr
}

//go:linkname runtimeCgocall runtime.cgocall
func runtimeCgocall(fn uintptr, arg unsafe.Pointer) int32

var call5XABI0 uintptr

var call5ArgsPool = sync.Pool{New: func() any { return new(call5Args) }}

func callFast(fn uintptr, _ int, a1, a2, a3, a4, a5 uintptr) (r1, r2, err uintptr) {
	args := call5ArgsPool.Get().(*call5Args)
	args.fn, args.a1, args.a2, args.a3, args.a4, args.a5 = fn, a1, a2, a3, a4, a5
	runtimeCgocall(call5XABI0, unsafe.Pointer(args))
	r1, r2 = args.r1, args.r2
	*args = call5Args{}
	call5ArgsPool.Put(args)
	return r1, r2, 0
}
