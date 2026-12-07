//go:build windows && (amd64 || arm64)

package chrometls

import (
	"bytes"
	"debug/pe"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

func TestLoadFromMemory(t *testing.T) {
	data := bsslReadBundledDLL(t)
	module, err := bsslLoadMemoryModule(data)
	if err != nil {
		t.Fatal(err)
	}
	defer module.bsslFree()

	ctxNew, err := module.bsslGetProcAddress("chrome_tls_ctx_new")
	if err != nil {
		t.Fatal(err)
	}
	ctxFree, err := module.bsslGetProcAddress("chrome_tls_ctx_free")
	if err != nil {
		t.Fatal(err)
	}
	ctx, _, _ := syscall.SyscallN(ctxNew)
	if ctx == 0 {
		t.Fatal("chrome_tls_ctx_new returned a null context")
	}
	syscall.SyscallN(ctxFree, ctx)
}

func TestRelocatesWhenPreferredBaseIsOccupied(t *testing.T) {
	data := bsslReadBundledDLL(t)
	file, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	oh := file.OptionalHeader.(*pe.OptionalHeader64)

	reservation, err := bsslVirtualAlloc(
		uintptr(oh.ImageBase),
		uintptr(oh.SizeOfImage),
		bsslMemReserve|bsslMemCommit,
		bsslPageReadWrite,
	)
	if err != nil {
		t.Skipf("preferred image base %#x is already occupied: %v", oh.ImageBase, err)
	}
	t.Cleanup(func() {
		_, _, _ = bsslProcVirtualFree.Call(reservation, 0, bsslMemRelease)
	})

	module, err := bsslLoadMemoryModule(data)
	if err != nil {
		t.Fatal(err)
	}
	defer module.bsslFree()
	if module.base == uintptr(oh.ImageBase) {
		t.Fatal("module reused the occupied preferred image base")
	}
	if !module.relocated {
		t.Fatal("module did not apply base relocations")
	}

	ctxNew, err := module.bsslGetProcAddress("chrome_tls_ctx_new")
	if err != nil {
		t.Fatal(err)
	}
	ctxFree, err := module.bsslGetProcAddress("chrome_tls_ctx_free")
	if err != nil {
		t.Fatal(err)
	}
	ctx, _, _ := syscall.SyscallN(ctxNew)
	if ctx == 0 {
		t.Fatal("relocated chrome_tls_ctx_new returned a null context")
	}
	syscall.SyscallN(ctxFree, ctx)
}

func TestRejectsTruncatedImage(t *testing.T) {
	data := bsslReadBundledDLL(t)
	if _, err := bsslLoadMemoryModule(data[:0x40]); err == nil {
		t.Fatal("Load accepted a truncated PE image")
	}
}

func bsslReadBundledDLL(t *testing.T) []byte {
	t.Helper()
	name := "chrometls-windows-" + runtime.GOARCH + ".dll"
	for _, path := range []string{filepath.Join("..", name), name} {
		data, err := os.ReadFile(path)
		if err == nil {
			return data
		}
		if !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	t.Fatalf("%s not found", name)
	return nil
}
