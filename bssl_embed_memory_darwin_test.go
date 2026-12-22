//go:build darwin && !ios && (amd64 || arm64)

package chrometls

import (
	"encoding/binary"
	"os"
	"syscall"
	"testing"
)

func TestEmbeddedMemoryCandidateIsFirst(t *testing.T) {
	candidates := bsslEmbeddedLibraryCandidates()
	if len(candidates) == 0 {
		t.Fatal("no embedded library candidates")
	}
	if candidates[0].key != "embedded:memory" {
		t.Fatalf("first embedded candidate = %q, want embedded:memory", candidates[0].key)
	}
	prepared, err := candidates[0].prepare()
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.bsslClose()
	if prepared.open == nil {
		t.Fatal("memory candidate has no open function")
	}
	if prepared.path != "memory:embedded" {
		t.Fatalf("memory candidate path = %q, want memory:embedded", prepared.path)
	}
}

func TestEmbeddedMemoryDylibLoadsWithoutExtraction(t *testing.T) {
	if bsslDarwinRunningUnderRosetta() {
		t.Skip("in-memory Mach-O loading is not supported under Rosetta")
	}
	cacheDir := t.TempDir()
	t.Setenv("CHROMETLS_CACHE_DIR", cacheDir)

	candidates := bsslEmbeddedLibraryCandidates()
	lib, err := bsslLoadLibraryCandidate(candidates[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if lib.opened.close != nil {
			lib.opened.close()
		}
	})

	ctx := lib.bsslCtxNew()
	if ctx == 0 {
		t.Fatal("chrome_tls_ctx_new returned a null context")
	}
	t.Cleanup(func() { lib.bsslCtxFree(ctx) })

	conn := lib.bsslConnNew(ctx, "example.com", nil, 0)
	if conn == 0 {
		t.Fatal("chrome_tls_conn_new returned a null connection")
	}
	t.Cleanup(func() { lib.bsslConnFree(conn) })

	if ret := lib.bsslConnHandshake(conn); ret != bsslWantRead {
		t.Fatalf("initial handshake = %d, want CHROME_TLS_WANT_READ (%d)", ret, bsslWantRead)
	}

	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("memory loading wrote files: %v", entries)
	}
}

func TestDarwinMachOMappingResolvesExportedSymbol(t *testing.T) {
	data, _, err := bsslEmbeddedLibraryData()
	if err != nil {
		t.Fatal(err)
	}
	mapped, err := bsslDarwinMapMachOImage(data)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := syscall.Munmap(mapped.mapping); err != nil {
			t.Error(err)
		}
	}()

	text := bsslDarwinFindLoadedTextSegment(mapped.loadAddress)
	if text == nil {
		t.Fatal("mapped image has no __TEXT segment")
	}
	slide := uint64(mapped.loadAddress) - text.VMAddr
	if address := bsslDarwinFindSymbol(mapped.loadAddress, "_chrome_tls_ctx_new", slide); address == 0 {
		t.Fatal("mapped image symbol _chrome_tls_ctx_new was not resolved")
	}
}

func TestDarwinMachORejectsInvalidImages(t *testing.T) {
	data, _, err := bsslEmbeddedLibraryData()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := bsslDarwinSelectCurrentArchMachOSlice(data[:0x40]); err == nil {
		t.Fatal("loader accepted a truncated Mach-O image")
	}

	wrongCPU := append([]byte(nil), data...)
	binary.LittleEndian.PutUint32(wrongCPU[4:], 7) // CPU_TYPE_X86
	if _, err := bsslDarwinSelectCurrentArchMachOSlice(wrongCPU); err == nil {
		t.Fatal("loader accepted a foreign-architecture Mach-O image")
	}

	wrongType := append([]byte(nil), data...)
	binary.LittleEndian.PutUint32(wrongType[12:], 2) // MH_EXECUTE
	if _, err := bsslDarwinSelectCurrentArchMachOSlice(wrongType); err == nil {
		t.Fatal("loader accepted a Mach-O executable")
	}
}
