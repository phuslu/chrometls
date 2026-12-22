//go:build darwin && !ios && (amd64 || arm64)

package chrometls

import (
	"encoding/binary"
	"syscall"
	"testing"
)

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
