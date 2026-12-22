//go:build windows && (amd64 || arm64)

package chrometls

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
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

func TestRejectsZeroSectionAlignment(t *testing.T) {
	data := slices.Clone(bsslReadBundledDLL(t))
	peOffset := binary.LittleEndian.Uint32(data[0x3c:])
	// OptionalHeader64.SectionAlignment is at offset 32 into the optional header.
	sectionAlignOffset := peOffset + 4 + uint32(binary.Size(pe.FileHeader{})) + 32
	binary.LittleEndian.PutUint32(data[sectionAlignOffset:], 0)

	if _, err := bsslLoadMemoryModule(data); err == nil {
		t.Fatal("bsslLoadMemoryModule accepted SectionAlignment == 0")
	}
}

func TestRejectsOddRelocationBlockSize(t *testing.T) {
	image := make([]byte, 0x2000)
	relocRVA := uint32(0x1000)
	binary.LittleEndian.PutUint32(image[relocRVA:], 0x1000)
	binary.LittleEndian.PutUint32(image[relocRVA+4:], 9) // invalid odd blockSize

	mod := &bsslMemoryModule{
		image: image,
		size:  uintptr(len(image)),
		optHeader: pe.OptionalHeader64{
			SizeOfImage:         uint32(len(image)),
			NumberOfRvaAndSizes: 16,
		},
	}
	mod.optHeader.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_BASERELOC] = pe.DataDirectory{
		VirtualAddress: relocRVA,
		Size:           9,
	}
	if err := mod.applyBaseRelocations(0x10000); err == nil {
		t.Fatal("applyBaseRelocations accepted odd blockSize")
	}
}

func TestBuildImportTableFailsOnMissingSymbol(t *testing.T) {
	image := make([]byte, 0x2000)
	importDirRVA := uint32(0x1000)
	dllNameRVA := uint32(0x1080)
	iltRVA := uint32(0x10a0)
	iatRVA := uint32(0x10c0)
	hintNameRVA := uint32(0x10e0)

	copy(image[dllNameRVA:], "KERNEL32.dll\x00")
	copy(image[hintNameRVA+2:], "ChromeTLSNonExistentProc12345\x00")
	binary.LittleEndian.PutUint64(image[iltRVA:], uint64(hintNameRVA))

	// First import descriptor (followed by zeroed terminator descriptor).
	binary.LittleEndian.PutUint32(image[importDirRVA+0:], iltRVA)
	binary.LittleEndian.PutUint32(image[importDirRVA+12:], dllNameRVA)
	binary.LittleEndian.PutUint32(image[importDirRVA+16:], iatRVA)

	mod := &bsslMemoryModule{
		image: image,
		size:  uintptr(len(image)),
		optHeader: pe.OptionalHeader64{
			SizeOfImage:         uint32(len(image)),
			NumberOfRvaAndSizes: 16,
		},
	}
	mod.optHeader.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_IMPORT] = pe.DataDirectory{
		VirtualAddress: importDirRVA,
		Size:           40,
	}
	defer func() {
		for _, h := range mod.imports {
			_ = syscall.FreeLibrary(h)
		}
	}()

	err := mod.buildImportTable()
	if err == nil {
		t.Fatal("buildImportTable succeeded for nonexistent import symbol")
	}
	if !strings.Contains(err.Error(), "ChromeTLSNonExistentProc12345") {
		t.Fatalf("buildImportTable error = %q, want missing symbol name", err)
	}
}

func TestBuildPageProtections(t *testing.T) {
	oh := &pe.OptionalHeader64{
		SectionAlignment: 0x1000,
		SizeOfHeaders:    0x400,
		SizeOfImage:      0x5000,
	}
	sections := []pe.SectionHeader{
		// Page 1: read-only immediately following read-only headers on page 0.
		{
			Name:            ".rdata",
			VirtualAddress:  0x1000,
			VirtualSize:     0x1000,
			Characteristics: pe.IMAGE_SCN_MEM_READ,
		},
		// Page 2: execute-only (must not gain READ).
		{
			Name:            ".xo",
			VirtualAddress:  0x2000,
			VirtualSize:     0x1000,
			Characteristics: pe.IMAGE_SCN_MEM_EXECUTE,
		},
		// Page 3: no-access section alone.
		{
			Name:            ".none",
			VirtualAddress:  0x3000,
			VirtualSize:     0x1000,
			Characteristics: 0,
		},
		// Page 4: shared page with read-only and no-access sections must stay readable.
		{
			Name:            ".ro4",
			VirtualAddress:  0x4000,
			VirtualSize:     0x200,
			Characteristics: pe.IMAGE_SCN_MEM_READ,
		},
		{
			Name:            ".na4",
			VirtualAddress:  0x4200,
			VirtualSize:     0x200,
			Characteristics: 0,
		},
	}

	got := bsslBuildPageProtections(0x5000, oh, sections)
	want := []bsslPageRange{
		{offset: 0x0000, length: 0x2000, protection: bsslPageReadOnly},
		{offset: 0x2000, length: 0x1000, protection: bsslPageExecute},
		{offset: 0x3000, length: 0x1000, protection: bsslPageNoAccess},
		{offset: 0x4000, length: 0x1000, protection: bsslPageReadOnly},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("bsslBuildPageProtections = %+v, want %+v", got, want)
	}
}

func TestGetProcAddressRejectsNullFunctionRVA(t *testing.T) {
	image := make([]byte, 0x2000)
	exportDirRVA := uint32(0x1000)
	funcsRVA := uint32(0x1040)
	namesRVA := uint32(0x1050)
	ordinalsRVA := uint32(0x1060)
	nameStrRVA := uint32(0x1070)

	copy(image[nameStrRVA:], "null_export\x00")
	binary.LittleEndian.PutUint32(image[exportDirRVA+20:], 1)
	binary.LittleEndian.PutUint32(image[exportDirRVA+24:], 1)
	binary.LittleEndian.PutUint32(image[exportDirRVA+28:], funcsRVA)
	binary.LittleEndian.PutUint32(image[exportDirRVA+32:], namesRVA)
	binary.LittleEndian.PutUint32(image[exportDirRVA+36:], ordinalsRVA)
	binary.LittleEndian.PutUint32(image[namesRVA:], nameStrRVA)
	binary.LittleEndian.PutUint16(image[ordinalsRVA:], 0)
	binary.LittleEndian.PutUint32(image[funcsRVA:], 0)

	mod := &bsslMemoryModule{
		base:  0x180000000,
		image: image,
		size:  uintptr(len(image)),
		optHeader: pe.OptionalHeader64{
			SizeOfImage:         uint32(len(image)),
			NumberOfRvaAndSizes: 16,
		},
	}
	mod.optHeader.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_EXPORT] = pe.DataDirectory{
		VirtualAddress: exportDirRVA,
		Size:           0x100,
	}

	if _, err := mod.bsslGetProcAddress("null_export"); err == nil {
		t.Fatal("bsslGetProcAddress accepted null function RVA")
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
