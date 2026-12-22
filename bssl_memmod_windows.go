// SPDX-License-Identifier: MPL-2.0
//
// This pure-Go PE memory loader is derived from the loading design in
// fancycode/MemoryModule and hajimehoshi/go-memorymodule (MPL-2.0), with
// additional support for TLS callbacks, exception tables, validation, and
// cleanup.

//go:build windows && (amd64 || arm64)

package chrometls

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	bsslMemCommit            = 0x00001000
	bsslMemReserve           = 0x00002000
	bsslMemRelease           = 0x00008000
	bsslPageNoAccess         = 0x01
	bsslPageReadOnly         = 0x02
	bsslPageReadWrite        = 0x04
	bsslPageExecute          = 0x10
	bsslPageExecuteRead      = 0x20
	bsslPageExecuteReadWrite = 0x40
	bsslDLLProcessAttach     = 1
	bsslDLLProcessDetach     = 0
	bsslLoadLibrarySystem32  = 0x00000800
	bsslMaxMemoryImage       = 1 << 30
)

const bsslMemoryModuleSupported = true

const (
	bsslSectionRead uint8 = 1 << iota
	bsslSectionWrite
	bsslSectionExecute
)

var bsslMemoryMachine, bsslMemoryRuntimeFunctionSize = bsslWindowsMemoryLayout()

func bsslWindowsMemoryLayout() (uint16, uint32) {
	switch runtime.GOARCH {
	case "amd64":
		return pe.IMAGE_FILE_MACHINE_AMD64, 12
	case "arm64":
		return pe.IMAGE_FILE_MACHINE_ARM64, 8
	default:
		panic("chrometls: unsupported Windows architecture " + runtime.GOARCH)
	}
}

var (
	bsslKernel32                   = syscall.NewLazyDLL("kernel32.dll")
	bsslNtdll                      = syscall.NewLazyDLL("ntdll.dll")
	bsslProcVirtualAlloc           = bsslKernel32.NewProc("VirtualAlloc")
	bsslProcVirtualFree            = bsslKernel32.NewProc("VirtualFree")
	bsslProcVirtualProtect         = bsslKernel32.NewProc("VirtualProtect")
	bsslProcFlushInstructionCache  = bsslKernel32.NewProc("FlushInstructionCache")
	bsslProcLoadLibraryExW         = bsslKernel32.NewProc("LoadLibraryExW")
	bsslProcGetProcAddress         = bsslKernel32.NewProc("GetProcAddress")
	bsslProcRtlAddFunctionTable    = bsslNtdll.NewProc("RtlAddFunctionTable")
	bsslProcRtlDeleteFunctionTable = bsslNtdll.NewProc("RtlDeleteFunctionTable")
)

type bsslPageRange struct {
	offset     uintptr
	length     uintptr
	protection uint32
}

// bsslMemoryModule is a manually mapped PE image.
type bsslMemoryModule struct {
	base          uintptr
	image         []byte
	size          uintptr
	preferredBase uint64
	optHeader     pe.OptionalHeader64
	sections      []pe.SectionHeader
	relocated     bool
	imports       []syscall.Handle

	entry       uintptr
	initialized bool
	tlsAttached bool

	tlsCallbacksRVA uint32
	hasTLSCallbacks bool

	functionTable uintptr
	functionCount uint32

	released bool
}

func bsslPointerFromUintptr(value uintptr) unsafe.Pointer

// bsslLoadMemoryModule maps, relocates, imports, initializes, and attaches a
// PE32+ DLL from data without creating a file.
func bsslLoadMemoryModule(data []byte) (module *bsslMemoryModule, err error) {
	f, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("parse PE: %w", err)
	}
	oh, ok := f.OptionalHeader.(*pe.OptionalHeader64)
	if !ok {
		return nil, errors.New("unsupported non-PE32+ image")
	}
	if f.Machine != bsslMemoryMachine {
		return nil, fmt.Errorf("PE machine %#x does not match %s", f.Machine, runtime.GOARCH)
	}
	if f.Characteristics&pe.IMAGE_FILE_DLL == 0 {
		return nil, errors.New("PE image is not a DLL")
	}
	if oh.SectionAlignment == 0 {
		return nil, errors.New("invalid SectionAlignment 0")
	}
	if oh.SizeOfImage == 0 || oh.SizeOfImage > bsslMaxMemoryImage {
		return nil, fmt.Errorf("invalid SizeOfImage %#x", oh.SizeOfImage)
	}
	if oh.SizeOfImage%oh.SectionAlignment != 0 {
		return nil, fmt.Errorf("SizeOfImage %#x is not section-aligned", oh.SizeOfImage)
	}
	if oh.SizeOfHeaders == 0 || oh.SizeOfHeaders > oh.SizeOfImage || uint64(oh.SizeOfHeaders) > uint64(len(data)) {
		return nil, fmt.Errorf("invalid SizeOfHeaders %#x", oh.SizeOfHeaders)
	}

	sections := make([]pe.SectionHeader, len(f.Sections))
	lastSectionEnd := uint64(oh.SizeOfHeaders)
	for i, section := range f.Sections {
		sections[i] = section.SectionHeader
		if section.VirtualAddress > oh.SizeOfImage {
			return nil, fmt.Errorf("section %s virtual address is outside the image", section.Name)
		}
		virtualEnd := uint64(section.VirtualAddress) + uint64(section.VirtualSize)
		rawEnd := uint64(section.VirtualAddress) + uint64(section.Size)
		if virtualEnd > uint64(oh.SizeOfImage) || rawEnd > uint64(oh.SizeOfImage) {
			return nil, fmt.Errorf("section %s extends past the image", section.Name)
		}
		if section.Size != 0 {
			if uint64(section.Offset) > uint64(len(data)) ||
				uint64(section.Size) > uint64(len(data))-uint64(section.Offset) {
				return nil, fmt.Errorf("section %s raw data is outside the file", section.Name)
			}
		}
		if virtualEnd > lastSectionEnd {
			lastSectionEnd = virtualEnd
		}
	}
	if lastSectionEnd > uint64(oh.SizeOfImage) {
		return nil, errors.New("sections exceed SizeOfImage")
	}

	base, allocErr := bsslVirtualAlloc(uintptr(oh.ImageBase), uintptr(oh.SizeOfImage),
		bsslMemReserve|bsslMemCommit, bsslPageReadWrite)
	if allocErr != nil {
		base = 0
	}

	module = &bsslMemoryModule{
		base:          base,
		size:          uintptr(oh.SizeOfImage),
		preferredBase: oh.ImageBase,
		optHeader:     *oh,
		sections:      sections,
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer func() {
		if err != nil {
			module.bsslFree()
		}
	}()

	if base == 0 {
		var blocked []uintptr
		defer func() {
			for _, addr := range blocked {
				_, _, _ = bsslProcVirtualFree.Call(addr, 0, bsslMemRelease)
			}
		}()
		for len(blocked) < 64 {
			reserved, reserveErr := bsslVirtualAlloc(0, uintptr(oh.SizeOfImage),
				bsslMemReserve, bsslPageNoAccess)
			if reserveErr != nil {
				return nil, fmt.Errorf("reserve image memory: %w", reserveErr)
			}
			if reserved>>32 == (reserved+uintptr(oh.SizeOfImage)-1)>>32 {
				committed, commitErr := bsslVirtualAlloc(reserved, uintptr(oh.SizeOfImage),
					bsslMemCommit, bsslPageReadWrite)
				if commitErr != nil {
					_, _, _ = bsslProcVirtualFree.Call(reserved, 0, bsslMemRelease)
					return nil, fmt.Errorf("commit image memory: %w", commitErr)
				}
				module.base = committed
				break
			}
			blocked = append(blocked, reserved)
		}
		if module.base == 0 {
			return nil, errors.New("could not allocate an image that stays within one 4 GiB region")
		}
	}

	module.image = bsslExternalBytes(module.base, int(oh.SizeOfImage))
	copy(module.image[:oh.SizeOfHeaders], data[:oh.SizeOfHeaders])
	for _, section := range sections {
		if section.Size == 0 {
			continue
		}
		copy(
			module.image[section.VirtualAddress:uint64(section.VirtualAddress)+uint64(section.Size)],
			data[section.Offset:uint64(section.Offset)+uint64(section.Size)],
		)
	}

	delta := uint64(module.base) - module.preferredBase
	if delta != 0 {
		if f.Characteristics&pe.IMAGE_FILE_RELOCS_STRIPPED != 0 {
			return nil, errors.New("image relocations are stripped and could not load at its preferred base")
		}
		if err := module.applyBaseRelocations(delta); err != nil {
			return nil, err
		}
		module.relocated = true
	}
	if err := module.writeOptionalImageBase(); err != nil {
		return nil, err
	}
	if err := module.buildImportTable(); err != nil {
		return nil, err
	}
	if err := module.initializeTLS(); err != nil {
		return nil, err
	}
	if err := module.finalizeSections(); err != nil {
		return nil, err
	}
	if err := module.registerExceptionTable(); err != nil {
		return nil, err
	}
	currentProcess, _ := syscall.GetCurrentProcess()
	flushed, _, flushErr := bsslProcFlushInstructionCache.Call(
		uintptr(currentProcess), module.base, module.size,
	)
	if uint32(flushed) == 0 {
		return nil, fmt.Errorf("flush instruction cache: %w", flushErr)
	}

	if module.hasTLSCallbacks {
		if err := module.callTLSCallbacks(bsslDLLProcessAttach); err != nil {
			return nil, err
		}
		module.tlsAttached = true
	}
	if oh.AddressOfEntryPoint != 0 {
		if uint64(oh.AddressOfEntryPoint) >= uint64(oh.SizeOfImage) {
			return nil, fmt.Errorf("entry point %#x is outside the image", oh.AddressOfEntryPoint)
		}
		module.entry = module.base + uintptr(oh.AddressOfEntryPoint)
		r1, _, _ := syscall.SyscallN(module.entry, module.base, bsslDLLProcessAttach, 0)
		if uint32(r1) == 0 {
			return nil, errors.New("DLL process attach failed")
		}
		module.initialized = true
	}
	return module, nil
}

func (m *bsslMemoryModule) applyBaseRelocations(delta uint64) error {
	if m == nil {
		return errors.New("nil memory module")
	}
	directory := bsslDataDirectory(&m.optHeader, pe.IMAGE_DIRECTORY_ENTRY_BASERELOC)
	if directory.Size == 0 {
		return errors.New("image has no base relocations but could not load at its preferred base")
	}
	relocations, err := m.rvaSlice(directory.VirtualAddress, directory.Size)
	if err != nil {
		return fmt.Errorf("base relocation directory: %w", err)
	}
	for offset := uint32(0); offset < directory.Size; {
		if directory.Size-offset < 8 {
			return errors.New("truncated base relocation block")
		}
		bsslPageRVA := binary.LittleEndian.Uint32(relocations[offset:])
		blockSize := binary.LittleEndian.Uint32(relocations[offset+4:])
		if blockSize < 8 || blockSize%2 != 0 || blockSize > directory.Size-offset {
			return fmt.Errorf("invalid base relocation block size %#x", blockSize)
		}
		for entryOffset := offset + 8; entryOffset < offset+blockSize; entryOffset += 2 {
			entry := binary.LittleEndian.Uint16(relocations[entryOffset:])
			typ := uint32(entry >> 12)
			patchRVA := uint64(bsslPageRVA) + uint64(entry&0x0fff)
			switch typ {
			case 0: // IMAGE_REL_BASED_ABSOLUTE
			case 3: // IMAGE_REL_BASED_HIGHLOW
				if patchRVA+4 > uint64(len(m.image)) {
					return errors.New("HIGHLOW relocation is outside the image")
				}
				value := binary.LittleEndian.Uint32(m.image[patchRVA:])
				binary.LittleEndian.PutUint32(m.image[patchRVA:], uint32(uint64(value)+delta))
			case 10: // IMAGE_REL_BASED_DIR64
				if patchRVA+8 > uint64(len(m.image)) {
					return errors.New("DIR64 relocation is outside the image")
				}
				value := binary.LittleEndian.Uint64(m.image[patchRVA:])
				binary.LittleEndian.PutUint64(m.image[patchRVA:], value+delta)
			default:
				return fmt.Errorf("unsupported base relocation type %d", typ)
			}
		}
		offset += blockSize
	}
	return nil
}

func (m *bsslMemoryModule) writeOptionalImageBase() error {
	if len(m.image) < 0x40 {
		return errors.New("PE image is too small for DOS headers")
	}
	peOffset := uint64(binary.LittleEndian.Uint32(m.image[0x3c:]))
	optionalOffset := peOffset + 4 + uint64(binary.Size(pe.FileHeader{}))
	imageBaseOffset := optionalOffset + 24
	if imageBaseOffset+8 > uint64(m.optHeader.SizeOfHeaders) || imageBaseOffset+8 > uint64(len(m.image)) {
		return errors.New("optional header is outside the image")
	}
	binary.LittleEndian.PutUint64(m.image[imageBaseOffset:], uint64(m.base))
	m.optHeader.ImageBase = uint64(m.base)
	return nil
}

func (m *bsslMemoryModule) buildImportTable() error {
	directory := bsslDataDirectory(&m.optHeader, pe.IMAGE_DIRECTORY_ENTRY_IMPORT)
	if directory.Size == 0 {
		return nil
	}
	if _, err := m.rvaSlice(directory.VirtualAddress, directory.Size); err != nil {
		return fmt.Errorf("import directory: %w", err)
	}
	for descriptorOffset := uint32(0); ; descriptorOffset += 20 {
		if descriptorOffset+20 > directory.Size {
			return errors.New("import descriptor table is not null-terminated")
		}
		descriptor, err := m.rvaSlice(directory.VirtualAddress+descriptorOffset, 20)
		if err != nil {
			return fmt.Errorf("import descriptor: %w", err)
		}
		originalFirstThunk := binary.LittleEndian.Uint32(descriptor[0:])
		nameRVA := binary.LittleEndian.Uint32(descriptor[12:])
		firstThunk := binary.LittleEndian.Uint32(descriptor[16:])
		if originalFirstThunk == 0 && nameRVA == 0 && firstThunk == 0 {
			return nil
		}
		if nameRVA == 0 {
			return errors.New("import descriptor has null DLL name")
		}
		bsslDLLName, err := m.cstring(nameRVA)
		if err != nil {
			return fmt.Errorf("import DLL name: %w", err)
		}
		handle, err := bsslLoadMemoryDependency(bsslDLLName)
		if err != nil {
			return err
		}
		m.imports = append(m.imports, handle)

		lookupRVA := originalFirstThunk
		if lookupRVA == 0 {
			lookupRVA = firstThunk
		}
		if lookupRVA == 0 || firstThunk == 0 {
			return fmt.Errorf("import DLL %q has no thunk table", bsslDLLName)
		}
		for index := uint64(0); ; index += 8 {
			lookup, err := m.rvaSlice64(uint64(lookupRVA)+index, 8)
			if err != nil {
				return fmt.Errorf("import lookup table for %q: %w", bsslDLLName, err)
			}
			thunk := binary.LittleEndian.Uint64(lookup)
			if thunk == 0 {
				break
			}
			var (
				address    uintptr
				importName string
			)
			if thunk&(uint64(1)<<63) != 0 {
				ordinal := uint16(thunk)
				importName = fmt.Sprintf("#%d", ordinal)
				address, err = bsslGetProcAddressOrdinal(handle, ordinal)
			} else {
				if thunk > math.MaxUint32-2 {
					return fmt.Errorf("invalid import-by-name RVA %#x for %q", thunk, bsslDLLName)
				}
				importName, err = m.cstring(uint32(thunk) + 2)
				if err != nil {
					return fmt.Errorf("import name for %q: %w", bsslDLLName, err)
				}
				address, err = bsslGetProcAddress(handle, importName)
			}
			if err != nil {
				return fmt.Errorf("resolve %s!%s: %w", bsslDLLName, importName, err)
			}
			target, err := m.rvaSlice64(uint64(firstThunk)+index, 8)
			if err != nil {
				return fmt.Errorf("import address table for %q: %w", bsslDLLName, err)
			}
			binary.LittleEndian.PutUint64(target, uint64(address))
		}
	}
}

// initializeTLS validates the PE TLS directory and locates any TLS callbacks.
//
// Implicit PE TLS (__declspec(thread) / _tls_index) reads from
// TEB->ThreadLocalStoragePointer managed by the Windows loader, which is
// separate from kernel32's explicit TlsAlloc/TlsSetValue slots. We therefore
// do not allocate a Win32 TlsAlloc slot or write a dynamic slot index into
// AddressOfIndex. chrometls is compiled with -fno-exceptions and uses explicit
// Win32 TLS APIs at runtime, while CRT initialization uses the TLS callbacks.
func (m *bsslMemoryModule) initializeTLS() error {
	directory := bsslDataDirectory(&m.optHeader, pe.IMAGE_DIRECTORY_ENTRY_TLS)
	if directory.Size == 0 {
		return nil
	}
	if directory.Size < 40 {
		return fmt.Errorf("TLS directory is too small: %#x", directory.Size)
	}
	tls, err := m.rvaSlice(directory.VirtualAddress, 40)
	if err != nil {
		return fmt.Errorf("TLS directory: %w", err)
	}
	start := binary.LittleEndian.Uint64(tls[0:])
	end := binary.LittleEndian.Uint64(tls[8:])
	indexAddress := binary.LittleEndian.Uint64(tls[16:])
	callbackAddress := binary.LittleEndian.Uint64(tls[24:])
	zeroFill := uintptr(binary.LittleEndian.Uint32(tls[32:]))

	if end < start {
		return errors.New("TLS raw-data range is inverted")
	}
	rawSize := uintptr(end - start)
	if rawSize > m.size || zeroFill > m.size || rawSize > m.size-zeroFill {
		return errors.New("TLS data size exceeds the image")
	}
	if rawSize != 0 {
		if _, err := m.vaToRVA(start, uint32(rawSize)); err != nil {
			return fmt.Errorf("TLS raw data: %w", err)
		}
	}
	if indexAddress != 0 {
		if _, err := m.vaToRVA(indexAddress, 4); err != nil {
			return fmt.Errorf("TLS AddressOfIndex: %w", err)
		}
	}
	if callbackAddress != 0 {
		callbackRVA, err := m.vaToRVA(callbackAddress, 8)
		if err != nil {
			return fmt.Errorf("TLS callbacks: %w", err)
		}
		for offset := uint64(0); ; offset += 8 {
			entry, err := m.rvaSlice64(uint64(callbackRVA)+offset, 8)
			if err != nil {
				return fmt.Errorf("TLS callback table: %w", err)
			}
			address := uintptr(binary.LittleEndian.Uint64(entry))
			if address == 0 {
				break
			}
			if address < m.base || address >= m.base+m.size {
				return fmt.Errorf("TLS callback %#x is outside the image", address)
			}
		}
		m.tlsCallbacksRVA = callbackRVA
		m.hasTLSCallbacks = true
	}
	return nil
}

func (m *bsslMemoryModule) callTLSCallbacks(reason uintptr) error {
	if !m.hasTLSCallbacks {
		return nil
	}
	for offset := uint64(0); ; offset += 8 {
		entry, err := m.rvaSlice64(uint64(m.tlsCallbacksRVA)+offset, 8)
		if err != nil {
			return fmt.Errorf("TLS callback table: %w", err)
		}
		address := uintptr(binary.LittleEndian.Uint64(entry))
		if address == 0 {
			return nil
		}
		if address < m.base || address >= m.base+m.size {
			return fmt.Errorf("TLS callback %#x is outside the image", address)
		}
		syscall.SyscallN(address, m.base, reason, 0)
	}
}

func bsslBuildPageProtections(size uintptr, oh *pe.OptionalHeader64, sections []pe.SectionHeader) []bsslPageRange {
	pageSize := uintptr(oh.SectionAlignment)
	if pageSize < 0x1000 {
		pageSize = 0x1000
	}
	pageCount := (size + pageSize - 1) / pageSize
	pageFlags := make([]uint8, pageCount)

	headerPages := (uintptr(oh.SizeOfHeaders) + pageSize - 1) / pageSize
	if headerPages > pageCount {
		headerPages = pageCount
	}
	for p := uintptr(0); p < headerPages; p++ {
		pageFlags[p] |= bsslSectionRead
	}

	for _, section := range sections {
		span := uintptr(max(section.VirtualSize, section.Size))
		if span == 0 {
			continue
		}
		start := uintptr(section.VirtualAddress) / pageSize
		if start >= pageCount {
			continue
		}
		end := (uintptr(section.VirtualAddress) + span + pageSize - 1) / pageSize
		if end > pageCount {
			end = pageCount
		}
		flags := bsslSectionPageFlags(section.Characteristics)
		for p := start; p < end; p++ {
			pageFlags[p] |= flags
		}
	}

	var ranges []bsslPageRange
	for page := uintptr(0); page < pageCount; {
		start := page
		protection := bsslPageProtection(pageFlags[page])
		for page < pageCount && bsslPageProtection(pageFlags[page]) == protection {
			page++
		}
		offset := start * pageSize
		endOffset := page * pageSize
		if endOffset > size {
			endOffset = size
		}
		if endOffset <= offset {
			continue
		}
		ranges = append(ranges, bsslPageRange{
			offset:     offset,
			length:     endOffset - offset,
			protection: protection,
		})
	}
	return ranges
}

func (m *bsslMemoryModule) finalizeSections() error {
	for _, r := range bsslBuildPageProtections(m.size, &m.optHeader, m.sections) {
		address := m.base + r.offset
		var oldProtection uint32
		ok, _, callErr := bsslProcVirtualProtect.Call(
			address, r.length, uintptr(r.protection), uintptr(unsafe.Pointer(&oldProtection)),
		)
		if uint32(ok) == 0 {
			return fmt.Errorf("VirtualProtect %#x+%#x: %w", address, r.length, callErr)
		}
	}
	return nil
}

func bsslSectionPageFlags(characteristics uint32) uint8 {
	var flags uint8
	if characteristics&pe.IMAGE_SCN_MEM_READ != 0 {
		flags |= bsslSectionRead
	}
	if characteristics&pe.IMAGE_SCN_MEM_WRITE != 0 {
		flags |= bsslSectionWrite
	}
	if characteristics&pe.IMAGE_SCN_MEM_EXECUTE != 0 {
		flags |= bsslSectionExecute
	}
	return flags
}

func bsslPageProtection(flags uint8) uint32 {
	execute := flags&bsslSectionExecute != 0
	read := flags&bsslSectionRead != 0
	write := flags&bsslSectionWrite != 0
	switch {
	case execute && write:
		return bsslPageExecuteReadWrite
	case execute && read:
		return bsslPageExecuteRead
	case execute:
		return bsslPageExecute
	case write:
		return bsslPageReadWrite
	case read:
		return bsslPageReadOnly
	default:
		return bsslPageNoAccess
	}
}

func (m *bsslMemoryModule) registerExceptionTable() error {
	directory := bsslDataDirectory(&m.optHeader, pe.IMAGE_DIRECTORY_ENTRY_EXCEPTION)
	if directory.Size == 0 {
		return nil
	}
	if directory.Size%bsslMemoryRuntimeFunctionSize != 0 {
		return fmt.Errorf("exception directory size %#x is not a multiple of %d",
			directory.Size, bsslMemoryRuntimeFunctionSize)
	}
	table, err := m.rvaSlice(directory.VirtualAddress, directory.Size)
	if err != nil {
		return fmt.Errorf("exception directory: %w", err)
	}
	tableAddr := uintptr(unsafe.Pointer(&table[0]))
	count := directory.Size / bsslMemoryRuntimeFunctionSize
	ok, _, callErr := bsslProcRtlAddFunctionTable.Call(tableAddr, uintptr(count), m.base)
	if byte(ok) == 0 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return fmt.Errorf("RtlAddFunctionTable: %w", callErr)
		}
		return errors.New("RtlAddFunctionTable failed")
	}
	m.functionTable = tableAddr
	m.functionCount = count
	return nil
}

// bsslGetProcAddress resolves a named export from the mapped image.
func (m *bsslMemoryModule) bsslGetProcAddress(name string) (uintptr, error) {
	if m == nil || m.base == 0 || len(name) == 0 {
		return 0, errors.New("invalid memory module or empty export name")
	}
	oh := &m.optHeader
	directory := bsslDataDirectory(oh, pe.IMAGE_DIRECTORY_ENTRY_EXPORT)
	if directory.Size == 0 {
		return 0, fmt.Errorf("export %q not found: image has no export directory", name)
	}
	exports, err := m.rvaSlice(directory.VirtualAddress, 40)
	if err != nil {
		return 0, fmt.Errorf("export directory: %w", err)
	}
	numberOfFunctions := binary.LittleEndian.Uint32(exports[20:])
	numberOfNames := binary.LittleEndian.Uint32(exports[24:])
	addressOfFunctions := binary.LittleEndian.Uint32(exports[28:])
	addressOfNames := binary.LittleEndian.Uint32(exports[32:])
	addressOfNameOrdinals := binary.LittleEndian.Uint32(exports[36:])
	if numberOfFunctions == 0 || numberOfNames == 0 {
		return 0, fmt.Errorf("export %q not found: image exports no names", name)
	}

	exportStart := uint64(directory.VirtualAddress)
	exportEnd := exportStart + uint64(directory.Size)
	for index := uint32(0); index < numberOfNames; index++ {
		nameRVA, err := m.uint32At64(uint64(addressOfNames) + uint64(index)*4)
		if err != nil {
			return 0, err
		}
		exportName, err := m.cstring(nameRVA)
		if err != nil {
			return 0, err
		}
		if exportName != name {
			continue
		}
		ordinalIndex, err := m.uint16At64(uint64(addressOfNameOrdinals) + uint64(index)*2)
		if err != nil {
			return 0, err
		}
		if uint32(ordinalIndex) >= numberOfFunctions {
			return 0, fmt.Errorf("export %q has invalid ordinal index %d", name, ordinalIndex)
		}
		functionRVA, err := m.uint32At64(uint64(addressOfFunctions) + uint64(ordinalIndex)*4)
		if err != nil {
			return 0, err
		}
		if functionRVA == 0 {
			return 0, fmt.Errorf("export %q has null RVA", name)
		}
		if uint64(functionRVA) >= exportStart && uint64(functionRVA) < exportEnd {
			return 0, fmt.Errorf("forwarded export %q is unsupported", name)
		}
		if functionRVA >= oh.SizeOfImage {
			return 0, fmt.Errorf("export %q RVA %#x is outside the image", name, functionRVA)
		}
		return m.base + uintptr(functionRVA), nil
	}
	return 0, fmt.Errorf("export %q not found", name)
}

func (m *bsslMemoryModule) bsslHandle() uintptr {
	if m == nil {
		return 0
	}
	return m.base
}

// bsslFree detaches and releases the mapped image and its imported DLL references.
// The module must not be used after bsslFree returns.
func (m *bsslMemoryModule) bsslFree() {
	if m == nil || m.released {
		return
	}
	m.released = true
	if m.initialized && m.entry != 0 {
		syscall.SyscallN(m.entry, m.base, bsslDLLProcessDetach, 0)
	}
	if m.tlsAttached {
		_ = m.callTLSCallbacks(bsslDLLProcessDetach)
	}
	if m.functionTable != 0 {
		_, _, _ = bsslProcRtlDeleteFunctionTable.Call(m.functionTable)
		m.functionTable = 0
	}
	for _, handle := range m.imports {
		_ = syscall.FreeLibrary(handle)
	}
	m.imports = nil
	if m.base != 0 {
		_, _, _ = bsslProcVirtualFree.Call(m.base, 0, bsslMemRelease)
		m.base = 0
		m.image = nil
	}
}

func (m *bsslMemoryModule) rvaSlice(rva uint32, size uint32) ([]byte, error) {
	return m.rvaSlice64(uint64(rva), uint64(size))
}

func (m *bsslMemoryModule) rvaSlice64(rva uint64, size uint64) ([]byte, error) {
	imageLen := uint64(len(m.image))
	if size > imageLen || rva > imageLen-size {
		return nil, fmt.Errorf("RVA range %#x+%#x is outside the image", rva, size)
	}
	return m.image[rva : rva+size], nil
}

func bsslExternalBytes(address uintptr, size int) []byte {
	return unsafe.Slice((*byte)(bsslPointerFromUintptr(address)), size)
}

func (m *bsslMemoryModule) cstring(rva uint32) (string, error) {
	if uint64(rva) >= uint64(len(m.image)) {
		return "", fmt.Errorf("string RVA %#x is outside the image", rva)
	}
	remaining := m.image[rva:]
	for index, b := range remaining {
		if b == 0 {
			return string(remaining[:index]), nil
		}
	}
	return "", fmt.Errorf("unterminated string at RVA %#x", rva)
}

func (m *bsslMemoryModule) uint16At64(rva uint64) (uint16, error) {
	data, err := m.rvaSlice64(rva, 2)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(data), nil
}

func (m *bsslMemoryModule) uint32At64(rva uint64) (uint32, error) {
	data, err := m.rvaSlice64(rva, 4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(data), nil
}

func (m *bsslMemoryModule) vaToRVA(va uint64, size uint32) (uint32, error) {
	if va < uint64(m.base) || va-uint64(m.base) > uint64(math.MaxUint32) {
		return 0, fmt.Errorf("VA %#x is outside the mapped image", va)
	}
	rva := uint32(va - uint64(m.base))
	if uint64(rva)+uint64(size) > uint64(len(m.image)) {
		return 0, fmt.Errorf("VA range %#x+%#x is outside the mapped image", va, size)
	}
	return rva, nil
}

func bsslDataDirectory(oh *pe.OptionalHeader64, index int) pe.DataDirectory {
	if oh == nil || uint32(index) >= oh.NumberOfRvaAndSizes || index >= len(oh.DataDirectory) {
		return pe.DataDirectory{}
	}
	return oh.DataDirectory[index]
}

func bsslVirtualAlloc(address uintptr, size uintptr, allocationType uintptr, protection uintptr) (uintptr, error) {
	if size == 0 {
		return 0, errors.New("VirtualAlloc size is zero")
	}
	result, _, err := bsslProcVirtualAlloc.Call(address, size, allocationType, protection)
	if result == 0 {
		return 0, err
	}
	return result, nil
}

func bsslLoadMemoryDependency(name string) (syscall.Handle, error) {
	name16, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, fmt.Errorf("invalid DLL name %q: %w", name, err)
	}
	handle, _, callErr := bsslProcLoadLibraryExW.Call(
		uintptr(unsafe.Pointer(name16)), 0, bsslLoadLibrarySystem32,
	)
	runtime.KeepAlive(name16)
	if handle == 0 {
		return 0, fmt.Errorf("load dependency %q: %w", name, callErr)
	}
	return syscall.Handle(handle), nil
}

func bsslGetProcAddress(handle syscall.Handle, name string) (uintptr, error) {
	name8, err := syscall.BytePtrFromString(name)
	if err != nil {
		return 0, err
	}
	address, _, callErr := bsslProcGetProcAddress.Call(
		uintptr(handle), uintptr(unsafe.Pointer(name8)),
	)
	runtime.KeepAlive(name8)
	if address == 0 {
		return 0, callErr
	}
	return address, nil
}

func bsslGetProcAddressOrdinal(handle syscall.Handle, ordinal uint16) (uintptr, error) {
	address, _, callErr := bsslProcGetProcAddress.Call(uintptr(handle), uintptr(ordinal))
	if address == 0 {
		return 0, callErr
	}
	return address, nil
}
