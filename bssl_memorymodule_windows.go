// SPDX-License-Identifier: MPL-2.0
//
// This pure-Go PE memory loader is derived from the loading design in
// fancycode/MemoryModule and hajimehoshi/go-memorymodule (MPL-2.0), with
// additional support for TLS, exception tables, validation, and cleanup.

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
	bsslDLLThreadAttach      = 2
	bsslDLLProcessDetach     = 0
	bsslLoadLibrarySystem32  = 0x00000800
	bsslMaxMemoryImage       = 1 << 30
)

const (
	bsslSectionRead uint8 = 1 << iota
	bsslSectionWrite
	bsslSectionExecute
	bsslSectionNoAccess
)

var (
	bsslKernel32                   = syscall.NewLazyDLL("kernel32.dll")
	bsslNtdll                      = syscall.NewLazyDLL("ntdll.dll")
	bsslProcVirtualAlloc           = bsslKernel32.NewProc("VirtualAlloc")
	bsslProcVirtualFree            = bsslKernel32.NewProc("VirtualFree")
	bsslProcVirtualProtect         = bsslKernel32.NewProc("VirtualProtect")
	bsslProcFlushInstructionCache  = bsslKernel32.NewProc("FlushInstructionCache")
	bsslProcLoadLibraryExW         = bsslKernel32.NewProc("LoadLibraryExW")
	bsslProcGetProcAddress         = bsslKernel32.NewProc("GetProcAddress")
	bsslProcTlsAlloc               = bsslKernel32.NewProc("TlsAlloc")
	bsslProcTlsFree                = bsslKernel32.NewProc("TlsFree")
	bsslProcTlsSetValue            = bsslKernel32.NewProc("TlsSetValue")
	bsslProcRtlAddFunctionTable    = bsslNtdll.NewProc("RtlAddFunctionTable")
	bsslProcRtlDeleteFunctionTable = bsslNtdll.NewProc("RtlDeleteFunctionTable")
)

// bsslMemoryModule is a manually mapped PE image.
type bsslMemoryModule struct {
	base          uintptr
	image         []byte
	size          uintptr
	preferredBase uint64
	relocated     bool
	imports       []syscall.Handle
	blocked       []uintptr

	entry       uintptr
	initialized bool
	tlsAttached bool

	tlsIndex     uint32
	tlsIndexSet  bool
	tlsData      []byte
	tlsCallbacks uintptr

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
	if oh.SizeOfImage == 0 || oh.SizeOfImage > bsslMaxMemoryImage {
		return nil, fmt.Errorf("invalid SizeOfImage %#x", oh.SizeOfImage)
	}
	if oh.SizeOfImage%oh.SectionAlignment != 0 {
		return nil, fmt.Errorf("SizeOfImage %#x is not section-aligned", oh.SizeOfImage)
	}
	if oh.SizeOfHeaders == 0 || oh.SizeOfHeaders > oh.SizeOfImage || uint64(oh.SizeOfHeaders) > uint64(len(data)) {
		return nil, fmt.Errorf("invalid SizeOfHeaders %#x", oh.SizeOfHeaders)
	}

	lastSectionEnd := uint64(oh.SizeOfHeaders)
	for _, section := range f.Sections {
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

	base, err := bsslVirtualAlloc(uintptr(oh.ImageBase), uintptr(oh.SizeOfImage),
		bsslMemReserve|bsslMemCommit, bsslPageReadWrite)
	if err != nil {
		base = 0
	}

	module = &bsslMemoryModule{
		base:          base,
		size:          uintptr(oh.SizeOfImage),
		preferredBase: oh.ImageBase,
	}
	defer func() {
		if err != nil {
			module.bsslFree()
		}
	}()

	if base == 0 {
		for len(module.blocked) < 64 {
			base, err = bsslVirtualAlloc(0, uintptr(oh.SizeOfImage),
				bsslMemReserve|bsslMemCommit, bsslPageReadWrite)
			if err != nil {
				return nil, fmt.Errorf("reserve image memory: %w", err)
			}
			module.base = base
			if base>>32 == (base+uintptr(oh.SizeOfImage)-1)>>32 {
				err = nil
				break
			}
			module.blocked = append(module.blocked, base)
			module.base = 0
		}
		if module.base == 0 {
			return nil, errors.New("could not allocate an image that stays within one 4 GiB region")
		}
	}

	module.image = bsslExternalBytes(module.base, int(oh.SizeOfImage))
	copy(module.image[:oh.SizeOfHeaders], data[:oh.SizeOfHeaders])
	for _, section := range f.Sections {
		if section.Size == 0 {
			continue
		}
		copy(
			module.image[section.VirtualAddress:uint64(section.VirtualAddress)+uint64(section.Size)],
			data[section.Offset:uint64(section.Offset)+uint64(section.Size)],
		)
	}

	delta := int64(module.base) - int64(module.preferredBase)
	if delta != 0 {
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
	if flushed == 0 {
		return nil, fmt.Errorf("flush instruction cache: %w", flushErr)
	}

	if module.tlsCallbacks != 0 {
		if err := module.callTLSCallbacks(bsslDLLProcessAttach); err != nil {
			return nil, err
		}
		module.tlsAttached = true
		if err := module.callTLSCallbacks(bsslDLLThreadAttach); err != nil {
			return nil, err
		}
	}
	if oh.AddressOfEntryPoint != 0 {
		if uint64(oh.AddressOfEntryPoint) >= uint64(oh.SizeOfImage) {
			return nil, fmt.Errorf("entry point %#x is outside the image", oh.AddressOfEntryPoint)
		}
		module.entry = module.base + uintptr(oh.AddressOfEntryPoint)
		r1, _, _ := syscall.SyscallN(module.entry, module.base, bsslDLLProcessAttach, 0)
		if r1 == 0 {
			return nil, errors.New("DLL process attach failed")
		}
		module.initialized = true
	}
	return module, nil
}

func (m *bsslMemoryModule) applyBaseRelocations(delta int64) error {
	if m == nil {
		return errors.New("nil memory module")
	}
	oh, err := m.optionalHeader()
	if err != nil {
		return err
	}
	directory := bsslDataDirectory(oh, pe.IMAGE_DIRECTORY_ENTRY_BASERELOC)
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
		if blockSize < 8 || blockSize > directory.Size-offset {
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
				binary.LittleEndian.PutUint32(m.image[patchRVA:], uint32(uint64(value)+uint64(delta)))
			case 10: // IMAGE_REL_BASED_DIR64
				if patchRVA+8 > uint64(len(m.image)) {
					return errors.New("DIR64 relocation is outside the image")
				}
				value := binary.LittleEndian.Uint64(m.image[patchRVA:])
				binary.LittleEndian.PutUint64(m.image[patchRVA:], value+uint64(delta))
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
	if imageBaseOffset+8 > uint64(len(m.image)) {
		return errors.New("optional header is outside the image")
	}
	binary.LittleEndian.PutUint64(m.image[imageBaseOffset:], uint64(m.base))
	return nil
}

func (m *bsslMemoryModule) buildImportTable() error {
	oh, err := m.optionalHeader()
	if err != nil {
		return err
	}
	directory := bsslDataDirectory(oh, pe.IMAGE_DIRECTORY_ENTRY_IMPORT)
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
		for index := uint32(0); ; index += 8 {
			lookup, err := m.rvaSlice(lookupRVA+index, 8)
			if err != nil {
				return fmt.Errorf("import lookup table for %q: %w", bsslDLLName, err)
			}
			thunk := binary.LittleEndian.Uint64(lookup)
			if thunk == 0 {
				break
			}
			var address uintptr
			if thunk&(uint64(1)<<63) != 0 {
				address, err = bsslGetProcAddressOrdinal(handle, uint16(thunk))
			} else {
				if thunk > math.MaxUint32 {
					return fmt.Errorf("invalid import-by-name RVA %#x for %q", thunk, bsslDLLName)
				}
				name, err := m.cstring(uint32(thunk) + 2)
				if err != nil {
					return fmt.Errorf("import name for %q: %w", bsslDLLName, err)
				}
				address, err = bsslGetProcAddress(handle, name)
			}
			if err != nil {
				return fmt.Errorf("resolve %s!%s: %w", bsslDLLName, bsslImportDescription(thunk), err)
			}
			target, err := m.rvaSlice(firstThunk+index, 8)
			if err != nil {
				return fmt.Errorf("import address table for %q: %w", bsslDLLName, err)
			}
			binary.LittleEndian.PutUint64(target, uint64(address))
		}
	}
}

func (m *bsslMemoryModule) initializeTLS() error {
	oh, err := m.optionalHeader()
	if err != nil {
		return err
	}
	directory := bsslDataDirectory(oh, pe.IMAGE_DIRECTORY_ENTRY_TLS)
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
	if indexAddress == 0 {
		return errors.New("TLS AddressOfIndex is null")
	}
	indexRVA, err := m.vaToRVA(indexAddress, 4)
	if err != nil {
		return fmt.Errorf("TLS AddressOfIndex: %w", err)
	}
	if callbackAddress != 0 {
		callbackRVA, err := m.vaToRVA(callbackAddress, 8)
		if err != nil {
			return fmt.Errorf("TLS callbacks: %w", err)
		}
		m.tlsCallbacks = m.base + uintptr(callbackRVA)
	}

	m.tlsData = make([]byte, rawSize+zeroFill)
	if len(m.tlsData) != 0 {
		if rawSize != 0 {
			sourceRVA, err := m.vaToRVA(start, uint32(rawSize))
			if err != nil {
				return fmt.Errorf("TLS raw data: %w", err)
			}
			copy(m.tlsData, m.image[sourceRVA:uint64(sourceRVA)+uint64(rawSize)])
		}
	}

	index, _, callErr := bsslProcTlsAlloc.Call()
	if index == uintptr(^uint32(0)) {
		return fmt.Errorf("TlsAlloc: %w", callErr)
	}
	m.tlsIndex = uint32(index)
	m.tlsIndexSet = true
	binary.LittleEndian.PutUint32(m.image[indexRVA:], m.tlsIndex)
	var tlsDataPointer uintptr
	if len(m.tlsData) != 0 {
		tlsDataPointer = uintptr(unsafe.Pointer(&m.tlsData[0]))
	}
	ok, _, callErr := bsslProcTlsSetValue.Call(index, tlsDataPointer)
	if ok == 0 {
		return fmt.Errorf("TlsSetValue: %w", callErr)
	}
	return nil
}

func (m *bsslMemoryModule) callTLSCallbacks(reason uintptr) error {
	if m.tlsCallbacks == 0 {
		return nil
	}
	for offset := uintptr(0); ; offset += unsafe.Sizeof(uintptr(0)) {
		callbackRVA := m.tlsCallbacks - m.base + offset
		callback, err := m.at(callbackRVA, uintptr(unsafe.Sizeof(uintptr(0))))
		if err != nil {
			return fmt.Errorf("TLS callback table: %w", err)
		}
		address := *(*uintptr)(callback)
		if address == 0 {
			return nil
		}
		if address < m.base || address >= m.base+m.size {
			return fmt.Errorf("TLS callback %#x is outside the image", address)
		}
		syscall.SyscallN(address, m.base, reason, 0)
	}
}

func (m *bsslMemoryModule) finalizeSections() error {
	oh, err := m.optionalHeader()
	if err != nil {
		return err
	}
	bsslPageSize := uintptr(oh.SectionAlignment)
	if bsslPageSize < 0x1000 {
		bsslPageSize = 0x1000
	}
	bsslPageCount := (m.size + bsslPageSize - 1) / bsslPageSize
	bsslPageFlags := make([]uint8, bsslPageCount)
	for i := range bsslPageFlags {
		bsslPageFlags[i] = bsslSectionRead
	}

	f, err := pe.NewFile(bytes.NewReader(m.image))
	if err != nil {
		return fmt.Errorf("parse mapped PE sections: %w", err)
	}
	for _, section := range f.Sections {
		start := uintptr(section.VirtualAddress) / bsslPageSize
		end := (uintptr(section.VirtualAddress) + uintptr(max(section.VirtualSize, section.Size)) + bsslPageSize - 1) / bsslPageSize
		if end > bsslPageCount {
			end = bsslPageCount
		}
		flags := bsslSectionPageFlags(section.Characteristics)
		for page := start; page < end; page++ {
			bsslPageFlags[page] |= flags
		}
	}

	for page := uintptr(0); page < bsslPageCount; {
		start := page
		protection := bsslPageProtection(bsslPageFlags[page])
		for page < bsslPageCount && bsslPageProtection(bsslPageFlags[page]) == protection {
			page++
		}
		address := m.base + start*bsslPageSize
		length := (page - start) * bsslPageSize
		if start == 0 {
			length = uintptr(oh.SizeOfHeaders)
		}
		if length == 0 {
			continue
		}
		var oldProtection uint32
		ok, _, callErr := bsslProcVirtualProtect.Call(
			address, length, uintptr(protection), uintptr(unsafe.Pointer(&oldProtection)),
		)
		if ok == 0 {
			return fmt.Errorf("VirtualProtect %#x+%#x: %w", address, length, callErr)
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
	if flags == 0 {
		flags = bsslSectionNoAccess
	}
	return flags
}

func bsslPageProtection(flags uint8) uint32 {
	execute := flags&bsslSectionExecute != 0
	read := flags&bsslSectionRead != 0
	write := flags&bsslSectionWrite != 0
	if flags&bsslSectionNoAccess != 0 {
		return bsslPageNoAccess
	}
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
	oh, err := m.optionalHeader()
	if err != nil {
		return err
	}
	directory := bsslDataDirectory(oh, pe.IMAGE_DIRECTORY_ENTRY_EXCEPTION)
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
	m.functionTable = uintptr(unsafe.Pointer(&table[0]))
	m.functionCount = directory.Size / bsslMemoryRuntimeFunctionSize
	ok, _, callErr := bsslProcRtlAddFunctionTable.Call(m.functionTable, uintptr(m.functionCount), m.base)
	if ok == 0 {
		return fmt.Errorf("RtlAddFunctionTable: %w", callErr)
	}
	return nil
}

// bsslGetProcAddress resolves a named export from the mapped image.
func (m *bsslMemoryModule) bsslGetProcAddress(name string) (uintptr, error) {
	if m == nil || m.base == 0 || len(name) == 0 {
		return 0, errors.New("invalid memory module or empty export name")
	}
	oh, err := m.optionalHeader()
	if err != nil {
		return 0, err
	}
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

	for index := uint32(0); index < numberOfNames; index++ {
		nameRVA, err := m.uint32At(addressOfNames + index*4)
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
		ordinalIndex, err := m.uint16At(addressOfNameOrdinals + index*2)
		if err != nil {
			return 0, err
		}
		if uint32(ordinalIndex) >= numberOfFunctions {
			return 0, fmt.Errorf("export %q has invalid ordinal index %d", name, ordinalIndex)
		}
		functionRVA, err := m.uint32At(addressOfFunctions + uint32(ordinalIndex)*4)
		if err != nil {
			return 0, err
		}
		if functionRVA >= directory.VirtualAddress && functionRVA < directory.VirtualAddress+directory.Size {
			return 0, fmt.Errorf("forwarded export %q is unsupported", name)
		}
		if functionRVA >= oh.SizeOfImage {
			return 0, fmt.Errorf("export %q RVA %#x is outside the image", name, functionRVA)
		}
		return m.base + uintptr(functionRVA), nil
	}
	return 0, fmt.Errorf("export %q not found", name)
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
	if m.tlsIndexSet {
		_, _, _ = bsslProcTlsSetValue.Call(uintptr(m.tlsIndex), 0)
		_, _, _ = bsslProcTlsFree.Call(uintptr(m.tlsIndex))
		m.tlsIndexSet = false
	}
	m.tlsData = nil
	for _, handle := range m.imports {
		_ = syscall.FreeLibrary(handle)
	}
	m.imports = nil
	if m.base != 0 {
		_, _, _ = bsslProcVirtualFree.Call(m.base, 0, bsslMemRelease)
		m.base = 0
		m.image = nil
	}
	for _, address := range m.blocked {
		_, _, _ = bsslProcVirtualFree.Call(address, 0, bsslMemRelease)
	}
	m.blocked = nil
}

func (m *bsslMemoryModule) optionalHeader() (*pe.OptionalHeader64, error) {
	if m == nil || len(m.image) < 0x40 {
		return nil, errors.New("mapped PE image is truncated")
	}
	file, err := pe.NewFile(bytes.NewReader(m.image))
	if err != nil {
		return nil, fmt.Errorf("parse mapped PE: %w", err)
	}
	oh, ok := file.OptionalHeader.(*pe.OptionalHeader64)
	if !ok {
		return nil, errors.New("mapped image has no PE32+ optional header")
	}
	return oh, nil
}

func (m *bsslMemoryModule) rvaSlice(rva uint32, size uint32) ([]byte, error) {
	if uint64(rva)+uint64(size) > uint64(len(m.image)) {
		return nil, fmt.Errorf("RVA range %#x+%#x is outside the image", rva, size)
	}
	return m.image[rva : uint64(rva)+uint64(size)], nil
}

func (m *bsslMemoryModule) at(rva, size uintptr) (unsafe.Pointer, error) {
	if size > m.size || rva > m.size-size || m.base == 0 {
		return nil, fmt.Errorf("image range %#x+%#x is invalid", rva, size)
	}
	return unsafe.Pointer(&m.image[rva]), nil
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

func (m *bsslMemoryModule) uint16At(rva uint32) (uint16, error) {
	data, err := m.rvaSlice(rva, 2)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(data), nil
}

func (m *bsslMemoryModule) uint32At(rva uint32) (uint32, error) {
	data, err := m.rvaSlice(rva, 4)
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

func bsslImportDescription(thunk uint64) string {
	if thunk&(uint64(1)<<63) != 0 {
		return fmt.Sprintf("#%d", uint16(thunk))
	}
	return "name"
}
