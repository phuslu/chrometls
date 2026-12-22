// SPDX-License-Identifier: MIT
//
// The Darwin dyld loading design in this file is adapted from
// github.com/sliverarmory/reflektor/memmod.
//
// Portions Copyright (C) 2018-2021 WireGuard LLC. All Rights Reserved.
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

//go:build darwin && !ios && (amd64 || arm64)

package chrometls

import (
	"bytes"
	"debug/macho"
	"errors"
	"fmt"
	"math"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/ebitengine/purego"
)

const (
	bsslDarwinSyscallSharedRegionCheckNP = uintptr(294)
	bsslDarwinScratchSize                = 0x4000
	bsslDarwinRTLDNow                    = 0x2
	bsslDarwinRTLDGlobal                 = 0x8
	bsslDarwinRTLDNoDelete               = 0x80
	bsslDarwinLCSegment64                = 0x19
	bsslDarwinLCSymtab                   = 0x2
	bsslDarwinMaxImageSize               = 1 << 30
)

const bsslMemoryModuleSupported = true

var (
	bsslDarwinDependencyHandles sync.Map
	bsslDarwinLoaderTransaction sync.Mutex
	bsslDarwinLoaderSerial      uint64
)

// bsslMachOModule is a Mach-O image mapped and registered with dyld without
// creating a backing file. Once dyld has accepted the mapping, it retains
// process-lifetime references to the image, so bsslFree intentionally does not
// unmap it.
type bsslMachOModule struct {
	mapping     []byte
	loadAddress uintptr
	imageSlide  uint64
	loaderPath  string
	loaderName  []byte
}

func bsslLoadMemoryModule(data []byte) (*bsslMachOModule, error) {
	if len(data) == 0 {
		return nil, errors.New("empty Mach-O image")
	}
	if bsslDarwinRunningUnderRosetta() {
		return nil, errors.New("in-memory Mach-O loading is not supported under Rosetta")
	}

	image, err := bsslDarwinSelectCurrentArchMachOSlice(data)
	if err != nil {
		return nil, err
	}
	var loaded bsslDarwinLoadedRoot
	mapping, err := bsslDarwinLoadMachOImage(image, &loaded)
	if err != nil {
		return nil, err
	}
	return &bsslMachOModule{
		mapping:     mapping,
		loadAddress: loaded.loadAddress,
		imageSlide:  loaded.imageSlide,
		loaderPath:  loaded.loaderPath,
		loaderName:  loaded.loaderName,
	}, nil
}

func (m *bsslMachOModule) bsslGetProcAddress(name string) (uintptr, error) {
	if m == nil || m.loadAddress == 0 {
		return 0, errors.New("invalid Mach-O memory module")
	}
	symbol, err := bsslDarwinNormalizeSymbol(name)
	if err != nil {
		return 0, err
	}
	address := bsslDarwinFindSymbol(m.loadAddress, symbol, m.imageSlide)
	if address == 0 {
		return 0, fmt.Errorf("symbol %q not found in Mach-O image", name)
	}
	return address, nil
}

func (m *bsslMachOModule) bsslHandle() uintptr {
	if m == nil {
		return 0
	}
	return m.loadAddress
}

func (m *bsslMachOModule) bsslFree() {}

func bsslDarwinRunningUnderRosetta() bool {
	if runtime.GOARCH != "amd64" {
		return false
	}
	translated, err := syscall.SysctlUint32("sysctl.proc_translated")
	return err == nil && translated == 1
}

type bsslDarwinDyldCacheHeader struct {
	Magic                         [16]byte
	MappingOffset                 uint32
	MappingCount                  uint32
	ImagesOffsetOld               uint32
	ImagesCountOld                uint32
	DyldBaseAddress               uint64
	CodeSignatureOffset           uint64
	CodeSignatureSize             uint64
	SlideInfoOffsetUnused         uint64
	SlideInfoSizeUnused           uint64
	LocalSymbolsOffset            uint64
	LocalSymbolsSize              uint64
	UUID                          [16]byte
	CacheType                     uint64
	BranchPoolsOffset             uint32
	BranchPoolsCount              uint32
	AccelerateInfoAddr            uint64
	AccelerateInfoSize            uint64
	ImagesTextOffset              uint64
	ImagesTextCount               uint64
	PatchInfoAddr                 uint64
	PatchInfoSize                 uint64
	OtherImageGroupAddrUnused     uint64
	OtherImageGroupSizeUnused     uint64
	ProgClosuresAddr              uint64
	ProgClosuresSize              uint64
	ProgClosuresTrieAddr          uint64
	ProgClosuresTrieSize          uint64
	Platform                      uint32
	FormatVersionAndFlags         uint32
	SharedRegionStart             uint64
	SharedRegionSize              uint64
	MaxSlide                      uint64
	DylibsImageArrayAddr          uint64
	DylibsImageArraySize          uint64
	DylibsTrieAddr                uint64
	DylibsTrieSize                uint64
	OtherImageArrayAddr           uint64
	OtherImageArraySize           uint64
	OtherTrieAddr                 uint64
	OtherTrieSize                 uint64
	MappingWithSlideOffset        uint32
	MappingWithSlideCount         uint32
	DylibsPBLStateArrayAddrUnused uint64
	DylibsPBLSetAddr              uint64
	ProgramsPBLSetPoolAddr        uint64
	ProgramsPBLSetPoolSize        uint64
	ProgramTrieAddr               uint64
	ProgramTrieSize               uint32
	OSVersion                     uint32
	AltPlatform                   uint32
	AltOSVersion                  uint32
	SwiftOptsOffset               uint64
	SwiftOptsSize                 uint64
	SubCacheArrayOffset           uint32
	SubCacheArrayCount            uint32
	SymbolFileUUID                [16]byte
	RosettaReadOnlyAddr           uint64
	RosettaReadOnlySize           uint64
	RosettaReadWriteAddr          uint64
	RosettaReadWriteSize          uint64
	ImagesOffset                  uint32
	ImagesCount                   uint32
}

type bsslDarwinDyldCacheImageInfo struct {
	Address        uint64
	ModTime        uint64
	Inode          uint64
	PathFileOffset uint32
	Pad            uint32
}

type bsslDarwinSharedFileMapping struct {
	Address    uint64
	Size       uint64
	FileOffset uint64
	MaxProt    uint32
	InitProt   uint32
}

type bsslDarwinMachHeader64 struct {
	Magic      uint32
	CPUType    int32
	CPUSubType int32
	FileType   uint32
	NCmds      uint32
	SizeCmds   uint32
	Flags      uint32
	Reserved   uint32
}

type bsslDarwinLoadCommand struct {
	Cmd     uint32
	CmdSize uint32
}

type bsslDarwinSegmentCommand64 struct {
	Cmd      uint32
	CmdSize  uint32
	SegName  [16]byte
	VMAddr   uint64
	VMSize   uint64
	FileOff  uint64
	FileSize uint64
	MaxProt  uint32
	InitProt uint32
	NSects   uint32
	Flags    uint32
}

type bsslDarwinSection64 struct {
	SectName  [16]byte
	SegName   [16]byte
	Addr      uint64
	Size      uint64
	Offset    uint32
	Align     uint32
	RelOff    uint32
	NReloc    uint32
	Flags     uint32
	Reserved1 uint32
	Reserved2 uint32
	Reserved3 uint32
}

type bsslDarwinSymtabCommand struct {
	Cmd     uint32
	CmdSize uint32
	SymOff  uint32
	NSyms   uint32
	StrOff  uint32
	StrSize uint32
}

type bsslDarwinNlist64 struct {
	Strx  uint32
	Type  uint8
	Sect  uint8
	Desc  uint16
	Value uint64
}

// Reserve the largest known FileID layout. All zeroes represent FileID::none
// in both the older 24-byte and current 32-byte dyld layouts.
type bsslDarwinFileID [4]uint64

type bsslDarwinLoadChain struct {
	Previous uintptr
	Image    uintptr
}

type bsslDarwinLoadOptions struct {
	Launching               bool
	StaticLinkage           bool
	CanBeMissing            bool
	RtldLocal               bool
	RtldNoDelete            bool
	RtldNoLoad              bool
	InsertedDylib           bool
	CanBeDylib              bool
	CanBeBundle             bool
	CanBeExecutable         bool
	ForceUnloadable         bool
	RequestorNeedsFallbacks bool
	_                       [4]byte
	RpathStack              uintptr
	Finder                  uintptr
	PathNotFoundHandler     uintptr
}

type bsslDarwinLoadedVector struct {
	Allocator uintptr
	Elements  uintptr
	Size      uintptr
	Capacity  uintptr
}

type bsslDarwinCacheDataWriter struct {
	State           uintptr
	WasMadeWritable bool
	_               [7]byte
}

type bsslDarwinMappedImage struct {
	mapping     []byte
	loadAddress uintptr
}

type bsslDarwinLoadedRoot struct {
	loadAddress uintptr
	imageSlide  uint64
	loaderPath  string
	loaderName  []byte
}

func bsslDarwinPreloadDependencies(buffer []byte, libdyld uintptr, slide uint64) error {
	file, err := macho.NewFile(bytes.NewReader(buffer))
	if err != nil {
		return fmt.Errorf("inspect Mach-O dependencies: %w", err)
	}
	defer file.Close()

	imports, err := file.ImportedLibraries()
	if err != nil {
		return fmt.Errorf("read Mach-O dependencies: %w", err)
	}

	pending := make([]string, 0, len(imports))
	seen := make(map[string]struct{}, len(imports))
	for _, installName := range imports {
		if !bsslDarwinIsSystemInstallName(installName) {
			continue
		}
		if _, ok := seen[installName]; ok {
			continue
		}
		seen[installName] = struct{}{}
		if _, pinned := bsslDarwinDependencyHandles.Load(installName); pinned {
			continue
		}
		pending = append(pending, installName)
	}
	return bsslDarwinPreloadInstallNames(pending, libdyld, slide)
}

func bsslDarwinPreloadInstallNames(installNames []string, libdyld uintptr, slide uint64) error {
	pending := make([]string, 0, len(installNames))
	seen := make(map[string]struct{}, len(installNames))
	for _, installName := range installNames {
		if installName == "" {
			continue
		}
		if _, ok := seen[installName]; ok {
			continue
		}
		seen[installName] = struct{}{}
		if _, pinned := bsslDarwinDependencyHandles.Load(installName); pinned {
			continue
		}
		pending = append(pending, installName)
	}
	if len(pending) == 0 {
		return nil
	}

	dlopen := bsslDarwinFindFirstAvailableSymbol(libdyld, slide, "", "_dlopen")
	if dlopen == 0 {
		return errors.New("resolve public dyld symbol _dlopen")
	}
	dlerror := bsslDarwinFindFirstAvailableSymbol(libdyld, slide, "", "_dlerror")

	// dlerror state is native-thread-local. Keep clearing, loading, and error
	// reads on one OS thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	for _, installName := range pending {
		if _, pinned := bsslDarwinDependencyHandles.Load(installName); pinned {
			continue
		}

		name, err := bsslDarwinCStringBytes(installName)
		if err != nil {
			return fmt.Errorf("encode dependency install name %q: %w", installName, err)
		}
		if dlerror != 0 {
			_ = bsslDarwinCallDlerror(dlerror)
		}
		handle := bsslDarwinCallDlopen(
			dlopen,
			bsslDarwinCStringPtr(name),
			bsslDarwinRTLDNow|bsslDarwinRTLDGlobal|bsslDarwinRTLDNoDelete,
		)
		runtime.KeepAlive(name)
		if handle == 0 {
			if dlerror != 0 {
				if message := bsslDarwinCStringAt(bsslDarwinCallDlerror(dlerror)); message != "" {
					return fmt.Errorf("dlopen(%q): %s", installName, message)
				}
			}
			return fmt.Errorf("dlopen(%q) returned a nil handle", installName)
		}

		// The mapped root remains process-resident, so its dependency handles
		// remain resident as well and are intentionally never dlclosed.
		bsslDarwinDependencyHandles.LoadOrStore(installName, handle)
	}
	return nil
}

func bsslDarwinIsSystemInstallName(installName string) bool {
	return strings.HasPrefix(installName, "/usr/lib/") ||
		strings.HasPrefix(installName, "/System/Library/")
}

type bsslDarwinDyldSymbols struct {
	jitMake          bsslDarwinJITMake
	loadDependents   uintptr
	applyFixups      uintptr
	incDlRefCount    uintptr
	runInitializers  uintptr
	diagnosticsCtor  uintptr
	diagnosticsClear uintptr
	diagnosticsError uintptr
	diagnosticsHas   uintptr
}

func bsslDarwinResolveDyldSymbols(dyld, libdyld uintptr, slide uint64) (bsslDarwinDyldSymbols, error) {
	var symbols bsslDarwinDyldSymbols
	symbols.jitMake = bsslDarwinResolveDyldJITMake(dyld, slide, "/usr/lib/dyld")
	symbols.loadDependents = bsslDarwinFindFirstAvailableSymbol(dyld, slide, "/usr/lib/dyld",
		"__ZN5dyld46Loader14loadDependentsER11DiagnosticsRNS_12RuntimeStateERKNS0_11LoadOptionsE",
		"__ZN5dyld416JustInTimeLoader14loadDependentsER11DiagnosticsRNS_12RuntimeStateERKNS_6Loader11LoadOptionsE",
		"__ZN5dyld414PrebuiltLoader14loadDependentsER11DiagnosticsRNS_12RuntimeStateERKNS_6Loader11LoadOptionsE",
	)
	if symbols.loadDependents == 0 {
		symbols.loadDependents = bsslDarwinFindFirstMatchingSymbol(dyld, slide, "/usr/lib/dyld",
			"Loader14loadDependentsER11DiagnosticsRNS_12RuntimeStateE",
		)
	}
	symbols.applyFixups = bsslDarwinFindFirstAvailableSymbol(dyld, slide, "/usr/lib/dyld",
		"__ZNK5dyld46Loader11applyFixupsER11DiagnosticsRNS_12RuntimeStateERNS_34DyldCacheDataConstLazyScopedWriterEbPN3lsl6VectorINSt3__14pairIPKS0_PKcEEEE",
		"__ZNK5dyld416JustInTimeLoader11applyFixupsER11DiagnosticsRNS_12RuntimeStateERNS_34DyldCacheDataConstLazyScopedWriterEbPN3lsl6VectorINSt3__14pairIPKNS_6LoaderEPKcEEEE",
		"__ZNK5dyld414PrebuiltLoader11applyFixupsER11DiagnosticsRNS_12RuntimeStateERNS_34DyldCacheDataConstLazyScopedWriterEbPN3lsl6VectorINSt3__14pairIPKNS_6LoaderEPKcEEEE",
	)
	if symbols.applyFixups == 0 {
		symbols.applyFixups = bsslDarwinFindFirstMatchingSymbol(dyld, slide, "/usr/lib/dyld",
			"Loader11applyFixupsER11DiagnosticsRNS_12RuntimeStateE",
		)
	}
	symbols.incDlRefCount = bsslDarwinFindFirstAvailableSymbol(dyld, slide, "/usr/lib/dyld",
		"__ZN5dyld412RuntimeState13incDlRefCountEPKNS_6LoaderE",
	)
	if symbols.incDlRefCount == 0 {
		symbols.incDlRefCount = bsslDarwinFindFirstMatchingSymbol(dyld, slide, "/usr/lib/dyld",
			"RuntimeState13incDlRefCount",
		)
	}
	symbols.runInitializers = bsslDarwinFindFirstAvailableSymbol(dyld, slide, "/usr/lib/dyld",
		"__ZNK5dyld46Loader38runInitializersBottomUpPlusUpwardLinksERNS_12RuntimeStateE",
		"__ZNK5dyld46Loader15runInitializersERNS_12RuntimeStateE",
		"__ZNK5dyld416JustInTimeLoader15runInitializersERNS_12RuntimeStateE",
		"__ZNK5dyld414PrebuiltLoader15runInitializersERNS_12RuntimeStateE",
	)
	if symbols.runInitializers == 0 {
		symbols.runInitializers = bsslDarwinFindFirstMatchingSymbol(dyld, slide, "/usr/lib/dyld",
			"runInitializers",
			"RuntimeState",
		)
	}

	symbols.diagnosticsCtor = bsslDarwinFindFirstAvailableSymbol(dyld, slide, "/usr/lib/dyld",
		"__ZN11DiagnosticsC1Ev",
		"__ZN11DiagnosticsC2Ev",
	)
	if symbols.diagnosticsCtor == 0 {
		symbols.diagnosticsCtor = bsslDarwinFindFirstAvailableSymbol(libdyld, slide, "",
			"__ZN11DiagnosticsC1Ev",
			"__ZN11DiagnosticsC2Ev",
		)
	}
	if symbols.diagnosticsCtor == 0 {
		symbols.diagnosticsCtor = bsslDarwinFindFirstMatchingSymbol(dyld, slide, "/usr/lib/dyld",
			"DiagnosticsC",
			"Ev",
		)
	}
	if symbols.diagnosticsCtor == 0 {
		symbols.diagnosticsCtor = bsslDarwinFindFirstMatchingSymbol(libdyld, slide, "",
			"DiagnosticsC",
			"Ev",
		)
	}

	symbols.diagnosticsClear = bsslDarwinFindFirstAvailableSymbol(dyld, slide, "/usr/lib/dyld",
		"__ZN11Diagnostics10clearErrorEv",
	)
	if symbols.diagnosticsClear == 0 {
		symbols.diagnosticsClear = bsslDarwinFindFirstAvailableSymbol(libdyld, slide, "",
			"__ZN11Diagnostics10clearErrorEv",
		)
	}
	if symbols.diagnosticsClear == 0 {
		symbols.diagnosticsClear = bsslDarwinFindFirstMatchingSymbol(dyld, slide, "/usr/lib/dyld",
			"Diagnostics10clearErrorEv",
		)
	}
	if symbols.diagnosticsClear == 0 {
		symbols.diagnosticsClear = bsslDarwinFindFirstMatchingSymbol(libdyld, slide, "",
			"Diagnostics10clearErrorEv",
		)
	}

	symbols.diagnosticsHas = bsslDarwinFindFirstAvailableSymbol(dyld, slide, "/usr/lib/dyld",
		"__ZNK11Diagnostics8hasErrorEv",
	)
	if symbols.diagnosticsHas == 0 {
		symbols.diagnosticsHas = bsslDarwinFindFirstAvailableSymbol(libdyld, slide, "",
			"__ZNK11Diagnostics8hasErrorEv",
		)
	}
	if symbols.diagnosticsHas == 0 {
		symbols.diagnosticsHas = bsslDarwinFindFirstMatchingSymbol(dyld, slide, "/usr/lib/dyld",
			"Diagnostics8hasErrorEv",
		)
	}
	if symbols.diagnosticsHas == 0 {
		symbols.diagnosticsHas = bsslDarwinFindFirstMatchingSymbol(libdyld, slide, "",
			"Diagnostics8hasErrorEv",
		)
	}

	symbols.diagnosticsError = bsslDarwinFindFirstAvailableSymbol(dyld, slide, "/usr/lib/dyld",
		"__ZNK11Diagnostics12errorMessageEv",
	)
	if symbols.diagnosticsError == 0 {
		symbols.diagnosticsError = bsslDarwinFindFirstAvailableSymbol(libdyld, slide, "",
			"__ZNK11Diagnostics12errorMessageEv",
		)
	}
	if symbols.diagnosticsError == 0 {
		symbols.diagnosticsError = bsslDarwinFindFirstMatchingSymbol(dyld, slide, "/usr/lib/dyld",
			"Diagnostics12errorMessageEv",
		)
	}
	if symbols.diagnosticsError == 0 {
		symbols.diagnosticsError = bsslDarwinFindFirstMatchingSymbol(libdyld, slide, "",
			"Diagnostics12errorMessageEv",
		)
	}

	missing := make([]string, 0, 7)
	if symbols.jitMake.address == 0 {
		missing = append(missing, "JustInTimeLoader::make")
	}
	if symbols.loadDependents == 0 {
		missing = append(missing, "Loader::loadDependents")
	}
	if symbols.applyFixups == 0 {
		missing = append(missing, "Loader::applyFixups")
	}
	if symbols.incDlRefCount == 0 {
		missing = append(missing, "RuntimeState::incDlRefCount")
	}
	if symbols.runInitializers == 0 {
		missing = append(missing, "Loader::runInitializers")
	}
	if symbols.diagnosticsClear == 0 {
		missing = append(missing, "Diagnostics::clearError")
	}
	if symbols.diagnosticsHas == 0 {
		missing = append(missing, "Diagnostics::hasError")
	}
	if len(missing) != 0 {
		return bsslDarwinDyldSymbols{}, fmt.Errorf(
			"resolve required dyld symbols: %s", strings.Join(missing, ", "),
		)
	}
	return symbols, nil
}

func bsslDarwinLoadMachOImage(buffer []byte, loadedRoot *bsslDarwinLoadedRoot) ([]byte, error) {
	if len(buffer) == 0 {
		return nil, errors.New("empty Mach-O image")
	}

	// The private dyld transaction extends RuntimeState.loaded without taking
	// dyld's public loader lock. Serialize complete transactions and keep the
	// goroutine on one native thread while private dyld locks cross calls.
	bsslDarwinLoaderTransaction.Lock()
	defer bsslDarwinLoaderTransaction.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	sharedRegionStart, err := bsslDarwinSharedRegionStartAddr()
	if err != nil {
		return nil, fmt.Errorf("locate dyld shared cache: %w", err)
	}
	header := (*bsslDarwinDyldCacheHeader)(unsafe.Pointer(sharedRegionStart))
	sharedMapping := (*bsslDarwinSharedFileMapping)(unsafe.Pointer(
		sharedRegionStart + uintptr(header.MappingOffset),
	))

	imagesCount := header.ImagesCountOld
	if imagesCount == 0 {
		imagesCount = header.ImagesCount
	}
	imagesOffset := header.ImagesOffsetOld
	if imagesOffset == 0 {
		imagesOffset = header.ImagesOffset
	}
	if imagesCount == 0 || imagesOffset == 0 {
		return nil, errors.New("invalid dyld shared cache image table")
	}

	slide := uint64(sharedRegionStart) - sharedMapping.Address
	libdyld := bsslDarwinFindCacheImage(
		sharedRegionStart, header, "/usr/lib/system/libdyld.dylib", slide,
	)
	dyld := bsslDarwinFindCacheImage(
		sharedRegionStart, header, "/usr/lib/dyld", slide,
	)
	if libdyld == 0 || dyld == 0 {
		return nil, errors.New("failed to locate dyld cache images")
	}

	if err := bsslDarwinPreloadDependencies(buffer, uintptr(libdyld), slide); err != nil {
		return nil, fmt.Errorf("preload Mach-O dependencies: %w", err)
	}

	apis := bsslDarwinResolveDyldRuntimeAPIs(libdyld, slide)
	if apis == 0 {
		return nil, errors.New("failed to resolve dyld runtime API section")
	}
	symbols, err := bsslDarwinResolveDyldSymbols(uintptr(dyld), uintptr(libdyld), slide)
	if err != nil {
		return nil, err
	}

	memoryManager := bsslDarwinFindFirstAvailableSymbol(uintptr(dyld), slide, "/usr/lib/dyld",
		"__ZN3lsl13MemoryManager13memoryManagerEv",
	)
	lockLock := bsslDarwinFindFirstAvailableSymbol(uintptr(dyld), slide, "/usr/lib/dyld",
		"__ZN3lsl4Lock4lockEv",
	)
	writeProtect := bsslDarwinFindFirstAvailableSymbol(uintptr(dyld), slide, "/usr/lib/dyld",
		"__ZN3lsl13MemoryManager12writeProtectEb",
	)
	lockUnlock := bsslDarwinFindFirstAvailableSymbol(uintptr(dyld), slide, "/usr/lib/dyld",
		"__ZN3lsl4Lock6unlockEv",
	)

	mapped, err := bsslDarwinMapMachOImage(buffer)
	if err != nil {
		return nil, err
	}
	mappingOwned := true
	defer func() {
		if mappingOwned {
			_ = syscall.Munmap(mapped.mapping)
		}
	}()

	scratch, err := syscall.Mmap(
		-1,
		0,
		bsslDarwinScratchSize,
		syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_PRIVATE|syscall.MAP_ANON,
	)
	if err != nil || len(scratch) < bsslDarwinScratchSize {
		return nil, errors.New("failed to allocate dyld scratch space")
	}
	scratchOwned := true
	defer func() {
		if scratchOwned {
			_ = syscall.Munmap(scratch)
		}
	}()

	structspace := uintptr(unsafe.Pointer(&scratch[0]))
	rtopLoader := (*uintptr)(unsafe.Pointer(structspace))
	cursor := structspace + unsafe.Sizeof(uintptr(0))

	fileID := (*bsslDarwinFileID)(unsafe.Pointer(cursor))
	cursor += unsafe.Sizeof(bsslDarwinFileID{})
	*fileID = bsslDarwinFileID{}

	diag := unsafe.Pointer(cursor)
	cursor += 0x1000
	diagnosticsReady := symbols.diagnosticsCtor != 0
	if diagnosticsReady {
		bsslDarwinCall1(symbols.diagnosticsCtor, uintptr(diag))
	}

	loadChainMain := (*bsslDarwinLoadChain)(unsafe.Pointer(cursor))
	cursor += unsafe.Sizeof(bsslDarwinLoadChain{})
	loadChainCaller := (*bsslDarwinLoadChain)(unsafe.Pointer(cursor))
	cursor += unsafe.Sizeof(bsslDarwinLoadChain{})
	loadChainCur := (*bsslDarwinLoadChain)(unsafe.Pointer(cursor))
	cursor += unsafe.Sizeof(bsslDarwinLoadChain{})
	dependencyOptions := (*bsslDarwinLoadOptions)(unsafe.Pointer(cursor))

	loaded := (*bsslDarwinLoadedVector)(unsafe.Pointer(apis + 32))
	startLoaderCount := loaded.Size

	bsslDarwinLoaderSerial++
	loaderPath := fmt.Sprintf("memmod-chrometls-%d", bsslDarwinLoaderSerial)
	entryName, err := bsslDarwinCStringBytes(loaderPath)
	if err != nil {
		return nil, fmt.Errorf("build temporary loader name: %w", err)
	}

	memoryManagerInstance := uintptr(0)
	if memoryManager != 0 {
		memoryManagerInstance = bsslDarwinCall0(memoryManager)
	}
	enteredWritable := false
	if memoryManagerInstance != 0 &&
		lockLock != 0 &&
		writeProtect != 0 &&
		lockUnlock != 0 {
		enteredWritable = bsslDarwinEnterWritableState(
			memoryManagerInstance, lockLock, writeProtect, lockUnlock,
		)
	}
	defer func() {
		if enteredWritable {
			bsslDarwinExitWritableState(
				memoryManagerInstance, lockLock, writeProtect, lockUnlock,
			)
		}
	}()

	if diagnosticsReady {
		bsslDarwinCall1(symbols.diagnosticsClear, uintptr(diag))
	}
	*rtopLoader = 0

	// From this call onward dyld RuntimeState may retain pointers into both
	// anonymous mappings even when a later step reports an error.
	mappingOwned = false
	scratchOwned = false
	topLoader := symbols.jitMake.call(
		apis,
		mapped.loadAddress,
		bsslDarwinCStringPtr(entryName),
		uintptr(unsafe.Pointer(fileID)),
	)
	runtime.KeepAlive(entryName)
	if diagnosticsReady {
		if err := bsslDarwinDiagnosticsError(
			symbols, diag, "JustInTimeLoader::make",
		); err != nil {
			return nil, err
		}
	}
	if topLoader == 0 {
		return nil, errors.New("JustInTimeLoader::make returned a nil loader")
	}
	*rtopLoader = topLoader

	loadChainMain.Previous = 0
	loadChainMain.Image = *(*uintptr)(unsafe.Pointer(apis + 24))
	loadChainCaller.Previous = uintptr(unsafe.Pointer(loadChainMain))
	if loaded.Elements != 0 {
		loadChainCaller.Image = *(*uintptr)(unsafe.Pointer(loaded.Elements))
	}
	loadChainCur.Previous = uintptr(unsafe.Pointer(loadChainCaller))
	loadChainCur.Image = topLoader

	dependencyOptions.StaticLinkage = true
	dependencyOptions.RtldLocal = false
	dependencyOptions.RtldNoDelete = true
	dependencyOptions.RtldNoLoad = false
	dependencyOptions.CanBeDylib = true
	dependencyOptions.RpathStack = uintptr(unsafe.Pointer(loadChainCur))
	dependencyOptions.RequestorNeedsFallbacks = false

	if diagnosticsReady {
		bsslDarwinCall1(symbols.diagnosticsClear, uintptr(diag))
	}
	bsslDarwinCall4(
		symbols.loadDependents,
		topLoader,
		uintptr(diag),
		apis,
		uintptr(unsafe.Pointer(dependencyOptions)),
	)
	if diagnosticsReady {
		if err := bsslDarwinDiagnosticsError(
			symbols, diag, "Loader::loadDependents",
		); err != nil {
			return nil, err
		}
	}

	if loaded.Size < startLoaderCount {
		return nil, errors.New("dyld loaded-image vector changed unexpectedly")
	}
	newLoaderCount := loaded.Size - startLoaderCount
	if newLoaderCount != 0 {
		writer := bsslDarwinCacheDataWriter{State: apis}
		for index := uintptr(0); index < newLoaderCount; index++ {
			loader := bsslDarwinLoadedElement(loaded, startLoaderCount+index)
			bsslDarwinCall6(
				symbols.applyFixups,
				loader,
				uintptr(diag),
				apis,
				uintptr(unsafe.Pointer(&writer)),
				1,
				0,
			)
		}
		if diagnosticsReady {
			if err := bsslDarwinDiagnosticsError(
				symbols, diag, "Loader::applyFixups",
			); err != nil {
				return nil, err
			}
		}
	}

	bsslDarwinCall2(symbols.incDlRefCount, apis, topLoader)
	bsslDarwinCall2(symbols.runInitializers, topLoader, apis)

	loadedText := bsslDarwinFindLoadedTextSegment(mapped.loadAddress)
	if loadedText == nil {
		return nil, errors.New("failed to find __TEXT segment in loaded image")
	}
	if mapped.loadAddress < uintptr(loadedText.VMAddr) {
		return nil, errors.New("invalid loaded Mach-O image slide")
	}
	imageSlide := mapped.loadAddress - uintptr(loadedText.VMAddr)
	if loadedRoot != nil {
		loadedRoot.loadAddress = mapped.loadAddress
		loadedRoot.imageSlide = uint64(imageSlide)
		loadedRoot.loaderPath = loaderPath
		loadedRoot.loaderName = entryName
	}

	runtime.KeepAlive(mapped.mapping)
	runtime.KeepAlive(scratch)
	return mapped.mapping, nil
}

const (
	bsslDarwinDyldJITMakeMachOFileSymbol    = "__ZN5dyld416JustInTimeLoader4makeERNS_12RuntimeStateEPKN5dyld39MachOFileEPKcRKNS_6FileIDEybbbtPKN6mach_o6LayoutE"
	bsslDarwinDyldJITMakeUnsafeHeaderSymbol = "__ZN5dyld416JustInTimeLoader4makeERNS_12RuntimeStateEPKN6mach_o12UnsafeHeaderEPKcRKNS_6FileIDEybbbt"
)

// bsslDarwinJITMake retains the exact private ABI in addition to the resolved
// address. Both header types point at the mapped Mach-O header; newer dyld
// versions omit the legacy trailing Layout pointer.
type bsslDarwinJITMake struct {
	address   uintptr
	hasLayout bool
}

func bsslDarwinResolveDyldJITMake(base uintptr, slide uint64, diskPath string) bsslDarwinJITMake {
	candidates := [...]struct {
		symbol    string
		hasLayout bool
	}{
		{bsslDarwinDyldJITMakeMachOFileSymbol, true},
		{bsslDarwinDyldJITMakeUnsafeHeaderSymbol, false},
	}
	// Prefer a resolved symbol from the running image over the disk fallback.
	// Do not substring-match this function: overloads have different ABIs.
	for _, candidate := range candidates {
		if address := bsslDarwinFindSymbol(base, candidate.symbol, slide); address != 0 {
			return bsslDarwinJITMake{address: address, hasLayout: candidate.hasLayout}
		}
	}
	if diskPath != "" {
		for _, candidate := range candidates {
			if address := bsslDarwinFindSymbolInMachOFile(diskPath, candidate.symbol, slide); address != 0 {
				return bsslDarwinJITMake{address: address, hasLayout: candidate.hasLayout}
			}
		}
	}
	return bsslDarwinJITMake{}
}

func (make bsslDarwinJITMake) call(state, image, path, fileID uintptr) uintptr {
	// state, mapped header, path, FileID::none, slice offset,
	// willNeverUnload=false, leaveMapped=true, overridesCache=false, index=0.
	if make.hasLayout {
		return bsslDarwinCall10(
			make.address,
			state,
			image,
			path,
			fileID,
			0,
			0,
			1,
			0,
			0,
			0,
		)
	}
	return bsslDarwinCall9(
		make.address,
		state,
		image,
		path,
		fileID,
		0,
		0,
		1,
		0,
		0,
	)
}

func bsslDarwinDiagnosticsError(
	symbols bsslDarwinDyldSymbols,
	diagnostics unsafe.Pointer,
	operation string,
) error {
	if !bsslDarwinCallBool1(symbols.diagnosticsHas, uintptr(diagnostics)) {
		return nil
	}
	message := bsslDarwinDiagnosticsMessage(diagnostics, symbols.diagnosticsError)
	if message != "" {
		return fmt.Errorf("%s reported diagnostics error: %s", operation, message)
	}
	return fmt.Errorf("%s reported diagnostics error", operation)
}

func bsslDarwinDiagnosticsMessage(diagnostics unsafe.Pointer, errorMessageFn uintptr) string {
	if diagnostics == nil || errorMessageFn == 0 {
		return ""
	}
	messagePtr := bsslDarwinCall1(errorMessageFn, uintptr(diagnostics))
	if messagePtr == 0 {
		return ""
	}
	return strings.TrimSpace(bsslDarwinCStringAt(messagePtr))
}

func bsslDarwinMapMachOImage(data []byte) (result bsslDarwinMappedImage, err error) {
	if len(data) == 0 {
		return bsslDarwinMappedImage{}, errors.New("empty Mach-O image")
	}

	file, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		return bsslDarwinMappedImage{}, fmt.Errorf("parse Mach-O image: %w", err)
	}
	defer file.Close()

	var (
		textSegment *macho.Segment
		minVM       uint64 = math.MaxUint64
		maxVM       uint64
	)
	segments := make([]*macho.Segment, 0, len(file.Loads))
	for _, load := range file.Loads {
		segment, ok := load.(*macho.Segment)
		if !ok {
			continue
		}
		segments = append(segments, segment)
		if segment.Name == "__TEXT" {
			textSegment = segment
		}
		if segment.Memsz == 0 {
			continue
		}
		if segment.Memsz > math.MaxUint64-segment.Addr {
			return bsslDarwinMappedImage{}, errors.New("Mach-O segment address overflows")
		}
		end := segment.Addr + segment.Memsz
		if segment.Addr < minVM {
			minVM = segment.Addr
		}
		if end > maxVM {
			maxVM = end
		}
	}
	if textSegment == nil {
		return bsslDarwinMappedImage{}, errors.New("Mach-O image has no __TEXT segment")
	}
	if minVM == math.MaxUint64 || maxVM <= minVM {
		return bsslDarwinMappedImage{}, errors.New("invalid Mach-O VM layout")
	}
	vmSpace := maxVM - minVM
	if vmSpace > bsslDarwinMaxImageSize || vmSpace > uint64(math.MaxInt) {
		return bsslDarwinMappedImage{}, fmt.Errorf("Mach-O VM image is too large: %#x bytes", vmSpace)
	}

	mapped, mmapErr := syscall.Mmap(
		-1,
		0,
		int(vmSpace),
		syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_PRIVATE|syscall.MAP_ANON,
	)
	if mmapErr != nil || len(mapped) == 0 {
		return bsslDarwinMappedImage{}, fmt.Errorf("map Mach-O image: %w", mmapErr)
	}
	mappingValid := true
	defer func() {
		if mappingValid {
			_ = syscall.Munmap(mapped)
		}
	}()

	base := uintptr(unsafe.Pointer(&mapped[0]))
	if minVM > uint64(math.MaxUint) || minVM > uint64(base) {
		return bsslDarwinMappedImage{}, errors.New("Mach-O minimum VM address cannot be represented")
	}
	imageBase := base - uintptr(minVM)

	for _, segment := range segments {
		if segment.Filesz == 0 {
			continue
		}
		if segment.Filesz > segment.Memsz {
			return bsslDarwinMappedImage{}, fmt.Errorf(
				"Mach-O segment %s file size exceeds memory size", segment.Name,
			)
		}
		if segment.Offset > uint64(len(data)) ||
			segment.Filesz > uint64(len(data))-segment.Offset {
			return bsslDarwinMappedImage{}, fmt.Errorf(
				"Mach-O segment %s data is outside the image", segment.Name,
			)
		}
		if segment.Addr+segment.Filesz > maxVM || segment.Filesz > uint64(math.MaxInt) {
			return bsslDarwinMappedImage{}, fmt.Errorf(
				"Mach-O segment %s mapping is invalid", segment.Name,
			)
		}
		destination := imageBase + uintptr(segment.Addr)
		target := unsafe.Slice((*byte)(unsafe.Pointer(destination)), int(segment.Filesz))
		copy(target, data[segment.Offset:segment.Offset+segment.Filesz])
	}

	pageSize := uintptr(syscall.Getpagesize())
	for _, segment := range segments {
		if segment.Memsz == 0 {
			continue
		}
		start := imageBase + uintptr(segment.Addr)
		end := start + uintptr(segment.Memsz)
		pageStart := bsslDarwinAlignDown(start, pageSize)
		pageEnd := bsslDarwinAlignUp(end, pageSize)
		if pageEnd <= pageStart {
			continue
		}
		length := pageEnd - pageStart
		if length > uintptr(math.MaxInt) {
			return bsslDarwinMappedImage{}, errors.New("Mach-O segment protection span is too large")
		}
		pages := unsafe.Slice((*byte)(unsafe.Pointer(pageStart)), int(length))
		if err := syscall.Mprotect(pages, int(segment.Prot)); err != nil {
			return bsslDarwinMappedImage{}, fmt.Errorf(
				"protect Mach-O segment %s: %w", segment.Name, err,
			)
		}
	}

	if textSegment.Offset > textSegment.Addr+vmSpace {
		return bsslDarwinMappedImage{}, errors.New("invalid Mach-O load address")
	}
	loadAddress := imageBase + uintptr(textSegment.Addr) - uintptr(textSegment.Offset)
	if loadAddress < base || loadAddress >= base+uintptr(len(mapped)) {
		return bsslDarwinMappedImage{}, errors.New("Mach-O load address is outside the mapped image")
	}

	mappingValid = false
	return bsslDarwinMappedImage{mapping: mapped, loadAddress: loadAddress}, nil
}

func bsslDarwinAlignDown(value, alignment uintptr) uintptr {
	if alignment == 0 {
		return value
	}
	return value &^ (alignment - 1)
}

func bsslDarwinAlignUp(value, alignment uintptr) uintptr {
	if alignment == 0 {
		return value
	}
	return (value + alignment - 1) &^ (alignment - 1)
}

func bsslDarwinSharedRegionStartAddr() (uintptr, error) {
	var address uintptr
	_, _, errno := syscall.Syscall(
		bsslDarwinSyscallSharedRegionCheckNP,
		uintptr(unsafe.Pointer(&address)),
		0,
		0,
	)
	runtime.KeepAlive(&address)
	if errno != 0 {
		return 0, errno
	}
	if address == 0 {
		return 0, errors.New("dyld shared region address is nil")
	}
	return address, nil
}

func bsslDarwinFindCacheImage(
	sharedRegionStart uintptr,
	header *bsslDarwinDyldCacheHeader,
	wantPath string,
	slide uint64,
) uint64 {
	imagesCount := header.ImagesCountOld
	if imagesCount == 0 {
		imagesCount = header.ImagesCount
	}
	imagesOffset := header.ImagesOffsetOld
	if imagesOffset == 0 {
		imagesOffset = header.ImagesOffset
	}
	if imagesCount == 0 || imagesOffset == 0 {
		return 0
	}

	entrySize := unsafe.Sizeof(bsslDarwinDyldCacheImageInfo{})
	base := sharedRegionStart + uintptr(imagesOffset)
	for index := uint32(0); index < imagesCount; index++ {
		entry := (*bsslDarwinDyldCacheImageInfo)(unsafe.Pointer(
			base + uintptr(index)*entrySize,
		))
		path := sharedRegionStart + uintptr(entry.PathFileOffset)
		if bsslDarwinCStringEqual(path, wantPath) {
			return entry.Address + slide
		}
	}
	return 0
}

func bsslDarwinFindSection(
	base uint64,
	segmentName string,
	sectionName string,
	slide uint64,
) uintptr {
	header := (*bsslDarwinMachHeader64)(unsafe.Pointer(uintptr(base)))
	commandAddr := uintptr(base) + unsafe.Sizeof(bsslDarwinMachHeader64{})
	for index := uint32(0); index < header.NCmds; index++ {
		command := (*bsslDarwinLoadCommand)(unsafe.Pointer(commandAddr))
		if command.Cmd == bsslDarwinLCSegment64 {
			segment := (*bsslDarwinSegmentCommand64)(unsafe.Pointer(commandAddr))
			if bsslDarwinFixedCString(segment.SegName[:]) == segmentName {
				sectionAddr := commandAddr + unsafe.Sizeof(bsslDarwinSegmentCommand64{})
				for sectionIndex := uint32(0); sectionIndex < segment.NSects; sectionIndex++ {
					section := (*bsslDarwinSection64)(unsafe.Pointer(
						sectionAddr + uintptr(sectionIndex)*unsafe.Sizeof(bsslDarwinSection64{}),
					))
					if bsslDarwinFixedCString(section.SectName[:]) == sectionName {
						return uintptr(section.Addr + slide)
					}
				}
			}
		}
		commandAddr += uintptr(command.CmdSize)
	}
	return 0
}

func bsslDarwinFindSectionAnySegment(
	base uint64,
	sectionName string,
	slide uint64,
) uintptr {
	header := (*bsslDarwinMachHeader64)(unsafe.Pointer(uintptr(base)))
	commandAddr := uintptr(base) + unsafe.Sizeof(bsslDarwinMachHeader64{})
	for index := uint32(0); index < header.NCmds; index++ {
		command := (*bsslDarwinLoadCommand)(unsafe.Pointer(commandAddr))
		if command.Cmd == bsslDarwinLCSegment64 {
			segment := (*bsslDarwinSegmentCommand64)(unsafe.Pointer(commandAddr))
			sectionAddr := commandAddr + unsafe.Sizeof(bsslDarwinSegmentCommand64{})
			for sectionIndex := uint32(0); sectionIndex < segment.NSects; sectionIndex++ {
				section := (*bsslDarwinSection64)(unsafe.Pointer(
					sectionAddr + uintptr(sectionIndex)*unsafe.Sizeof(bsslDarwinSection64{}),
				))
				if bsslDarwinFixedCString(section.SectName[:]) == sectionName {
					return uintptr(section.Addr + slide)
				}
			}
		}
		commandAddr += uintptr(command.CmdSize)
	}
	return 0
}

func bsslDarwinResolveDyldRuntimeAPIs(libdyld uint64, slide uint64) uintptr {
	if libdyld == 0 {
		return 0
	}
	candidates := [][2]string{
		{"__TPRO_CONST", "__dyld_apis"},
		{"__DATA_CONST", "__dyld_apis"},
		{"__AUTH_CONST", "__dyld_apis"},
		{"__DATA", "__dyld_apis"},
	}
	for _, candidate := range candidates {
		section := bsslDarwinFindSection(libdyld, candidate[0], candidate[1], slide)
		if apis := bsslDarwinDyldRuntimeAPIsFromSection(section); apis != 0 {
			return apis
		}
	}
	if section := bsslDarwinFindSectionAnySegment(libdyld, "__dyld_apis", slide); section != 0 {
		return bsslDarwinDyldRuntimeAPIsFromSection(section)
	}
	return 0
}

func bsslDarwinDyldRuntimeAPIsFromSection(sectionAddr uintptr) uintptr {
	if sectionAddr == 0 {
		return 0
	}
	if apis := *(*uintptr)(unsafe.Pointer(sectionAddr)); apis != 0 {
		return apis
	}
	image := *(*uintptr)(unsafe.Pointer(sectionAddr + 24))
	loadedElements := *(*uintptr)(unsafe.Pointer(sectionAddr + 32))
	if image != 0 || loadedElements != 0 {
		return sectionAddr
	}
	return 0
}

func bsslDarwinFindSymbol(base uintptr, symbol string, offset uint64) uintptr {
	header := (*bsslDarwinMachHeader64)(unsafe.Pointer(base))
	commandAddr := base + unsafe.Sizeof(bsslDarwinMachHeader64{})

	var (
		symtab   *bsslDarwinSymtabCommand
		linkedit *bsslDarwinSegmentCommand64
		text     *bsslDarwinSegmentCommand64
	)
	for index := uint32(0); index < header.NCmds; index++ {
		command := (*bsslDarwinLoadCommand)(unsafe.Pointer(commandAddr))
		switch command.Cmd {
		case bsslDarwinLCSymtab:
			symtab = (*bsslDarwinSymtabCommand)(unsafe.Pointer(commandAddr))
		case bsslDarwinLCSegment64:
			segment := (*bsslDarwinSegmentCommand64)(unsafe.Pointer(commandAddr))
			switch bsslDarwinFixedCString(segment.SegName[:]) {
			case "__LINKEDIT":
				linkedit = segment
			case "__TEXT":
				text = segment
			}
		}
		commandAddr += uintptr(command.CmdSize)
	}
	if symtab == nil || linkedit == nil || text == nil {
		return 0
	}

	fileSlide := int64(linkedit.VMAddr) - int64(text.VMAddr) - int64(linkedit.FileOff)
	strtab := base + uintptr(fileSlide+int64(symtab.StrOff))
	symbols := base + uintptr(fileSlide+int64(symtab.SymOff))
	symbolSize := unsafe.Sizeof(bsslDarwinNlist64{})
	for index := uint32(0); index < symtab.NSyms; index++ {
		entry := (*bsslDarwinNlist64)(unsafe.Pointer(
			symbols + uintptr(index)*symbolSize,
		))
		if entry.Strx == 0 || entry.Value == 0 {
			continue
		}
		if bsslDarwinCStringEqual(strtab+uintptr(entry.Strx), symbol) {
			return uintptr(entry.Value + offset)
		}
	}
	return 0
}

func bsslDarwinFindFirstAvailableSymbol(
	base uintptr,
	offset uint64,
	diskPath string,
	symbols ...string,
) uintptr {
	for _, symbol := range symbols {
		if symbol == "" {
			continue
		}
		if address := bsslDarwinFindSymbol(base, symbol, offset); address != 0 {
			return address
		}
	}
	if diskPath == "" {
		return 0
	}
	for _, symbol := range symbols {
		if symbol == "" {
			continue
		}
		if address := bsslDarwinFindSymbolInMachOFile(diskPath, symbol, offset); address != 0 {
			return address
		}
	}
	return 0
}

func bsslDarwinFindFirstMatchingSymbol(
	base uintptr,
	offset uint64,
	diskPath string,
	required ...string,
) uintptr {
	if len(required) == 0 {
		return 0
	}
	if address := bsslDarwinFindSymbolByContains(base, offset, required...); address != 0 {
		return address
	}
	if diskPath == "" {
		return 0
	}
	return bsslDarwinFindSymbolInMachOFileByContains(diskPath, offset, required...)
}

func bsslDarwinFindSymbolByContains(
	base uintptr,
	offset uint64,
	required ...string,
) uintptr {
	header := (*bsslDarwinMachHeader64)(unsafe.Pointer(base))
	commandAddr := base + unsafe.Sizeof(bsslDarwinMachHeader64{})

	var (
		symtab   *bsslDarwinSymtabCommand
		linkedit *bsslDarwinSegmentCommand64
		text     *bsslDarwinSegmentCommand64
	)
	for index := uint32(0); index < header.NCmds; index++ {
		command := (*bsslDarwinLoadCommand)(unsafe.Pointer(commandAddr))
		switch command.Cmd {
		case bsslDarwinLCSymtab:
			symtab = (*bsslDarwinSymtabCommand)(unsafe.Pointer(commandAddr))
		case bsslDarwinLCSegment64:
			segment := (*bsslDarwinSegmentCommand64)(unsafe.Pointer(commandAddr))
			switch bsslDarwinFixedCString(segment.SegName[:]) {
			case "__LINKEDIT":
				linkedit = segment
			case "__TEXT":
				text = segment
			}
		}
		commandAddr += uintptr(command.CmdSize)
	}
	if symtab == nil || linkedit == nil || text == nil {
		return 0
	}

	fileSlide := int64(linkedit.VMAddr) - int64(text.VMAddr) - int64(linkedit.FileOff)
	strtab := base + uintptr(fileSlide+int64(symtab.StrOff))
	symbols := base + uintptr(fileSlide+int64(symtab.SymOff))
	symbolSize := unsafe.Sizeof(bsslDarwinNlist64{})
	bestLength := math.MaxInt
	bestAddress := uintptr(0)
	for index := uint32(0); index < symtab.NSyms; index++ {
		entry := (*bsslDarwinNlist64)(unsafe.Pointer(
			symbols + uintptr(index)*symbolSize,
		))
		if entry.Strx == 0 || entry.Value == 0 {
			continue
		}
		name := bsslDarwinCStringAt(strtab + uintptr(entry.Strx))
		if !bsslDarwinUsableSymbolCandidate(name) ||
			!bsslDarwinContainsAll(name, required...) {
			continue
		}
		if len(name) < bestLength {
			bestLength = len(name)
			bestAddress = uintptr(entry.Value + offset)
		}
	}
	return bestAddress
}

func bsslDarwinFindSymbolInMachOFileByContains(
	path string,
	slide uint64,
	required ...string,
) uintptr {
	file, closeFn, err := bsslDarwinOpenCurrentArchMachOFile(path)
	if err != nil || file == nil {
		return 0
	}
	defer closeFn()
	if file.Symtab == nil || len(file.Symtab.Syms) == 0 {
		return 0
	}

	bestLength := math.MaxInt
	bestAddress := uintptr(0)
	for _, symbol := range file.Symtab.Syms {
		if symbol.Value == 0 ||
			!bsslDarwinUsableSymbolCandidate(symbol.Name) ||
			!bsslDarwinContainsAll(symbol.Name, required...) {
			continue
		}
		if len(symbol.Name) < bestLength {
			bestLength = len(symbol.Name)
			bestAddress = uintptr(symbol.Value + slide)
		}
	}
	return bestAddress
}

func bsslDarwinFindSymbolInMachOFile(path, symbol string, slide uint64) uintptr {
	file, closeFn, err := bsslDarwinOpenCurrentArchMachOFile(path)
	if err != nil || file == nil {
		return 0
	}
	defer closeFn()
	if file.Symtab == nil {
		return 0
	}
	for _, candidate := range file.Symtab.Syms {
		if candidate.Name == symbol && candidate.Value != 0 {
			return uintptr(candidate.Value + slide)
		}
	}
	return 0
}

func bsslDarwinOpenCurrentArchMachOFile(path string) (*macho.File, func(), error) {
	cpu, err := bsslDarwinCurrentMachOCPU()
	if err != nil {
		return nil, func() {}, err
	}
	if fat, err := macho.OpenFat(path); err == nil {
		for _, architecture := range fat.Arches {
			if architecture.Cpu == cpu {
				return architecture.File, func() { _ = fat.Close() }, nil
			}
		}
		_ = fat.Close()
		return nil, func() {}, fmt.Errorf("no matching architecture in %s", path)
	}

	file, err := macho.Open(path)
	if err != nil {
		return nil, func() {}, err
	}
	if file.Cpu != cpu {
		_ = file.Close()
		return nil, func() {}, fmt.Errorf(
			"wrong architecture in %s: got %s want %s", path, file.Cpu, cpu,
		)
	}
	return file, func() { _ = file.Close() }, nil
}

func bsslDarwinFindLoadedTextSegment(base uintptr) *bsslDarwinSegmentCommand64 {
	header := (*bsslDarwinMachHeader64)(unsafe.Pointer(base))
	commandAddr := base + unsafe.Sizeof(bsslDarwinMachHeader64{})
	for index := uint32(0); index < header.NCmds; index++ {
		command := (*bsslDarwinLoadCommand)(unsafe.Pointer(commandAddr))
		if command.Cmd == bsslDarwinLCSegment64 {
			segment := (*bsslDarwinSegmentCommand64)(unsafe.Pointer(commandAddr))
			if bsslDarwinFixedCString(segment.SegName[:]) == "__TEXT" {
				return segment
			}
		}
		commandAddr += uintptr(command.CmdSize)
	}
	return nil
}

func bsslDarwinFixedCString(buffer []byte) string {
	end := 0
	for end < len(buffer) && buffer[end] != 0 {
		end++
	}
	return string(buffer[:end])
}

func bsslDarwinCStringAt(pointer uintptr) string {
	if pointer == 0 {
		return ""
	}
	buffer := make([]byte, 0, 64)
	for index := 0; index < 4096; index++ {
		value := *(*byte)(unsafe.Pointer(pointer + uintptr(index)))
		if value == 0 {
			break
		}
		buffer = append(buffer, value)
	}
	return string(buffer)
}

func bsslDarwinCStringEqual(pointer uintptr, want string) bool {
	if pointer == 0 {
		return false
	}
	for index := 0; index < len(want); index++ {
		if *(*byte)(unsafe.Pointer(pointer + uintptr(index))) != want[index] {
			return false
		}
	}
	return *(*byte)(unsafe.Pointer(pointer + uintptr(len(want)))) == 0
}

func bsslDarwinUsableSymbolCandidate(name string) bool {
	return name != "" &&
		!strings.Contains(name, "block_invoke") &&
		!strings.Contains(name, ".cold")
}

func bsslDarwinContainsAll(name string, required ...string) bool {
	for _, needle := range required {
		if needle != "" && !strings.Contains(name, needle) {
			return false
		}
	}
	return true
}

func bsslDarwinLoadedElement(vector *bsslDarwinLoadedVector, index uintptr) uintptr {
	if vector == nil || vector.Elements == 0 {
		return 0
	}
	stride := unsafe.Sizeof(uintptr(0))
	return *(*uintptr)(unsafe.Pointer(vector.Elements + index*stride))
}

func bsslDarwinEnterWritableState(
	memoryManager uintptr,
	lockFn uintptr,
	writeProtectFn uintptr,
	unlockFn uintptr,
) bool {
	if memoryManager == 0 || lockFn == 0 || writeProtectFn == 0 || unlockFn == 0 {
		return false
	}
	bsslDarwinCall1(lockFn, memoryManager)
	counter := (*uint64)(unsafe.Pointer(memoryManager + 0x18))
	current := *counter
	if current == 0 {
		bsslDarwinCall2(writeProtectFn, memoryManager, 0)
		current = *counter
	}
	*counter = current + 1
	bsslDarwinCall1(unlockFn, memoryManager)
	return true
}

func bsslDarwinExitWritableState(
	memoryManager uintptr,
	lockFn uintptr,
	writeProtectFn uintptr,
	unlockFn uintptr,
) {
	if memoryManager == 0 || lockFn == 0 || writeProtectFn == 0 || unlockFn == 0 {
		return
	}
	bsslDarwinCall1(lockFn, memoryManager)
	counter := (*uint64)(unsafe.Pointer(memoryManager + 0x18))
	current := *counter
	if current != 0 {
		current--
		*counter = current
		if current == 0 {
			bsslDarwinCall2(writeProtectFn, memoryManager, 1)
		}
	}
	bsslDarwinCall1(unlockFn, memoryManager)
}

func bsslDarwinSelectCurrentArchMachOSlice(data []byte) ([]byte, error) {
	cpu, err := bsslDarwinCurrentMachOCPU()
	if err != nil {
		return nil, err
	}

	if fat, err := macho.NewFatFile(bytes.NewReader(data)); err == nil {
		defer fat.Close()
		for _, architecture := range fat.Arches {
			if architecture.Cpu != cpu {
				continue
			}
			offset := int(architecture.Offset)
			size := int(architecture.Size)
			if offset < 0 || size <= 0 || offset+size > len(data) {
				return nil, errors.New("invalid fat Mach-O slice bounds")
			}
			slice := data[offset : offset+size]
			if err := bsslDarwinValidateThinMachO(slice, cpu); err != nil {
				return nil, err
			}
			return slice, nil
		}
		return nil, fmt.Errorf(
			"foreign platform: no %s slice in fat Mach-O", cpu,
		)
	}

	if err := bsslDarwinValidateThinMachO(data, cpu); err != nil {
		return nil, err
	}
	return data, nil
}

func bsslDarwinValidateThinMachO(data []byte, expectedCPU macho.Cpu) error {
	file, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("invalid Mach-O image: %w", err)
	}
	defer file.Close()
	if file.Cpu != expectedCPU {
		return fmt.Errorf(
			"foreign platform (provided: %s, expected: %s)", file.Cpu, expectedCPU,
		)
	}
	switch file.Type {
	case macho.TypeDylib, macho.TypeBundle:
		return nil
	default:
		return fmt.Errorf("unsupported Mach-O file type: %v", file.Type)
	}
}

func bsslDarwinCurrentMachOCPU() (macho.Cpu, error) {
	switch runtime.GOARCH {
	case "arm64":
		return macho.CpuArm64, nil
	case "amd64":
		return macho.CpuAmd64, nil
	default:
		return 0, fmt.Errorf("unsupported Darwin architecture: %s", runtime.GOARCH)
	}
}

func bsslDarwinNormalizeSymbol(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("symbol name cannot be empty")
	}
	if strings.ContainsRune(name, '\x00') {
		return "", errors.New("symbol name contains NUL")
	}
	if !strings.HasPrefix(name, "_") {
		name = "_" + name
	}
	return name, nil
}

func bsslDarwinCStringBytes(value string) ([]byte, error) {
	if strings.ContainsRune(value, '\x00') {
		return nil, errors.New("string contains NUL")
	}
	buffer := make([]byte, len(value)+1)
	copy(buffer, value)
	return buffer, nil
}

func bsslDarwinCStringPtr(buffer []byte) uintptr {
	if len(buffer) == 0 {
		return 0
	}
	return uintptr(unsafe.Pointer(&buffer[0]))
}

//go:uintptrescapes
func bsslDarwinCall0(fn uintptr) uintptr {
	result, _, _ := purego.SyscallN(fn)
	return result
}

//go:uintptrescapes
func bsslDarwinCall1(fn, a0 uintptr) uintptr {
	result, _, _ := purego.SyscallN(fn, a0)
	return result
}

//go:uintptrescapes
func bsslDarwinCall2(fn, a0, a1 uintptr) uintptr {
	result, _, _ := purego.SyscallN(fn, a0, a1)
	return result
}

//go:uintptrescapes
func bsslDarwinCall4(fn, a0, a1, a2, a3 uintptr) uintptr {
	result, _, _ := purego.SyscallN(fn, a0, a1, a2, a3)
	return result
}

//go:uintptrescapes
func bsslDarwinCall6(fn, a0, a1, a2, a3, a4, a5 uintptr) uintptr {
	result, _, _ := purego.SyscallN(fn, a0, a1, a2, a3, a4, a5)
	return result
}

//go:uintptrescapes
func bsslDarwinCall9(
	fn uintptr,
	a0, a1, a2, a3, a4, a5, a6, a7, a8 uintptr,
) uintptr {
	result, _, _ := purego.SyscallN(fn, a0, a1, a2, a3, a4, a5, a6, a7, a8)
	return result
}

//go:uintptrescapes
func bsslDarwinCall10(
	fn uintptr,
	a0, a1, a2, a3, a4, a5, a6, a7, a8, a9 uintptr,
) uintptr {
	result, _, _ := purego.SyscallN(
		fn,
		a0, a1, a2, a3, a4, a5, a6, a7, a8, a9,
	)
	return result
}

//go:uintptrescapes
func bsslDarwinCallDlopen(fn, name uintptr, flags int) uintptr {
	result, _, _ := purego.SyscallN(fn, name, uintptr(flags))
	return result
}

//go:uintptrescapes
func bsslDarwinCallDlerror(fn uintptr) uintptr {
	result, _, _ := purego.SyscallN(fn)
	return result
}

func bsslDarwinCallBool1(fn, a0 uintptr) bool {
	// A C++ bool is defined only in the low byte of the return register.
	return uint8(bsslDarwinCall1(fn, a0)) != 0
}
