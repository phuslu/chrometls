package bssl

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/ebitengine/purego"
)

// Return codes mirroring native/chrome_tls.h.
const (
	OK             int32 = 0
	WantRead       int32 = -1
	WantWrite      int32 = -2
	WantVerify     int32 = -3
	ErrFatal       int32 = -4
	ErrECHRejected int32 = -5
)

const (
	connReadIOConsumedShift = 32
	connReadIOConsumedMask  = 0xfffff
	connReadIODrainFlag     = uint64(1) << 52
	connReadIOSessionFlag   = uint64(1) << 53
	connWriteBIOWireShift   = 32
)

func combinePackedResult(r1, r2, pointerSize uintptr) uint64 {
	if pointerSize == 4 {
		// 32-bit AAPCS returns a uint64 in r0/r1. purego exposes these as r1/r2.
		return uint64(uint32(r1)) | uint64(uint32(r2))<<32
	}
	return uint64(r1)
}

func packedSyscallResult(r1, r2 uintptr) uint64 {
	return combinePackedResult(r1, r2, unsafe.Sizeof(uintptr(0)))
}

// Flags mirroring native/chrome_tls.h.
const (
	FlagNoPostQuantum uint32 = 1 << 0
	FlagNoALPS        uint32 = 1 << 1
	FlagNoECHGrease   uint32 = 1 << 2
	FlagNoPermuteExt  uint32 = 1 << 3
	FlagSkipVerify    uint32 = 1 << 4
	FlagTLS13Only     uint32 = 1 << 5
	FlagUseOldALPS    uint32 = 1 << 6
)

// Lib holds the dynamically loaded chrome_tls C ABI function pointers.
type Lib struct {
	handle uintptr

	ctxNew  func() uintptr
	ctxFree func(ctx uintptr)

	connNew             func(ctx uintptr, sni uintptr, alpn uintptr, alpnLen int32, flags uint32) uintptr
	connFree            func(conn uintptr)
	connSetECHConfig    func(conn uintptr, ech uintptr, echLen int32) int32
	connGetECHName      func(conn uintptr, outBuf uintptr, cap int32) int32
	connGetECHRetry     func(conn uintptr, outBuf uintptr, cap int32) int32
	connSetSession      func(conn uintptr, data uintptr, length int32) int32
	connSetTrustAnchors func(conn uintptr, data uintptr, length int32) int32
	connSetVerifyResult func(conn uintptr, ok int32, alertCode uint32)
	connGetPeerCerts    func(conn uintptr, outBuf uintptr, outCap int32) int32
	connShutdown        func(conn uintptr) int32
	connVersion         func(conn uintptr) uint32
	connCipherID        func(conn uintptr) uint32
	connGetALPN         func(conn uintptr, outBuf uintptr, cap int32) int32
	connDidResume       func(conn uintptr) int32
	connLastError       func(conn uintptr, outBuf uintptr, cap int32) int32

	// Hot single-connection operations use the lower-overhead SyscallN path.
	connHandshakeAddr   uintptr
	connBioWriteAddr    uintptr
	connBioReadAddr     uintptr
	connBioPendingAddr  uintptr
	connReadAddr        uintptr
	connWriteAddr       uintptr
	connReadIOAddr      uintptr
	connWriteBioAddr    uintptr
	connTakeSessionAddr uintptr
}

var (
	cacheMu         sync.Mutex
	libMap          = map[string]*Lib{}
	autoLib         atomic.Pointer[Lib]
	syscallArgsPool = sync.Pool{New: func() any { return new([5]uintptr) }}
)

// callC avoids the per-call backing-array allocation incurred by an inline
// variadic purego.SyscallN call. The pooled buffer is safe to reuse because
// SyscallN copies arguments into its own call frame before entering C.
func callC(fn uintptr, n int, a1, a2, a3, a4, a5 uintptr) (r1, r2, err uintptr) {
	argsPtr := syscallArgsPool.Get().(*[5]uintptr)
	args := argsPtr[:]
	args[0], args[1], args[2], args[3], args[4] = a1, a2, a3, a4, a5
	r1, r2, err = purego.SyscallN(fn, args[:n]...)
	*argsPtr = [5]uintptr{}
	syscallArgsPool.Put(argsPtr)
	return r1, r2, err
}

// Load opens chrometls at the given path (or auto-discovers it when path is empty).
// Successful auto-discovery is cached for the life of the process.
func Load(path string) (*Lib, error) {
	if path == "" {
		if lib := autoLib.Load(); lib != nil {
			return lib, nil
		}
	}

	cacheMu.Lock()
	defer cacheMu.Unlock()

	if path == "" {
		if lib := autoLib.Load(); lib != nil {
			return lib, nil
		}
	}

	candidates := buildCandidates(path)

	for _, c := range candidates {
		if lib, ok := libMap[c.key]; ok {
			if path == "" {
				libMap[""] = lib
				autoLib.Store(lib)
			}
			return lib, nil
		}
	}

	var errs []error
	for _, c := range candidates {
		lib, err := loadLibraryCandidate(c)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		libMap[c.key] = lib
		if path == "" {
			libMap[""] = lib
			autoLib.Store(lib)
		}
		return lib, nil
	}
	return nil, fmt.Errorf(
		"chrometls: failed to load chrometls library: %w; "+
			"if using embedded loading on Linux, verify /proc is mounted and "+
			"memfd execution is permitted; otherwise verify the cache is not "+
			"mounted noexec or set CHROMETLS_CACHE_DIR to an executable location",
		errors.Join(errs...),
	)
}

type libraryCandidate struct {
	key     string
	prepare func() (preparedLibrary, error)
}

type preparedLibrary struct {
	path  string
	close func()
}

func (p *preparedLibrary) Close() {
	if p.close != nil {
		p.close()
	}
}

func fixedLibraryCandidate(path string) libraryCandidate {
	return libraryCandidate{
		key: "path:" + path,
		prepare: func() (preparedLibrary, error) {
			return preparedLibrary{path: path}, nil
		},
	}
}

func loadLibraryCandidate(candidate libraryCandidate) (*Lib, error) {
	prepared, err := candidate.prepare()
	if err != nil {
		return nil, fmt.Errorf("prepare %q: %w", candidate.key, err)
	}
	defer prepared.Close()

	handle, err := openLibrary(prepared.path)
	if err != nil {
		return nil, fmt.Errorf("dlopen %q (%s): %w", candidate.key, prepared.path, err)
	}
	lib := &Lib{handle: handle}
	if err := lib.registerSymbols(); err != nil {
		return nil, fmt.Errorf("dlsym %q (%s): %w", candidate.key, prepared.path, err)
	}
	return lib, nil
}

func buildCandidates(explicit string) []libraryCandidate {
	if explicit != "" {
		return []libraryCandidate{fixedLibraryCandidate(explicit)}
	}
	var out []libraryCandidate
	if env := os.Getenv("CHROMETLS_LIB_PATH"); env != "" {
		out = append(out, fixedLibraryCandidate(env))
	}
	names := platformLibraryNames(runtime.GOOS, runtime.GOARCH)
	if exe, err := os.Executable(); err == nil {
		out = append(out, executableLibraryCandidates(exe, runtime.GOOS, runtime.GOARCH)...)
	}
	if wd, err := os.Getwd(); err == nil {
		plat := runtime.GOOS + "_" + runtime.GOARCH
		for _, sub := range []string{
			filepath.Join("internal", "bssl", "lib", plat),
			filepath.Join("internal", "bssl", "lib"),
			filepath.Join("build", plat),
			"build",
			filepath.Join("zig-out", "lib", plat),
			filepath.Join("zig-out", "lib"),
			".",
		} {
			for _, n := range names {
				out = append(out, fixedLibraryCandidate(filepath.Join(wd, sub, n)))
			}
		}
	}
	out = append(out, embeddedLibraryCandidates()...)
	for _, n := range names {
		out = append(out, fixedLibraryCandidate(n))
	}
	return out
}

func executableLibraryCandidates(exe, goos, goarch string) []libraryCandidate {
	names := platformLibraryNames(goos, goarch)
	dir := filepath.Dir(exe)
	out := make([]libraryCandidate, 0, len(names))
	for _, name := range names {
		out = append(out, fixedLibraryCandidate(filepath.Join(dir, name)))
	}
	return out
}

func platformLibraryNames(goos, goarch string) []string {
	if artifact := platformLibraryArtifact(goos, goarch); artifact != "" {
		return []string{artifact}
	}
	return nil
}

func platformLibraryArtifact(goos, goarch string) string {
	var ext string
	switch goos {
	case "linux":
		ext = "so"
	case "darwin":
		ext = "dylib"
	case "windows":
		ext = "dll"
	default:
		return ""
	}
	return fmt.Sprintf("chrometls-%s-%s.%s", goos, goarch, ext)
}

func (l *Lib) registerSymbols() error {
	register := func(fptr any, name string, addr *uintptr) error {
		sym, err := loadSymbol(l.handle, name)
		if err != nil {
			return err
		}
		if fptr != nil {
			purego.RegisterFunc(fptr, sym)
		}
		if addr != nil {
			*addr = sym
		}
		return nil
	}

	syms := []struct {
		fn   any
		name string
		addr *uintptr
	}{
		{&l.ctxNew, "chrome_tls_ctx_new", nil},
		{&l.ctxFree, "chrome_tls_ctx_free", nil},
		{&l.connNew, "chrome_tls_conn_new", nil},
		{&l.connFree, "chrome_tls_conn_free", nil},
		{&l.connSetECHConfig, "chrome_tls_conn_set_ech_config", nil},
		{&l.connGetECHName, "chrome_tls_conn_get_ech_name_override", nil},
		{&l.connGetECHRetry, "chrome_tls_conn_get_ech_retry_configs", nil},
		{&l.connSetSession, "chrome_tls_conn_set_session", nil},
		{&l.connSetTrustAnchors, "chrome_tls_conn_set_trust_anchors", nil},
		{nil, "chrome_tls_conn_handshake", &l.connHandshakeAddr},
		{&l.connSetVerifyResult, "chrome_tls_conn_set_verify_result", nil},
		{&l.connGetPeerCerts, "chrome_tls_conn_get_peer_certs", nil},
		{nil, "chrome_tls_conn_bio_write", &l.connBioWriteAddr},
		{nil, "chrome_tls_conn_bio_read", &l.connBioReadAddr},
		{nil, "chrome_tls_conn_bio_pending", &l.connBioPendingAddr},
		{nil, "chrome_tls_conn_read", &l.connReadAddr},
		{nil, "chrome_tls_conn_write", &l.connWriteAddr},
		{&l.connShutdown, "chrome_tls_conn_shutdown", nil},
		{&l.connVersion, "chrome_tls_conn_version", nil},
		{&l.connCipherID, "chrome_tls_conn_cipher_id", nil},
		{&l.connGetALPN, "chrome_tls_conn_get_alpn", nil},
		{&l.connDidResume, "chrome_tls_conn_did_resume", nil},
		{nil, "chrome_tls_conn_take_session", &l.connTakeSessionAddr},
		{&l.connLastError, "chrome_tls_conn_last_error", nil},
	}
	for _, s := range syms {
		if err := register(s.fn, s.name, s.addr); err != nil {
			return err
		}
	}
	// The combined I/O functions return uint64_t. On 32-bit platforms the
	// result spans two registers, while the direct SyscallN call below only
	// consumes the first, so leave these addresses unset and use the separate
	// I/O calls there.
	if unsafe.Sizeof(uintptr(0)) == 8 {
		if sym, err := loadSymbol(l.handle, "chrome_tls_conn_read_io"); err == nil {
			l.connReadIOAddr = sym
		}
		if sym, err := loadSymbol(l.handle, "chrome_tls_conn_write_bio"); err == nil {
			l.connWriteBioAddr = sym
		}
	}
	return nil
}

func slicePtr(b []byte) uintptr {
	if len(b) == 0 {
		return 0
	}
	return uintptr(unsafe.Pointer(&b[0]))
}

func (l *Lib) CtxNew() uintptr       { return l.ctxNew() }
func (l *Lib) CtxFree(ctx uintptr)   { l.ctxFree(ctx) }
func (l *Lib) ConnFree(conn uintptr) { l.connFree(conn) }

func (l *Lib) ConnNew(ctx uintptr, sni string, alpnWire []byte, flags uint32) uintptr {
	var sniBuf []byte
	if sni != "" {
		sniBuf = make([]byte, len(sni)+1)
		copy(sniBuf, sni)
	}
	h := l.connNew(ctx, slicePtr(sniBuf), slicePtr(alpnWire), int32(len(alpnWire)), flags)
	runtime.KeepAlive(sniBuf)
	runtime.KeepAlive(alpnWire)
	return h
}

func (l *Lib) ConnSetECHConfig(conn uintptr, ech []byte) int32 {
	r := l.connSetECHConfig(conn, slicePtr(ech), int32(len(ech)))
	runtime.KeepAlive(ech)
	return r
}

func (l *Lib) ConnGetECHNameOverride(conn uintptr) string {
	need := l.connGetECHName(conn, 0, 0)
	if need <= 0 {
		return ""
	}
	buf := make([]byte, need)
	got := l.connGetECHName(conn, slicePtr(buf), int32(len(buf)))
	runtime.KeepAlive(buf)
	if got <= 0 || got > int32(len(buf)) {
		return ""
	}
	return string(buf[:got])
}

func (l *Lib) ConnGetECHRetryConfigs(conn uintptr) []byte {
	need := l.connGetECHRetry(conn, 0, 0)
	if need <= 0 {
		return nil
	}
	buf := make([]byte, need)
	got := l.connGetECHRetry(conn, slicePtr(buf), int32(len(buf)))
	runtime.KeepAlive(buf)
	if got <= 0 || got > int32(len(buf)) {
		return nil
	}
	return buf[:got]
}

func (l *Lib) ConnSetSession(conn uintptr, data []byte) int32 {
	r := l.connSetSession(conn, slicePtr(data), int32(len(data)))
	runtime.KeepAlive(data)
	return r
}

func (l *Lib) ConnSetTrustAnchors(conn uintptr, data []byte) int32 {
	r := l.connSetTrustAnchors(conn, slicePtr(data), int32(len(data)))
	runtime.KeepAlive(data)
	return r
}

func (l *Lib) ConnHandshake(conn uintptr) int32 {
	r, _, _ := callC(l.connHandshakeAddr, 1, conn, 0, 0, 0, 0)
	return int32(uint32(r))
}

func (l *Lib) ConnSetVerifyResult(conn uintptr, ok bool, alertCode uint8) {
	var v int32
	if ok {
		v = 1
	}
	l.connSetVerifyResult(conn, v, uint32(alertCode))
}

func (l *Lib) ConnGetPeerCerts(conn uintptr) ([][]byte, error) {
	need := l.connGetPeerCerts(conn, 0, 0)
	if need < 0 {
		return nil, errors.New("chrome_tls_conn_get_peer_certs failed")
	}
	if need == 0 {
		return nil, nil
	}
	buf := make([]byte, need)
	got := l.connGetPeerCerts(conn, slicePtr(buf), int32(len(buf)))
	runtime.KeepAlive(buf)
	if got < 0 || got > int32(len(buf)) {
		return nil, errors.New("chrome_tls_conn_get_peer_certs truncated")
	}

	var certs [][]byte
	for off := 0; off < int(got); {
		if off+4 > int(got) {
			return nil, errors.New("malformed peer cert buffer")
		}
		n := int(uint32(buf[off]) | uint32(buf[off+1])<<8 | uint32(buf[off+2])<<16 | uint32(buf[off+3])<<24)
		off += 4
		if off+n > int(got) {
			return nil, errors.New("malformed peer cert entry")
		}
		cert := make([]byte, n)
		copy(cert, buf[off:off+n])
		certs = append(certs, cert)
		off += n
	}
	return certs, nil
}

func (l *Lib) ConnBioWrite(conn uintptr, wireIn []byte) int32 {
	if len(wireIn) == 0 {
		return 0
	}
	r, _, _ := callC(l.connBioWriteAddr, 3, conn, slicePtr(wireIn), uintptr(len(wireIn)), 0, 0)
	runtime.KeepAlive(wireIn)
	return int32(uint32(r))
}

func (l *Lib) ConnBioRead(conn uintptr, wireOut []byte) int32 {
	if len(wireOut) == 0 {
		return 0
	}
	r, _, _ := callC(l.connBioReadAddr, 3, conn, slicePtr(wireOut), uintptr(len(wireOut)), 0, 0)
	runtime.KeepAlive(wireOut)
	return int32(uint32(r))
}

func (l *Lib) ConnBioPending(conn uintptr) int32 {
	r, _, _ := callC(l.connBioPendingAddr, 1, conn, 0, 0, 0, 0)
	return int32(uint32(r))
}

func (l *Lib) ConnRead(conn uintptr, plainOut []byte) int32 {
	if len(plainOut) == 0 {
		return 0
	}
	r, _, _ := callC(l.connReadAddr, 3, conn, slicePtr(plainOut), uintptr(len(plainOut)), 0, 0)
	runtime.KeepAlive(plainOut)
	return int32(uint32(r))
}

func (l *Lib) ConnReadIO(conn uintptr, wireIn, plainOut []byte) (int32, int32, bool, bool) {
	if len(plainOut) == 0 {
		return 0, 0, false, false
	}
	if len(wireIn) > int(connReadIOConsumedMask) {
		wireIn = wireIn[:connReadIOConsumedMask]
	}
	r1, r2, _ := callC(
		l.connReadIOAddr,
		5,
		conn,
		slicePtr(wireIn),
		uintptr(len(wireIn)),
		slicePtr(plainOut),
		uintptr(len(plainOut)),
	)
	runtime.KeepAlive(wireIn)
	runtime.KeepAlive(plainOut)

	packed := packedSyscallResult(r1, r2)
	consumed := int32((packed >> connReadIOConsumedShift) & connReadIOConsumedMask)
	if int(consumed) > len(wireIn) {
		return ErrFatal, 0, false, false
	}
	return int32(uint32(packed)), consumed,
		packed&connReadIODrainFlag != 0,
		packed&connReadIOSessionFlag != 0
}

func (l *Lib) SupportsConnReadIO() bool {
	return l.connReadIOAddr != 0
}

func (l *Lib) ConnWrite(conn uintptr, plainIn []byte) int32 {
	if len(plainIn) == 0 {
		return 0
	}
	r, _, _ := callC(l.connWriteAddr, 3, conn, slicePtr(plainIn), uintptr(len(plainIn)), 0, 0)
	runtime.KeepAlive(plainIn)
	return int32(uint32(r))
}

func (l *Lib) ConnWriteBio(conn uintptr, plainIn, wireOut []byte) (int32, []byte) {
	if len(plainIn) == 0 || len(wireOut) == 0 {
		return 0, nil
	}
	r1, r2, _ := callC(
		l.connWriteBioAddr,
		5,
		conn,
		slicePtr(plainIn),
		uintptr(len(plainIn)),
		slicePtr(wireOut),
		uintptr(len(wireOut)),
	)
	runtime.KeepAlive(plainIn)
	runtime.KeepAlive(wireOut)

	packed := packedSyscallResult(r1, r2)
	wireLen := int32(uint32(packed >> connWriteBIOWireShift))
	if wireLen < 0 || int(wireLen) > len(wireOut) {
		return ErrFatal, nil
	}
	return int32(uint32(packed)), wireOut[:wireLen]
}

func (l *Lib) SupportsConnWriteBio() bool {
	return l.connWriteBioAddr != 0
}

func (l *Lib) ConnShutdown(conn uintptr) int32 {
	return l.connShutdown(conn)
}

func (l *Lib) ConnVersion(conn uintptr) uint16 {
	return uint16(l.connVersion(conn))
}

func (l *Lib) ConnCipherID(conn uintptr) uint16 {
	return uint16(l.connCipherID(conn))
}

func (l *Lib) ConnGetALPN(conn uintptr) string {
	var buf [256]byte
	n := l.connGetALPN(conn, uintptr(unsafe.Pointer(&buf[0])), int32(len(buf)))
	runtime.KeepAlive(&buf)
	if n <= 0 {
		return ""
	}
	if int(n) <= len(buf) {
		return string(buf[:n])
	}
	dyn := make([]byte, n)
	got := l.connGetALPN(conn, slicePtr(dyn), int32(len(dyn)))
	runtime.KeepAlive(dyn)
	if got <= 0 {
		return ""
	}
	return string(dyn[:got])
}

func (l *Lib) ConnDidResume(conn uintptr) bool {
	return l.connDidResume(conn) != 0
}

func (l *Lib) ConnTakeSession(conn uintptr) []byte {
	r, _, _ := callC(l.connTakeSessionAddr, 3, conn, 0, 0, 0, 0)
	need := int32(uint32(r))
	if need <= 0 {
		return nil
	}
	buf := make([]byte, need)
	r, _, _ = callC(l.connTakeSessionAddr, 3, conn, slicePtr(buf), uintptr(len(buf)), 0, 0)
	got := int32(uint32(r))
	runtime.KeepAlive(buf)
	if got <= 0 {
		return nil
	}
	return buf[:got]
}

func (l *Lib) ConnLastError(conn uintptr) string {
	var buf [512]byte
	n := l.connLastError(conn, uintptr(unsafe.Pointer(&buf[0])), int32(len(buf)))
	runtime.KeepAlive(&buf)
	if n <= 0 {
		return "unknown boringssl error"
	}
	if int(n) > len(buf)-1 {
		n = int32(len(buf) - 1)
	}
	return string(buf[:n])
}
