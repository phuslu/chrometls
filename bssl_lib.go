package chrometls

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
	bsslOK             int32 = 0
	bsslWantRead       int32 = -1
	bsslWantWrite      int32 = -2
	bsslWantVerify     int32 = -3
	bsslErrFatal       int32 = -4
	bsslErrECHRejected int32 = -5
	bsslUnavailable    int32 = -6
)

const (
	connReadIOConsumedShift = 32
	connReadIOConsumedMask  = 0xfffff
	connReadIODrainFlag     = uint64(1) << 52
	connReadIOSessionFlag   = uint64(1) << 53
	connReadIOPendingFlag   = uint64(1) << 54
	connWriteBIOWireShift   = 32
)

func bsslCombinePackedResult(r1, r2, pointerSize uintptr) uint64 {
	if pointerSize == 4 {
		// 32-bit AAPCS returns a uint64 in r0/r1. purego exposes these as r1/r2.
		return uint64(uint32(r1)) | uint64(uint32(r2))<<32
	}
	return uint64(r1)
}

func bsslPackedSyscallResult(r1, r2 uintptr) uint64 {
	return bsslCombinePackedResult(r1, r2, unsafe.Sizeof(uintptr(0)))
}

// Flags mirroring native/chrome_tls.h.
const (
	bsslFlagNoPostQuantum uint32 = 1 << 0
	bsslFlagNoALPS        uint32 = 1 << 1
	bsslFlagNoECHGrease   uint32 = 1 << 2
	bsslFlagNoPermuteExt  uint32 = 1 << 3
	bsslFlagSkipVerify    uint32 = 1 << 4
	bsslFlagTLS13Only     uint32 = 1 << 5
	bsslFlagUseOldALPS    uint32 = 1 << 6
)

// bsslLib holds the dynamically loaded chrome_tls C ABI function pointers.
type bsslLib struct {
	handle uintptr

	ctxNew  func() uintptr
	ctxFree func(ctx uintptr)

	connNew             func(ctx uintptr, sni *byte, alpn *byte, alpnLen int32, flags uint32) uintptr
	connFree            func(conn uintptr)
	connSetECHConfig    func(conn uintptr, ech *byte, echLen int32) int32
	connGetECHName      func(conn uintptr, outBuf *byte, cap int32) int32
	connGetECHRetry     func(conn uintptr, outBuf *byte, cap int32) int32
	connSetSession      func(conn uintptr, data *byte, length int32) int32
	connSetTrustAnchors func(conn uintptr, data *byte, length int32) int32
	connSetVerifyResult func(conn uintptr, ok int32, alertCode uint32)
	connGetPeerCerts    func(conn uintptr, outBuf *byte, outCap int32) int32
	connShutdown        func(conn uintptr) int32
	connVersion         func(conn uintptr) uint32
	connCipherID        func(conn uintptr) uint32
	connGetALPN         func(conn uintptr, outBuf *byte, cap int32) int32
	connDidResume       func(conn uintptr) int32
	connLastError       func(conn uintptr, outBuf *byte, cap int32) int32

	// Hot single-connection operations use the lower-overhead SyscallN path.
	connHandshakeAddr   uintptr
	connBioWriteAddr    uintptr
	connBioReadAddr     uintptr
	connBioPendingAddr  uintptr
	connReadAddr        uintptr
	connWriteAddr       uintptr
	connReadIOAddr      uintptr
	connWriteBioAddr    uintptr
	connDirectIOAddr    uintptr
	connSealAppAddr     uintptr
	connTakeSessionAddr uintptr
}

var (
	cacheMu sync.Mutex
	libMap  = map[string]*bsslLib{}
	autoLib atomic.Pointer[bsslLib]
)

// bsslCallC dispatches to the lean fixed-arity ABI call where available and falls
// back to purego.SyscallN on platforms without a local trampoline.
// Pointer arguments p2 and p4 are passed as unsafe.Pointer so they escape to
// the heap and cannot be invalidated by goroutine stack growth.
func bsslCallC(fn uintptr, n int, a1 uintptr, p2 unsafe.Pointer, a3 uintptr, p4 unsafe.Pointer, a5 uintptr) (r1, r2, err uintptr) {
	return bsslCallFast(fn, n, a1, p2, a3, p4, a5)
}

// Load opens chrometls at the given path (or auto-discovers it when path is empty).
// Successful auto-discovery is cached for the life of the process.
func bsslLoad(path string) (*bsslLib, error) {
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

	candidates := bsslBuildCandidates(path)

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
		lib, err := bsslLoadLibraryCandidate(c)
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

type bsslLibraryCandidate struct {
	key     string
	prepare func() (bsslPreparedLibrary, error)
}

type bsslPreparedLibrary struct {
	path  string
	close func()
}

func (p *bsslPreparedLibrary) bsslClose() {
	if p.close != nil {
		p.close()
	}
}

func bsslFixedLibraryCandidate(path string) bsslLibraryCandidate {
	return bsslLibraryCandidate{
		key: "path:" + path,
		prepare: func() (bsslPreparedLibrary, error) {
			return bsslPreparedLibrary{path: path}, nil
		},
	}
}

func bsslLoadLibraryCandidate(candidate bsslLibraryCandidate) (*bsslLib, error) {
	prepared, err := candidate.prepare()
	if err != nil {
		return nil, fmt.Errorf("prepare %q: %w", candidate.key, err)
	}
	defer prepared.bsslClose()

	handle, err := bsslOpenLibrary(prepared.path)
	if err != nil {
		return nil, fmt.Errorf("dlopen %q (%s): %w", candidate.key, prepared.path, err)
	}
	lib := &bsslLib{handle: handle}
	if err := lib.bsslRegisterSymbols(); err != nil {
		return nil, fmt.Errorf("dlsym %q (%s): %w", candidate.key, prepared.path, err)
	}
	return lib, nil
}

func bsslBuildCandidates(explicit string) []bsslLibraryCandidate {
	if explicit != "" {
		return []bsslLibraryCandidate{bsslFixedLibraryCandidate(explicit)}
	}
	var out []bsslLibraryCandidate
	if env := os.Getenv("CHROMETLS_LIB_PATH"); env != "" {
		out = append(out, bsslFixedLibraryCandidate(env))
	}
	names := bsslPlatformLibraryNames(runtime.GOOS, runtime.GOARCH)
	if exe, err := os.Executable(); err == nil {
		out = append(out, bsslExecutableLibraryCandidates(exe, runtime.GOOS, runtime.GOARCH)...)
	}
	if wd, err := os.Getwd(); err == nil {
		plat := runtime.GOOS + "_" + runtime.GOARCH
		for _, sub := range []string{
			filepath.Join("native", "zig-out", "lib", plat),
			filepath.Join("native", "zig-out", "lib"),
			filepath.Join("build", plat),
			"build",
			filepath.Join("zig-out", "lib", plat),
			filepath.Join("zig-out", "lib"),
			".",
		} {
			for _, n := range names {
				out = append(out, bsslFixedLibraryCandidate(filepath.Join(wd, sub, n)))
			}
		}
	}
	out = append(out, bsslEmbeddedLibraryCandidates()...)
	for _, n := range names {
		out = append(out, bsslFixedLibraryCandidate(n))
	}
	return out
}

func bsslExecutableLibraryCandidates(exe, goos, goarch string) []bsslLibraryCandidate {
	names := bsslPlatformLibraryNames(goos, goarch)
	dir := filepath.Dir(exe)
	out := make([]bsslLibraryCandidate, 0, len(names))
	for _, name := range names {
		out = append(out, bsslFixedLibraryCandidate(filepath.Join(dir, name)))
	}
	return out
}

func bsslPlatformLibraryNames(goos, goarch string) []string {
	if artifact := bsslPlatformLibraryArtifact(goos, goarch); artifact != "" {
		return []string{artifact}
	}
	return nil
}

func bsslPlatformLibraryArtifact(goos, goarch string) string {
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

func (l *bsslLib) bsslRegisterSymbols() error {
	register := func(fptr any, name string, addr *uintptr) error {
		sym, err := bsslLoadSymbol(l.handle, name)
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
		if sym, err := bsslLoadSymbol(l.handle,
			"chrome_tls_conn_enable_direct_io"); err == nil {
			l.connDirectIOAddr = sym
		}
		if sym, err := bsslLoadSymbol(l.handle,
			"chrome_tls_conn_seal_app_data"); err == nil {
			l.connSealAppAddr = sym
		}
		if sym, err := bsslLoadSymbol(l.handle, "chrome_tls_conn_read_io"); err == nil {
			l.connReadIOAddr = sym
		}
		if sym, err := bsslLoadSymbol(l.handle, "chrome_tls_conn_write_bio"); err == nil {
			l.connWriteBioAddr = sym
		}
	}
	return nil
}

func bsslSliceBytePtr(b []byte) *byte {
	if len(b) == 0 {
		return nil
	}
	return &b[0]
}

func bsslSlicePtr(b []byte) unsafe.Pointer {
	if len(b) == 0 {
		return nil
	}
	return unsafe.Pointer(&b[0])
}

func (l *bsslLib) bsslCtxNew() uintptr       { return l.ctxNew() }
func (l *bsslLib) bsslCtxFree(ctx uintptr)   { l.ctxFree(ctx) }
func (l *bsslLib) bsslConnFree(conn uintptr) { l.connFree(conn) }

func (l *bsslLib) bsslConnNew(ctx uintptr, sni string, alpnWire []byte, flags uint32) uintptr {
	var sniBuf []byte
	if sni != "" {
		sniBuf = make([]byte, len(sni)+1)
		copy(sniBuf, sni)
	}
	h := l.connNew(ctx, bsslSliceBytePtr(sniBuf), bsslSliceBytePtr(alpnWire), int32(len(alpnWire)), flags)
	runtime.KeepAlive(sniBuf)
	runtime.KeepAlive(alpnWire)
	return h
}

func (l *bsslLib) bsslConnSetECHConfig(conn uintptr, ech []byte) int32 {
	r := l.connSetECHConfig(conn, bsslSliceBytePtr(ech), int32(len(ech)))
	runtime.KeepAlive(ech)
	return r
}

func (l *bsslLib) bsslConnGetECHNameOverride(conn uintptr) string {
	need := l.connGetECHName(conn, nil, 0)
	if need <= 0 {
		return ""
	}
	buf := make([]byte, need)
	got := l.connGetECHName(conn, bsslSliceBytePtr(buf), int32(len(buf)))
	runtime.KeepAlive(buf)
	if got <= 0 || got > int32(len(buf)) {
		return ""
	}
	return string(buf[:got])
}

func (l *bsslLib) bsslConnGetECHRetryConfigs(conn uintptr) []byte {
	need := l.connGetECHRetry(conn, nil, 0)
	if need <= 0 {
		return nil
	}
	buf := make([]byte, need)
	got := l.connGetECHRetry(conn, bsslSliceBytePtr(buf), int32(len(buf)))
	runtime.KeepAlive(buf)
	if got <= 0 || got > int32(len(buf)) {
		return nil
	}
	return buf[:got]
}

func (l *bsslLib) bsslConnSetSession(conn uintptr, data []byte) int32 {
	r := l.connSetSession(conn, bsslSliceBytePtr(data), int32(len(data)))
	runtime.KeepAlive(data)
	return r
}

func (l *bsslLib) bsslConnSetTrustAnchors(conn uintptr, data []byte) int32 {
	r := l.connSetTrustAnchors(conn, bsslSliceBytePtr(data), int32(len(data)))
	runtime.KeepAlive(data)
	return r
}

func (l *bsslLib) bsslConnHandshake(conn uintptr) int32 {
	r, _, _ := bsslCallC(l.connHandshakeAddr, 1, conn, nil, 0, nil, 0)
	return int32(uint32(r))
}

func (l *bsslLib) bsslConnSetVerifyResult(conn uintptr, ok bool, alertCode uint8) {
	var v int32
	if ok {
		v = 1
	}
	l.connSetVerifyResult(conn, v, uint32(alertCode))
}

func (l *bsslLib) bsslConnGetPeerCerts(conn uintptr) ([][]byte, error) {
	need := l.connGetPeerCerts(conn, nil, 0)
	if need < 0 {
		return nil, errors.New("chrome_tls_conn_get_peer_certs failed")
	}
	if need == 0 {
		return nil, nil
	}
	buf := make([]byte, need)
	got := l.connGetPeerCerts(conn, bsslSliceBytePtr(buf), int32(len(buf)))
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

func (l *bsslLib) bsslConnBioWrite(conn uintptr, wireIn []byte) int32 {
	if len(wireIn) == 0 {
		return 0
	}
	r, _, _ := bsslCallC(l.connBioWriteAddr, 3, conn, bsslSlicePtr(wireIn), uintptr(len(wireIn)), nil, 0)
	runtime.KeepAlive(wireIn)
	return int32(uint32(r))
}

func (l *bsslLib) bsslConnBioRead(conn uintptr, wireOut []byte) int32 {
	if len(wireOut) == 0 {
		return 0
	}
	r, _, _ := bsslCallC(l.connBioReadAddr, 3, conn, bsslSlicePtr(wireOut), uintptr(len(wireOut)), nil, 0)
	runtime.KeepAlive(wireOut)
	return int32(uint32(r))
}

func (l *bsslLib) bsslConnBioPending(conn uintptr) int32 {
	r, _, _ := bsslCallC(l.connBioPendingAddr, 1, conn, nil, 0, nil, 0)
	return int32(uint32(r))
}

func (l *bsslLib) bsslConnRead(conn uintptr, plainOut []byte) int32 {
	if len(plainOut) == 0 {
		return 0
	}
	r, _, _ := bsslCallC(l.connReadAddr, 3, conn, bsslSlicePtr(plainOut), uintptr(len(plainOut)), nil, 0)
	runtime.KeepAlive(plainOut)
	return int32(uint32(r))
}

func (l *bsslLib) bsslConnReadIO(conn uintptr, wireIn, plainOut []byte) (int32, int32, bool, bool, bool) {
	if len(plainOut) == 0 {
		return 0, 0, false, false, false
	}
	if len(wireIn) > int(connReadIOConsumedMask) {
		wireIn = wireIn[:connReadIOConsumedMask]
	}
	r1, r2, _ := bsslCallC(
		l.connReadIOAddr,
		5,
		conn,
		bsslSlicePtr(wireIn),
		uintptr(len(wireIn)),
		bsslSlicePtr(plainOut),
		uintptr(len(plainOut)),
	)
	runtime.KeepAlive(wireIn)
	runtime.KeepAlive(plainOut)

	packed := bsslPackedSyscallResult(r1, r2)
	consumed := int32((packed >> connReadIOConsumedShift) & connReadIOConsumedMask)
	if int(consumed) > len(wireIn) {
		return bsslErrFatal, 0, false, false, false
	}
	return int32(uint32(packed)), consumed,
		packed&connReadIODrainFlag != 0,
		packed&connReadIOSessionFlag != 0,
		packed&connReadIOPendingFlag != 0
}

func (l *bsslLib) bsslSupportsConnReadIO() bool {
	return l.connReadIOAddr != 0
}

func (l *bsslLib) bsslConnWrite(conn uintptr, plainIn []byte) int32 {
	if len(plainIn) == 0 {
		return 0
	}
	r, _, _ := bsslCallC(l.connWriteAddr, 3, conn, bsslSlicePtr(plainIn), uintptr(len(plainIn)), nil, 0)
	runtime.KeepAlive(plainIn)
	return int32(uint32(r))
}

func (l *bsslLib) bsslConnWriteBio(conn uintptr, plainIn, wireOut []byte) (int32, []byte) {
	if len(plainIn) == 0 || len(wireOut) == 0 {
		return 0, nil
	}
	r1, r2, _ := bsslCallC(
		l.connWriteBioAddr,
		5,
		conn,
		bsslSlicePtr(plainIn),
		uintptr(len(plainIn)),
		bsslSlicePtr(wireOut),
		uintptr(len(wireOut)),
	)
	runtime.KeepAlive(plainIn)
	runtime.KeepAlive(wireOut)

	packed := bsslPackedSyscallResult(r1, r2)
	wireLen := int32(uint32(packed >> connWriteBIOWireShift))
	if wireLen < 0 || int(wireLen) > len(wireOut) {
		return bsslErrFatal, nil
	}
	return int32(uint32(packed)), wireOut[:wireLen]
}

func (l *bsslLib) bsslSupportsConnWriteBio() bool {
	return l.connWriteBioAddr != 0
}

func (l *bsslLib) bsslSupportsDirectIO() bool {
	return l.connDirectIOAddr != 0
}

func (l *bsslLib) bsslEnableDirectIO(conn uintptr) int32 {
	r, _, _ := bsslCallC(l.connDirectIOAddr, 1, conn, nil, 0, nil, 0)
	return int32(uint32(r))
}

func (l *bsslLib) bsslConnSealApp(conn uintptr, plainIn, wireOut []byte) (int32, []byte, bool) {
	if len(plainIn) == 0 || len(wireOut) == 0 || l.connSealAppAddr == 0 {
		return 0, nil, false
	}
	r1, r2, _ := bsslCallC(
		l.connSealAppAddr,
		5,
		conn,
		bsslSlicePtr(plainIn),
		uintptr(len(plainIn)),
		bsslSlicePtr(wireOut),
		uintptr(len(wireOut)),
	)
	runtime.KeepAlive(plainIn)
	runtime.KeepAlive(wireOut)

	packed := bsslPackedSyscallResult(r1, r2)
	status := int32(uint32(packed))
	if status == bsslUnavailable {
		return 0, nil, false
	}
	wireLen := int32(uint32(packed >> connWriteBIOWireShift))
	if wireLen < 0 || int(wireLen) > len(wireOut) {
		return bsslErrFatal, nil, true
	}
	return status, wireOut[:wireLen], true
}

func (l *bsslLib) bsslConnShutdown(conn uintptr) int32 {
	return l.connShutdown(conn)
}

func (l *bsslLib) bsslConnVersion(conn uintptr) uint16 {
	return uint16(l.connVersion(conn))
}

func (l *bsslLib) bsslConnCipherID(conn uintptr) uint16 {
	return uint16(l.connCipherID(conn))
}

func (l *bsslLib) bsslConnGetALPN(conn uintptr) string {
	var buf [256]byte
	n := l.connGetALPN(conn, &buf[0], int32(len(buf)))
	runtime.KeepAlive(&buf)
	if n <= 0 {
		return ""
	}
	if int(n) <= len(buf) {
		return string(buf[:n])
	}
	dyn := make([]byte, n)
	got := l.connGetALPN(conn, bsslSliceBytePtr(dyn), int32(len(dyn)))
	runtime.KeepAlive(dyn)
	if got <= 0 {
		return ""
	}
	return string(dyn[:got])
}

func (l *bsslLib) bsslConnDidResume(conn uintptr) bool {
	return l.connDidResume(conn) != 0
}

func (l *bsslLib) bsslConnTakeSession(conn uintptr) []byte {
	r, _, _ := bsslCallC(l.connTakeSessionAddr, 3, conn, nil, 0, nil, 0)
	need := int32(uint32(r))
	if need <= 0 {
		return nil
	}
	buf := make([]byte, need)
	r, _, _ = bsslCallC(l.connTakeSessionAddr, 3, conn, bsslSlicePtr(buf), uintptr(len(buf)), nil, 0)
	got := int32(uint32(r))
	runtime.KeepAlive(buf)
	if got <= 0 {
		return nil
	}
	return buf[:got]
}

func (l *bsslLib) bsslConnLastError(conn uintptr) string {
	var buf [512]byte
	n := l.connLastError(conn, &buf[0], int32(len(buf)))
	runtime.KeepAlive(&buf)
	if n <= 0 {
		return "unknown boringssl error"
	}
	if int(n) > len(buf)-1 {
		n = int32(len(buf) - 1)
	}
	return string(buf[:n])
}
