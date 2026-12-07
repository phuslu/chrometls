package chrometls

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"
)

// Return codes mirroring libchrometls/chrome_tls.h.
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
		// 32-bit AAPCS returns a uint64 in r0/r1, exposed as r1/r2.
		return uint64(uint32(r1)) | uint64(uint32(r2))<<32
	}
	return uint64(r1)
}

func bsslPackedSyscallResult(r1, r2 uintptr) uint64 {
	return bsslCombinePackedResult(r1, r2, unsafe.Sizeof(uintptr(0)))
}

// Flags mirroring libchrometls/chrome_tls.h.
const (
	bsslFlagNoPostQuantum uint32 = 1 << 0
	bsslFlagNoALPS        uint32 = 1 << 1
	bsslFlagNoECHGrease   uint32 = 1 << 2
	bsslFlagNoPermuteExt  uint32 = 1 << 3
	bsslFlagSkipVerify    uint32 = 1 << 4
	bsslFlagTLS13Only     uint32 = 1 << 5
	bsslFlagUseOldALPS    uint32 = 1 << 6
)

// bsslLib holds the dynamically loaded chrome_tls C ABI function addresses.
type bsslLib struct {
	handle uintptr
	opened bsslOpenedLibrary

	ctxNewAddr  uintptr
	ctxFreeAddr uintptr

	connNewAddr             uintptr
	connFreeAddr            uintptr
	connSetECHConfigAddr    uintptr
	connGetECHNameAddr      uintptr
	connGetECHRetryAddr     uintptr
	connSetSessionAddr      uintptr
	connSetTrustAnchorsAddr uintptr
	connSetVerifyResultAddr uintptr
	connGetPeerCertsAddr    uintptr
	connShutdownAddr        uintptr
	connVersionAddr         uintptr
	connCipherIDAddr        uintptr
	connGetALPNAddr         uintptr
	connDidResumeAddr       uintptr
	connLastErrorAddr       uintptr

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
			"for embedded loading, verify the platform supports the embedded "+
			"image (Linux memfd execution or Windows in-memory PE loading); "+
			"otherwise verify the library path, dependencies, and executable "+
			"directory or CHROMETLS_CACHE_DIR permissions",
		errors.Join(errs...),
	)
}

type bsslLibraryCandidate struct {
	key     string
	prepare func() (bsslPreparedLibrary, error)
}

// bsslPreparedLibrary is the platform-neutral backing resource returned by a
// library candidate's prepare step. Like a memfd_create descriptor, it is
// opened through a common operation and then closed after the loader has
// consumed it. The backing resource may be a disk path, memfd, or memory image.
type bsslPreparedLibrary struct {
	path  string
	open  func() (bsslOpenedLibrary, error)
	close func()
}

func (p *bsslPreparedLibrary) bsslClose() {
	if p.close != nil {
		p.close()
	}
}

type bsslOpenedLibrary struct {
	handle     uintptr
	loadSymbol func(uintptr, string) (uintptr, error)
	keepAlive  any
	close      func()
}

func bsslFixedLibraryCandidate(path string) bsslLibraryCandidate {
	return bsslLibraryCandidate{
		key: "path:" + path,
		prepare: func() (bsslPreparedLibrary, error) {
			return bsslPreparedLibraryPath(path), nil
		},
	}
}

func bsslPreparedLibraryPath(path string) bsslPreparedLibrary {
	return bsslPreparedLibrary{
		path: path,
		open: func() (bsslOpenedLibrary, error) {
			handle, err := bsslOpenLibrary(path)
			if err != nil {
				return bsslOpenedLibrary{}, err
			}
			return bsslOpenedLibrary{
				handle:     handle,
				loadSymbol: bsslLoadSymbol,
				close: func() {
					bsslCloseLibrary(handle)
				},
			}, nil
		},
	}
}

func bsslLoadLibraryCandidate(candidate bsslLibraryCandidate) (*bsslLib, error) {
	prepared, err := candidate.prepare()
	if err != nil {
		return nil, fmt.Errorf("prepare %q: %w", candidate.key, err)
	}
	defer prepared.bsslClose()

	if prepared.open == nil {
		return nil, fmt.Errorf("prepare %q: library resource has no open operation", candidate.key)
	}
	opened, err := prepared.open()
	if err != nil {
		return nil, fmt.Errorf("open %q (%s): %w", candidate.key, prepared.path, err)
	}
	lib := &bsslLib{handle: opened.handle, opened: opened}
	if err := lib.bsslRegisterSymbols(); err != nil {
		if opened.close != nil {
			opened.close()
		}
		return nil, fmt.Errorf("resolve symbols in %q (%s): %w", candidate.key, prepared.path, err)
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
	out = append(out, bsslEmbeddedLibraryCandidates()...)
	names := bsslPlatformLibraryNames(runtime.GOOS, runtime.GOARCH)
	if exe, err := os.Executable(); err == nil {
		out = append(out, bsslExecutableLibraryCandidates(exe, runtime.GOOS, runtime.GOARCH)...)
	}
	if wd, err := os.Getwd(); err == nil {
		plat := runtime.GOOS + "_" + runtime.GOARCH
		for _, sub := range []string{
			filepath.Join("libchrometls", "zig-out", "lib", plat),
			filepath.Join("libchrometls", "zig-out", "lib"),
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
	syms := []struct {
		name string
		addr *uintptr
	}{
		{"chrome_tls_ctx_new", &l.ctxNewAddr},
		{"chrome_tls_ctx_free", &l.ctxFreeAddr},
		{"chrome_tls_conn_new", &l.connNewAddr},
		{"chrome_tls_conn_free", &l.connFreeAddr},
		{"chrome_tls_conn_set_ech_config", &l.connSetECHConfigAddr},
		{"chrome_tls_conn_get_ech_name_override", &l.connGetECHNameAddr},
		{"chrome_tls_conn_get_ech_retry_configs", &l.connGetECHRetryAddr},
		{"chrome_tls_conn_set_session", &l.connSetSessionAddr},
		{"chrome_tls_conn_set_trust_anchors", &l.connSetTrustAnchorsAddr},
		{"chrome_tls_conn_handshake", &l.connHandshakeAddr},
		{"chrome_tls_conn_set_verify_result", &l.connSetVerifyResultAddr},
		{"chrome_tls_conn_get_peer_certs", &l.connGetPeerCertsAddr},
		{"chrome_tls_conn_bio_write", &l.connBioWriteAddr},
		{"chrome_tls_conn_bio_read", &l.connBioReadAddr},
		{"chrome_tls_conn_bio_pending", &l.connBioPendingAddr},
		{"chrome_tls_conn_read", &l.connReadAddr},
		{"chrome_tls_conn_write", &l.connWriteAddr},
		{"chrome_tls_conn_shutdown", &l.connShutdownAddr},
		{"chrome_tls_conn_version", &l.connVersionAddr},
		{"chrome_tls_conn_cipher_id", &l.connCipherIDAddr},
		{"chrome_tls_conn_get_alpn", &l.connGetALPNAddr},
		{"chrome_tls_conn_did_resume", &l.connDidResumeAddr},
		{"chrome_tls_conn_take_session", &l.connTakeSessionAddr},
		{"chrome_tls_conn_last_error", &l.connLastErrorAddr},
	}
	for _, s := range syms {
		sym, err := l.opened.loadSymbol(l.handle, s.name)
		if err != nil {
			return err
		}
		*s.addr = sym
	}
	// The combined I/O functions return uint64_t. On 32-bit platforms the
	// result spans two registers, while the direct SyscallN call below only
	// consumes the first, so leave these addresses unset and use the separate
	// I/O calls there.
	if unsafe.Sizeof(uintptr(0)) == 8 {
		if sym, err := l.opened.loadSymbol(l.handle,
			"chrome_tls_conn_enable_direct_io"); err == nil {
			l.connDirectIOAddr = sym
		}
		if sym, err := l.opened.loadSymbol(l.handle,
			"chrome_tls_conn_seal_app_data"); err == nil {
			l.connSealAppAddr = sym
		}
		if sym, err := l.opened.loadSymbol(l.handle, "chrome_tls_conn_read_io"); err == nil {
			l.connReadIOAddr = sym
		}
		if sym, err := l.opened.loadSymbol(l.handle, "chrome_tls_conn_write_bio"); err == nil {
			l.connWriteBioAddr = sym
		}
	}
	return nil
}

func bsslSlicePtr(b []byte) unsafe.Pointer {
	if len(b) == 0 {
		return nil
	}
	return unsafe.Pointer(&b[0])
}

func (l *bsslLib) bsslCtxNew() uintptr {
	r, _ := bsslCallC(l.ctxNewAddr, 0, 0, nil, 0, nil, 0)
	return r
}

func (l *bsslLib) bsslCtxFree(ctx uintptr) {
	_, _ = bsslCallC(l.ctxFreeAddr, 1, ctx, nil, 0, nil, 0)
}

func (l *bsslLib) bsslConnFree(conn uintptr) {
	_, _ = bsslCallC(l.connFreeAddr, 1, conn, nil, 0, nil, 0)
}

func (l *bsslLib) bsslConnNew(ctx uintptr, sni string, alpnWire []byte, flags uint32) uintptr {
	var sniBuf []byte
	if sni != "" {
		sniBuf = make([]byte, len(sni)+1)
		copy(sniBuf, sni)
	}
	h, _ := bsslCall5Ptr23(
		l.connNewAddr,
		ctx,
		bsslSlicePtr(sniBuf),
		bsslSlicePtr(alpnWire),
		uintptr(len(alpnWire)),
		uintptr(flags),
	)
	runtime.KeepAlive(sniBuf)
	runtime.KeepAlive(alpnWire)
	return h
}

func (l *bsslLib) bsslConnSetECHConfig(conn uintptr, ech []byte) int32 {
	r, _ := bsslCallC(l.connSetECHConfigAddr, 3, conn, bsslSlicePtr(ech), uintptr(len(ech)), nil, 0)
	runtime.KeepAlive(ech)
	return int32(uint32(r))
}

func (l *bsslLib) bsslConnGetECHNameOverride(conn uintptr) string {
	r, _ := bsslCallC(l.connGetECHNameAddr, 3, conn, nil, 0, nil, 0)
	need := int32(uint32(r))
	if need <= 0 {
		return ""
	}
	buf := make([]byte, need)
	r, _ = bsslCallC(l.connGetECHNameAddr, 3, conn, bsslSlicePtr(buf), uintptr(len(buf)), nil, 0)
	runtime.KeepAlive(buf)
	got := int32(uint32(r))
	if got <= 0 || got > int32(len(buf)) {
		return ""
	}
	return string(buf[:got])
}

func (l *bsslLib) bsslConnGetECHRetryConfigs(conn uintptr) []byte {
	r, _ := bsslCallC(l.connGetECHRetryAddr, 3, conn, nil, 0, nil, 0)
	need := int32(uint32(r))
	if need <= 0 {
		return nil
	}
	buf := make([]byte, need)
	r, _ = bsslCallC(l.connGetECHRetryAddr, 3, conn, bsslSlicePtr(buf), uintptr(len(buf)), nil, 0)
	runtime.KeepAlive(buf)
	got := int32(uint32(r))
	if got <= 0 || got > int32(len(buf)) {
		return nil
	}
	return buf[:got]
}

func (l *bsslLib) bsslConnSetSession(conn uintptr, data []byte) int32 {
	r, _ := bsslCallC(l.connSetSessionAddr, 3, conn, bsslSlicePtr(data), uintptr(len(data)), nil, 0)
	runtime.KeepAlive(data)
	return int32(uint32(r))
}

func (l *bsslLib) bsslConnSetTrustAnchors(conn uintptr, data []byte) int32 {
	r, _ := bsslCallC(l.connSetTrustAnchorsAddr, 3, conn, bsslSlicePtr(data), uintptr(len(data)), nil, 0)
	runtime.KeepAlive(data)
	return int32(uint32(r))
}

func (l *bsslLib) bsslConnHandshake(conn uintptr) int32 {
	r, _ := bsslCallC(l.connHandshakeAddr, 1, conn, nil, 0, nil, 0)
	return int32(uint32(r))
}

func (l *bsslLib) bsslConnSetVerifyResult(conn uintptr, ok bool, alertCode uint8) {
	var v uintptr
	if ok {
		v = 1
	}
	_, _ = bsslCall3Int(l.connSetVerifyResultAddr, conn, v, uintptr(alertCode))
}

func (l *bsslLib) bsslConnGetPeerCerts(conn uintptr) ([][]byte, error) {
	r, _ := bsslCallC(l.connGetPeerCertsAddr, 3, conn, nil, 0, nil, 0)
	need := int32(uint32(r))
	if need < 0 {
		return nil, errors.New("chrome_tls_conn_get_peer_certs failed")
	}
	if need == 0 {
		return nil, nil
	}
	buf := make([]byte, need)
	r, _ = bsslCallC(l.connGetPeerCertsAddr, 3, conn, bsslSlicePtr(buf), uintptr(len(buf)), nil, 0)
	runtime.KeepAlive(buf)
	got := int32(uint32(r))
	if got < 0 || got > int32(len(buf)) {
		return nil, errors.New("chrome_tls_conn_get_peer_certs truncated")
	}

	var certs [][]byte
	for off := 0; off < int(got); {
		if off+4 > int(got) {
			return nil, errors.New("malformed peer cert buffer")
		}
		n := int(binary.LittleEndian.Uint32(buf[off:]))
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
	r, _ := bsslCallC(l.connBioWriteAddr, 3, conn, bsslSlicePtr(wireIn), uintptr(len(wireIn)), nil, 0)
	runtime.KeepAlive(wireIn)
	return int32(uint32(r))
}

func (l *bsslLib) bsslConnBioRead(conn uintptr, wireOut []byte) int32 {
	if len(wireOut) == 0 {
		return 0
	}
	r, _ := bsslCallC(l.connBioReadAddr, 3, conn, bsslSlicePtr(wireOut), uintptr(len(wireOut)), nil, 0)
	runtime.KeepAlive(wireOut)
	return int32(uint32(r))
}

func (l *bsslLib) bsslConnBioPending(conn uintptr) int32 {
	r, _ := bsslCallC(l.connBioPendingAddr, 1, conn, nil, 0, nil, 0)
	return int32(uint32(r))
}

func (l *bsslLib) bsslConnRead(conn uintptr, plainOut []byte) int32 {
	if len(plainOut) == 0 {
		return 0
	}
	r, _ := bsslCallC(l.connReadAddr, 3, conn, bsslSlicePtr(plainOut), uintptr(len(plainOut)), nil, 0)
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
	r1, r2 := bsslCallC(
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
	r, _ := bsslCallC(l.connWriteAddr, 3, conn, bsslSlicePtr(plainIn), uintptr(len(plainIn)), nil, 0)
	runtime.KeepAlive(plainIn)
	return int32(uint32(r))
}

func (l *bsslLib) bsslConnWriteBio(conn uintptr, plainIn, wireOut []byte) (int32, []byte) {
	if len(plainIn) == 0 || len(wireOut) == 0 {
		return 0, nil
	}
	r1, r2 := bsslCallC(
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
	r, _ := bsslCallC(l.connDirectIOAddr, 1, conn, nil, 0, nil, 0)
	return int32(uint32(r))
}

func (l *bsslLib) bsslConnSealApp(conn uintptr, plainIn, wireOut []byte) (int32, []byte, bool) {
	if len(plainIn) == 0 || len(wireOut) == 0 || l.connSealAppAddr == 0 {
		return 0, nil, false
	}
	r1, r2 := bsslCallC(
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
	r, _ := bsslCallC(l.connShutdownAddr, 1, conn, nil, 0, nil, 0)
	return int32(uint32(r))
}

func (l *bsslLib) bsslConnVersion(conn uintptr) uint16 {
	r, _ := bsslCallC(l.connVersionAddr, 1, conn, nil, 0, nil, 0)
	return uint16(uint32(r))
}

func (l *bsslLib) bsslConnCipherID(conn uintptr) uint16 {
	r, _ := bsslCallC(l.connCipherIDAddr, 1, conn, nil, 0, nil, 0)
	return uint16(uint32(r))
}

func (l *bsslLib) bsslConnGetALPN(conn uintptr) string {
	var buf [256]byte
	r, _ := bsslCallC(l.connGetALPNAddr, 3, conn, unsafe.Pointer(&buf[0]), uintptr(len(buf)), nil, 0)
	runtime.KeepAlive(&buf)
	n := int32(uint32(r))
	if n <= 0 {
		return ""
	}
	if int(n) <= len(buf) {
		return string(buf[:n])
	}
	dyn := make([]byte, n)
	r, _ = bsslCallC(l.connGetALPNAddr, 3, conn, bsslSlicePtr(dyn), uintptr(len(dyn)), nil, 0)
	runtime.KeepAlive(dyn)
	got := int32(uint32(r))
	if got <= 0 || got > int32(len(dyn)) {
		return ""
	}
	return string(dyn[:got])
}

func (l *bsslLib) bsslConnDidResume(conn uintptr) bool {
	r, _ := bsslCallC(l.connDidResumeAddr, 1, conn, nil, 0, nil, 0)
	return int32(uint32(r)) != 0
}

func (l *bsslLib) bsslConnTakeSession(conn uintptr) []byte {
	r, _ := bsslCallC(l.connTakeSessionAddr, 3, conn, nil, 0, nil, 0)
	need := int32(uint32(r))
	if need <= 0 {
		return nil
	}
	buf := make([]byte, need)
	r, _ = bsslCallC(l.connTakeSessionAddr, 3, conn, bsslSlicePtr(buf), uintptr(len(buf)), nil, 0)
	got := int32(uint32(r))
	runtime.KeepAlive(buf)
	if got <= 0 || got > int32(len(buf)) {
		return nil
	}
	return buf[:got]
}

func (l *bsslLib) bsslConnLastError(conn uintptr) string {
	var buf [512]byte
	r, _ := bsslCallC(l.connLastErrorAddr, 3, conn, unsafe.Pointer(&buf[0]), uintptr(len(buf)), nil, 0)
	runtime.KeepAlive(&buf)
	n := int32(uint32(r))
	if n <= 0 {
		return "unknown boringssl error"
	}
	n = min(n, int32(len(buf)-1))
	return string(buf[:n])
}
