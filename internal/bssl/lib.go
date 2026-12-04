package bssl

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

// Return codes mirroring native/chrome_tls.h.
const (
	OK         int32 = 0
	WantRead   int32 = -1
	WantWrite  int32 = -2
	WantVerify int32 = -3
	ErrFatal   int32 = -4
)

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
	connSetSession      func(conn uintptr, data uintptr, length int32) int32
	connSetTrustAnchors func(conn uintptr, data uintptr, length int32) int32
	connHandshake       func(conn uintptr) int32
	connSetVerifyResult func(conn uintptr, ok int32, alertCode uint32)
	connGetPeerCerts    func(conn uintptr, outBuf uintptr, outCap int32) int32
	connBioWrite        func(conn uintptr, wireIn uintptr, length int32) int32
	connBioRead         func(conn uintptr, wireOut uintptr, cap int32) int32
	connBioPending      func(conn uintptr) int32
	connRead            func(conn uintptr, plainOut uintptr, cap int32) int32
	connWrite           func(conn uintptr, plainIn uintptr, length int32) int32
	connShutdown        func(conn uintptr) int32
	connVersion         func(conn uintptr) uint32
	connCipherID        func(conn uintptr) uint32
	connGetALPN         func(conn uintptr, outBuf uintptr, cap int32) int32
	connDidResume       func(conn uintptr) int32
	connTakeSession     func(conn uintptr, outBuf uintptr, cap int32) int32
	connLastError       func(conn uintptr, outBuf uintptr, cap int32) int32
}

var (
	cacheMu sync.Mutex
	libMap  = map[string]*Lib{}
)

// Load opens libchrometls at the given path (or auto-discovers it when path is empty).
func Load(path string) (*Lib, error) {
	candidates, prepareErr := buildCandidates(path)

	cacheMu.Lock()
	defer cacheMu.Unlock()

	for _, c := range candidates {
		if lib, ok := libMap[c]; ok {
			return lib, nil
		}
	}

	var errs []error
	if prepareErr != nil {
		errs = append(errs, prepareErr)
	}
	for _, c := range candidates {
		h, err := openLibrary(c)
		if err != nil {
			errs = append(errs, fmt.Errorf("dlopen %q: %w", c, err))
			continue
		}
		lib := &Lib{handle: h}
		if err := lib.registerSymbols(); err != nil {
			errs = append(errs, fmt.Errorf("dlsym %q: %w", c, err))
			continue
		}
		libMap[c] = lib
		if path == "" {
			libMap[""] = lib
		}
		return lib, nil
	}
	return nil, fmt.Errorf("chrometls: failed to load chrometls library: %w", errors.Join(errs...))
}

func buildCandidates(explicit string) ([]string, error) {
	if explicit != "" {
		return []string{explicit}, nil
	}
	var out []string
	if env := os.Getenv("CHROMETLS_LIB_PATH"); env != "" {
		out = append(out, env)
	}
	names := defaultLibNames()
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, n := range names {
			out = append(out, filepath.Join(dir, n))
		}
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
				out = append(out, filepath.Join(wd, sub, n))
			}
		}
	}
	embedded, err := embeddedLibraryPath()
	if err == nil {
		out = append(out, embedded)
	} else {
		out = append(out, names...)
		return out, fmt.Errorf("prepare embedded chrometls library: %w", err)
	}
	out = append(out, names...)
	return out, nil
}

func (l *Lib) registerSymbols() error {
	register := func(fptr any, name string) error {
		sym, err := purego.Dlsym(l.handle, name)
		if err != nil {
			return err
		}
		purego.RegisterFunc(fptr, sym)
		return nil
	}

	syms := []struct {
		fn   any
		name string
	}{
		{&l.ctxNew, "chrome_tls_ctx_new"},
		{&l.ctxFree, "chrome_tls_ctx_free"},
		{&l.connNew, "chrome_tls_conn_new"},
		{&l.connFree, "chrome_tls_conn_free"},
		{&l.connSetECHConfig, "chrome_tls_conn_set_ech_config"},
		{&l.connSetSession, "chrome_tls_conn_set_session"},
		{&l.connSetTrustAnchors, "chrome_tls_conn_set_trust_anchors"},
		{&l.connHandshake, "chrome_tls_conn_handshake"},
		{&l.connSetVerifyResult, "chrome_tls_conn_set_verify_result"},
		{&l.connGetPeerCerts, "chrome_tls_conn_get_peer_certs"},
		{&l.connBioWrite, "chrome_tls_conn_bio_write"},
		{&l.connBioRead, "chrome_tls_conn_bio_read"},
		{&l.connBioPending, "chrome_tls_conn_bio_pending"},
		{&l.connRead, "chrome_tls_conn_read"},
		{&l.connWrite, "chrome_tls_conn_write"},
		{&l.connShutdown, "chrome_tls_conn_shutdown"},
		{&l.connVersion, "chrome_tls_conn_version"},
		{&l.connCipherID, "chrome_tls_conn_cipher_id"},
		{&l.connGetALPN, "chrome_tls_conn_get_alpn"},
		{&l.connDidResume, "chrome_tls_conn_did_resume"},
		{&l.connTakeSession, "chrome_tls_conn_take_session"},
		{&l.connLastError, "chrome_tls_conn_last_error"},
	}
	for _, s := range syms {
		if err := register(s.fn, s.name); err != nil {
			return err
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
	return l.connHandshake(conn)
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
	r := l.connBioWrite(conn, slicePtr(wireIn), int32(len(wireIn)))
	runtime.KeepAlive(wireIn)
	return r
}

func (l *Lib) ConnBioRead(conn uintptr, wireOut []byte) int32 {
	if len(wireOut) == 0 {
		return 0
	}
	r := l.connBioRead(conn, slicePtr(wireOut), int32(len(wireOut)))
	runtime.KeepAlive(wireOut)
	return r
}

func (l *Lib) ConnBioPending(conn uintptr) int32 {
	return l.connBioPending(conn)
}

func (l *Lib) ConnRead(conn uintptr, plainOut []byte) int32 {
	if len(plainOut) == 0 {
		return 0
	}
	r := l.connRead(conn, slicePtr(plainOut), int32(len(plainOut)))
	runtime.KeepAlive(plainOut)
	return r
}

func (l *Lib) ConnWrite(conn uintptr, plainIn []byte) int32 {
	if len(plainIn) == 0 {
		return 0
	}
	r := l.connWrite(conn, slicePtr(plainIn), int32(len(plainIn)))
	runtime.KeepAlive(plainIn)
	return r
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
	need := l.connTakeSession(conn, 0, 0)
	if need <= 0 {
		return nil
	}
	buf := make([]byte, need)
	got := l.connTakeSession(conn, slicePtr(buf), int32(len(buf)))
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
