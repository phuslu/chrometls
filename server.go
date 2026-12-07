package chrometls

import (
	"container/list"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"unsafe"
)

const defaultServerCredCacheSize = 256

var (
	sharedAcceptors sync.Map
	sha256Pool      = sync.Pool{
		New: func() any { return sha256.New() },
	}
)

// ServerConfig configures BoringSSL-backed TLS server connections.
// Once passed to Server, NewListener, Listen, or returned from
// GetConfigForClient, a ServerConfig must not be mutated.
type ServerConfig struct {
	// Certificates contains one or more certificate chains to present to clients.
	// Multiple certificates (for example, ECDSA and RSA) are supported; BoringSSL
	// selects the best match for each client.
	Certificates []tls.Certificate

	// GetCertificate returns a certificate based on the given ClientHelloInfo.
	// It is called if GetConfigForClient is nil or returns a nil config.
	// If GetCertificate is nil or returns (nil, nil), Certificates is used.
	// The provided *ClientHelloInfo and its slices are never reused or mutated
	// by chrometls and may be safely retained beyond the callback.
	GetCertificate func(*ClientHelloInfo) (*tls.Certificate, error)

	// GetConfigForClient, if non-nil, is called after a ClientHello is received
	// from a client. Returning a non-nil *ServerConfig overrides the base
	// configuration for that connection.
	// The provided *ClientHelloInfo and its slices are never reused or mutated
	// by chrometls and may be safely retained beyond the callback.
	GetConfigForClient func(*ClientHelloInfo) (*ServerConfig, error)

	// NextProtos is a list of supported application-level protocols, in order of
	// server preference (for example, []string{"h2", "http/1.1"}).
	NextProtos []string

	// MinVersion contains the minimum TLS version that is acceptable.
	// If zero, TLS 1.2 is used.
	MinVersion uint16

	// MaxVersion contains the maximum TLS version that is acceptable.
	// If zero, TLS 1.3 is used.
	MaxVersion uint16

	// PreferServerCipherSuites controls whether the server selects its most
	// preferred TLS 1.2 cipher suite rather than the client's.
	PreferServerCipherSuites bool

	// PreferChaCha20 prioritizes ChaCha20-Poly1305 for both TLS 1.3 and TLS 1.2
	// whenever the client supports it.
	PreferChaCha20 bool

	// NoPostQuantum disables the X25519MLKEM768 hybrid post-quantum key exchange
	// group on the server.
	NoPostQuantum bool

	// SessionTicketsDisabled disables stateless TLS session ticket resumption.
	SessionTicketsDisabled bool

	// LibraryPath explicitly specifies the path to the chrometls shared library.
	// If empty, auto-discovery is used.
	LibraryPath string

	// fastCache caches the compiled BoringSSL credentials, encoded ALPN, and
	// packed option words when the same *ServerConfig is reused across
	// connections (lock-free L1 hot path).
	fastCache atomic.Pointer[compiledServerConfig]
}

// Clone returns a shallow copy of ServerConfig without sharing internal caches.
func (c *ServerConfig) Clone() *ServerConfig {
	if c == nil {
		return &ServerConfig{}
	}
	return &ServerConfig{
		Certificates:             slices.Clone(c.Certificates),
		GetCertificate:           c.GetCertificate,
		GetConfigForClient:       c.GetConfigForClient,
		NextProtos:               slices.Clone(c.NextProtos),
		MinVersion:               c.MinVersion,
		MaxVersion:               c.MaxVersion,
		PreferServerCipherSuites: c.PreferServerCipherSuites,
		PreferChaCha20:           c.PreferChaCha20,
		NoPostQuantum:            c.NoPostQuantum,
		SessionTicketsDisabled:   c.SessionTicketsDisabled,
		LibraryPath:              c.LibraryPath,
	}
}

func (c *ServerConfig) packedOptions() uint64 {
	var opts uint64
	opts |= uint64(c.MinVersion)
	opts |= uint64(c.MaxVersion) << 16
	if c.PreferServerCipherSuites {
		opts |= bsslServerOptPreferServerCiphers
	}
	if c.PreferChaCha20 {
		opts |= bsslServerOptPreferChaCha20
	}
	if c.NoPostQuantum {
		opts |= bsslServerOptNoPostQuantum
	}
	if c.SessionTicketsDisabled {
		opts |= bsslServerOptDisableTickets
	}
	return opts
}

const (
	privKeyKindNone uint8 = iota
	privKeyKindECDSA
	privKeyKindRSA
	privKeyKindEd25519
	privKeyKindECDH
)

type fastCredKey struct {
	leafPtr  *byte
	leafLen  int
	interPtr *byte
	interLen int
	chainLen int
	ocspPtr  *byte
	ocspLen  int
	keyKind  uint8
	keyLen   int
	keyPtr   unsafe.Pointer
}

func makeFastCredKey(cert *tls.Certificate) (fastCredKey, bool) {
	if cert == nil || len(cert.Certificate) == 0 || len(cert.Certificate) > 2 ||
		len(cert.SignedCertificateTimestamps) != 0 || cert.PrivateKey == nil {
		return fastCredKey{}, false
	}
	leaf := cert.Certificate[0]
	if len(leaf) == 0 {
		return fastCredKey{}, false
	}
	var keyKind uint8
	var keyLen int
	var keyPtr unsafe.Pointer
	switch k := cert.PrivateKey.(type) {
	case *ecdsa.PrivateKey:
		if k == nil {
			return fastCredKey{}, false
		}
		keyKind = privKeyKindECDSA
		keyPtr = unsafe.Pointer(k)
	case *rsa.PrivateKey:
		if k == nil {
			return fastCredKey{}, false
		}
		keyKind = privKeyKindRSA
		keyPtr = unsafe.Pointer(k)
	case ed25519.PrivateKey:
		if len(k) == 0 {
			return fastCredKey{}, false
		}
		keyKind = privKeyKindEd25519
		keyLen = len(k)
		keyPtr = unsafe.Pointer(unsafe.SliceData(k))
	case *ecdh.PrivateKey:
		if k == nil {
			return fastCredKey{}, false
		}
		keyKind = privKeyKindECDH
		keyPtr = unsafe.Pointer(k)
	default:
		return fastCredKey{}, false
	}

	fk := fastCredKey{
		leafPtr:  unsafe.SliceData(leaf),
		leafLen:  len(leaf),
		chainLen: len(cert.Certificate),
		ocspPtr:  unsafe.SliceData(cert.OCSPStaple),
		ocspLen:  len(cert.OCSPStaple),
		keyKind:  keyKind,
		keyLen:   keyLen,
		keyPtr:   keyPtr,
	}
	if len(cert.Certificate) == 2 {
		inter := cert.Certificate[1]
		if len(inter) == 0 {
			return fastCredKey{}, false
		}
		fk.interPtr = unsafe.SliceData(inter)
		fk.interLen = len(inter)
	}
	return fk, true
}

// compiledCred owns a reference-counted BoringSSL SSL_CREDENTIAL handle.
type compiledCred struct {
	lib     *bsslLib
	handle  uintptr
	cleanup runtime.Cleanup
}

type credCacheEntry struct {
	key     [32]byte
	fastKey fastCredKey
	hasFast bool
	cred    *compiledCred
}

// serverCredCache is a two-tier cache of compiled BoringSSL credentials:
//   - L1: lock-free atomic snapshot map keyed by fast pointer/length identity
//     (zero locks, zero hashing, zero allocations on steady-state lookups).
//   - L2: bounded LRU cache keyed by SHA-256 of cert chain + OCSP + SCT + private key.
type serverCredCache struct {
	fast     atomic.Pointer[map[fastCredKey]*compiledCred]
	mu       sync.Mutex
	capacity int
	items    map[[32]byte]*list.Element
	order    *list.List
}

func newServerCredCache(capacity int) *serverCredCache {
	if capacity <= 0 {
		capacity = defaultServerCredCacheSize
	}
	return &serverCredCache{
		capacity: capacity,
		items:    make(map[[32]byte]*list.Element, capacity),
		order:    list.New(),
	}
}

func (c *serverCredCache) rebuildFastLocked() {
	m := make(map[fastCredKey]*compiledCred, c.order.Len())
	for elem := c.order.Front(); elem != nil; elem = elem.Next() {
		ent := elem.Value.(*credCacheEntry)
		if ent.hasFast {
			m[ent.fastKey] = ent.cred
		}
	}
	c.fast.Store(&m)
}

func (c *serverCredCache) getOrCompile(lib *bsslLib, cert *tls.Certificate) (*compiledCred, error) {
	if cert == nil || len(cert.Certificate) == 0 {
		return nil, errors.New("chrometls: empty server certificate chain")
	}
	if cert.PrivateKey == nil {
		return nil, errors.New("chrometls: server certificate has nil PrivateKey")
	}

	fk, hasFast := makeFastCredKey(cert)
	if hasFast {
		if fm := c.fast.Load(); fm != nil {
			if cred := (*fm)[fk]; cred != nil {
				return cred, nil
			}
		}
	}

	key, cacheable := certDigestKey(cert)
	if !cacheable {
		return compileCertificate(lib, cert)
	}

	c.mu.Lock()
	if elem, ok := c.items[key]; ok {
		c.order.MoveToFront(elem)
		ent := elem.Value.(*credCacheEntry)
		if hasFast && (!ent.hasFast || ent.fastKey != fk) {
			ent.fastKey = fk
			ent.hasFast = true
			c.rebuildFastLocked()
		}
		cred := ent.cred
		c.mu.Unlock()
		return cred, nil
	}
	c.mu.Unlock()

	cred, err := compileCertificate(lib, cert)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.items[key]; ok {
		c.order.MoveToFront(elem)
		ent := elem.Value.(*credCacheEntry)
		if hasFast && (!ent.hasFast || ent.fastKey != fk) {
			ent.fastKey = fk
			ent.hasFast = true
			c.rebuildFastLocked()
		}
		return ent.cred, nil
	}
	if c.order.Len() >= c.capacity {
		if oldest := c.order.Back(); oldest != nil {
			c.order.Remove(oldest)
			delete(c.items, oldest.Value.(*credCacheEntry).key)
		}
	}
	elem := c.order.PushFront(&credCacheEntry{
		key:     key,
		fastKey: fk,
		hasFast: hasFast,
		cred:    cred,
	})
	c.items[key] = elem
	c.rebuildFastLocked()
	return cred, nil
}

func certDigestKey(cert *tls.Certificate) ([32]byte, bool) {
	h := sha256Pool.Get().(hash.Hash)
	h.Reset()
	defer sha256Pool.Put(h)

	var lenBuf [8]byte
	binary.LittleEndian.PutUint32(lenBuf[:4], uint32(len(cert.Certificate)))
	_, _ = h.Write(lenBuf[:4])
	for _, der := range cert.Certificate {
		binary.LittleEndian.PutUint32(lenBuf[:4], uint32(len(der)))
		_, _ = h.Write(lenBuf[:4])
		_, _ = h.Write(der)
	}
	binary.LittleEndian.PutUint32(lenBuf[:4], uint32(len(cert.OCSPStaple)))
	_, _ = h.Write(lenBuf[:4])
	_, _ = h.Write(cert.OCSPStaple)
	binary.LittleEndian.PutUint32(lenBuf[:4], uint32(len(cert.SignedCertificateTimestamps)))
	_, _ = h.Write(lenBuf[:4])
	for _, sct := range cert.SignedCertificateTimestamps {
		binary.LittleEndian.PutUint32(lenBuf[:4], uint32(len(sct)))
		_, _ = h.Write(lenBuf[:4])
		_, _ = h.Write(sct)
	}
	if !writePrivateKeyDigest(h, cert.PrivateKey, &lenBuf) {
		return [32]byte{}, false
	}
	var sum [32]byte
	h.Sum(sum[:0])
	return sum, true
}

func writePrivateKeyDigest(h hash.Hash, key any, scratch *[8]byte) bool {
	writeBytes := func(tag byte, b []byte) {
		scratch[0] = tag
		binary.LittleEndian.PutUint32(scratch[1:5], uint32(len(b)))
		_, _ = h.Write(scratch[:5])
		_, _ = h.Write(b)
	}
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if k == nil || k.Curve == nil || k.D == nil {
			return false
		}
		writeBytes(privKeyKindECDSA, []byte(k.Curve.Params().Name))
		writeBytes(0, k.D.Bytes())
		if k.X != nil {
			writeBytes(0, k.X.Bytes())
		}
		if k.Y != nil {
			writeBytes(0, k.Y.Bytes())
		}
		return true
	case *rsa.PrivateKey:
		if k == nil || k.N == nil || k.D == nil {
			return false
		}
		scratch[0] = privKeyKindRSA
		binary.LittleEndian.PutUint64(scratch[:8], uint64(k.E))
		_, _ = h.Write([]byte{privKeyKindRSA})
		_, _ = h.Write(scratch[:8])
		writeBytes(0, k.N.Bytes())
		writeBytes(0, k.D.Bytes())
		return true
	case ed25519.PrivateKey:
		if len(k) == 0 {
			return false
		}
		writeBytes(privKeyKindEd25519, k)
		return true
	case *ecdh.PrivateKey:
		if k == nil {
			return false
		}
		writeBytes(privKeyKindECDH, k.Bytes())
		return true
	default:
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return false
		}
		writeBytes(0xff, der)
		return true
	}
}

func compileCertificate(lib *bsslLib, cert *tls.Certificate) (*compiledCred, error) {
	if cert == nil || len(cert.Certificate) == 0 {
		return nil, errors.New("chrometls: empty server certificate chain")
	}
	if cert.PrivateKey == nil {
		return nil, errors.New("chrometls: server certificate has nil PrivateKey")
	}

	totalChain := 0
	for _, der := range cert.Certificate {
		if len(der) == 0 {
			return nil, errors.New("chrometls: empty DER entry in server certificate chain")
		}
		totalChain += 4 + len(der)
	}
	chainBuf := make([]byte, totalChain)
	off := 0
	for _, der := range cert.Certificate {
		binary.LittleEndian.PutUint32(chainBuf[off:off+4], uint32(len(der)))
		off += 4
		copy(chainBuf[off:], der)
		off += len(der)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("chrometls: marshal server private key: %w", err)
	}

	handle := lib.bsslCredNew(chainBuf, keyDER)
	if handle == 0 {
		return nil, errors.New("chrometls: failed to create BoringSSL server credential (certificate/key mismatch or unsupported key)")
	}

	if len(cert.OCSPStaple) > 0 || len(cert.SignedCertificateTimestamps) > 0 {
		var sctList []byte
		if len(cert.SignedCertificateTimestamps) > 0 {
			sctList, err = encodeSCTList(cert.SignedCertificateTimestamps)
			if err != nil {
				lib.bsslCredFree(handle)
				return nil, err
			}
		}
		if lib.bsslCredSetExtensions(handle, cert.OCSPStaple, sctList) != bsslOK {
			lib.bsslCredFree(handle)
			return nil, errors.New("chrometls: failed to set OCSP/SCT extensions on server credential")
		}
	}

	cc := &compiledCred{
		lib:    lib,
		handle: handle,
	}
	cc.cleanup = runtime.AddCleanup(cc, cleanupBSSLCred, bsslCredCleanupArg{lib: lib, handle: handle})
	return cc, nil
}

type bsslCredCleanupArg struct {
	lib    *bsslLib
	handle uintptr
}

func cleanupBSSLCred(arg bsslCredCleanupArg) {
	arg.lib.bsslCredFree(arg.handle)
}

// encodeSCTList encodes individual serialized SCTs into a TLS
// SignedCertificateTimestampList (RFC 6962 §3.3).
func encodeSCTList(scts [][]byte) ([]byte, error) {
	total := 0
	for _, sct := range scts {
		if len(sct) == 0 || len(sct) > 0xffff {
			return nil, errors.New("chrometls: invalid SCT length")
		}
		total += 2 + len(sct)
	}
	if total == 0 || total > 0xffff {
		return nil, errors.New("chrometls: invalid SCT list length")
	}
	out := make([]byte, 2+total)
	binary.BigEndian.PutUint16(out[0:2], uint16(total))
	off := 2
	for _, sct := range scts {
		binary.BigEndian.PutUint16(out[off:off+2], uint16(len(sct)))
		off += 2
		copy(out[off:], sct)
		off += len(sct)
	}
	return out, nil
}

type compiledServerConfig struct {
	lib        *bsslLib
	creds      []*compiledCred
	fastKeys   []fastCredKey
	allFast    bool
	nextProtos []string
	alpnWire   []byte
	opts       uint64
	params     []uint64

	credsInline  [2]*compiledCred
	keysInline   [2]fastCredKey
	protosInline [2]string
	paramsInline [3]uint64
}

func (c *compiledServerConfig) matches(lib *bsslLib, cfg *ServerConfig) bool {
	if c == nil || c.lib != lib || !c.allFast {
		return false
	}
	if c.opts != cfg.packedOptions() {
		return false
	}
	if len(cfg.Certificates) != len(c.fastKeys) {
		return false
	}
	for i := range cfg.Certificates {
		fk, ok := makeFastCredKey(&cfg.Certificates[i])
		if !ok || fk != c.fastKeys[i] {
			return false
		}
	}
	return slices.Equal(c.nextProtos, cfg.NextProtos)
}

func validateServerVersionRange(cfg *ServerConfig) error {
	minVer := cfg.MinVersion
	if minVer == 0 {
		minVer = tls.VersionTLS12
	}
	maxVer := cfg.MaxVersion
	if maxVer == 0 {
		maxVer = tls.VersionTLS13
	}
	if minVer > maxVer {
		return fmt.Errorf("chrometls: invalid server protocol version range (min %#x > max %#x)", minVer, maxVer)
	}
	return nil
}

func compileServerConfig(state *serverState, cfg *ServerConfig) (*compiledServerConfig, error) {
	if cached := cfg.fastCache.Load(); cached.matches(state.lib, cfg) {
		return cached, nil
	}
	if err := validateServerVersionRange(cfg); err != nil {
		return nil, err
	}

	var alpnWire []byte
	if len(cfg.NextProtos) > 0 {
		var err error
		alpnWire, err = encodeALPN(cfg.NextProtos)
		if err != nil {
			return nil, err
		}
	}

	compiled := &compiledServerConfig{
		lib:      state.lib,
		alpnWire: alpnWire,
		opts:     cfg.packedOptions(),
		allFast:  true,
	}

	nCerts := len(cfg.Certificates)
	if nCerts <= len(compiled.credsInline) {
		compiled.creds = compiled.credsInline[:nCerts]
		compiled.fastKeys = compiled.keysInline[:nCerts]
		compiled.params = compiled.paramsInline[:1+nCerts]
	} else {
		compiled.creds = make([]*compiledCred, nCerts)
		compiled.fastKeys = make([]fastCredKey, nCerts)
		compiled.params = make([]uint64, 1+nCerts)
	}
	compiled.params[0] = compiled.opts

	if len(cfg.NextProtos) <= len(compiled.protosInline) {
		compiled.nextProtos = compiled.protosInline[:len(cfg.NextProtos)]
		copy(compiled.nextProtos, cfg.NextProtos)
	} else {
		compiled.nextProtos = slices.Clone(cfg.NextProtos)
	}

	for i := range cfg.Certificates {
		cert := &cfg.Certificates[i]
		cc, err := state.creds.getOrCompile(state.lib, cert)
		if err != nil {
			return nil, err
		}
		compiled.creds[i] = cc
		if fk, ok := makeFastCredKey(cert); ok {
			compiled.fastKeys[i] = fk
		} else {
			compiled.allFast = false
		}
		compiled.params[1+i] = uint64(cc.handle)
	}

	if compiled.allFast {
		cfg.fastCache.Store(compiled)
	}
	return compiled, nil
}

type serverState struct {
	mu        sync.RWMutex
	lib       *bsslLib
	ctxHandle uintptr
	creds     *serverCredCache
}

func (s *serverState) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctxHandle != 0 && s.lib != nil {
		s.lib.bsslCtxFree(s.ctxHandle)
		s.ctxHandle = 0
	}
}

// Acceptor holds a shared BoringSSL server SSL_CTX (including session ticket
// keys and a compiled credential cache) for accepting TLS server connections.
// Its lifecycle mirrors Dialer. The zero value is ready to use once Config is
// populated (or passed per call to Server).
type Acceptor struct {
	// Config is the default ServerConfig used by NewListener, Listen, and Server
	// when a per-call config is nil.
	Config *ServerConfig

	fastState atomic.Pointer[serverState]
	closed    atomic.Bool

	mu      sync.Mutex
	state   *serverState
	cleanup runtime.Cleanup
}

func sharedAcceptorFor(cfg *ServerConfig) *Acceptor {
	libPath := ""
	if cfg != nil {
		libPath = cfg.LibraryPath
	}
	a, _ := sharedAcceptors.LoadOrStore(libPath, &Acceptor{
		Config: &ServerConfig{LibraryPath: libPath},
	})
	return a.(*Acceptor)
}

// Init eagerly loads the native BoringSSL library and initializes the
// Acceptor's shared server SSL_CTX.
func (a *Acceptor) Init() error {
	_, err := a.ensureInit("")
	return err
}

func (a *Acceptor) ensureInit(libPathOverride string) (*serverState, error) {
	if a.closed.Load() {
		return nil, errors.New("chrometls: acceptor closed")
	}
	if state := a.fastState.Load(); state != nil {
		return state, nil
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed.Load() {
		return nil, errors.New("chrometls: acceptor closed")
	}
	if a.state != nil {
		return a.state, nil
	}
	libPath := libPathOverride
	if libPath == "" && a.Config != nil {
		libPath = a.Config.LibraryPath
	}
	lib, err := bsslLoad(libPath)
	if err != nil {
		return nil, err
	}
	if !lib.bsslSupportsServer() {
		return nil, errors.New("chrometls: loaded library does not support TLS server mode")
	}
	ctx := lib.bsslServerCtxNew()
	if ctx == 0 {
		return nil, errors.New("chrometls: chrome_tls_server_ctx_new failed")
	}
	a.state = &serverState{
		lib:       lib,
		ctxHandle: ctx,
		creds:     newServerCredCache(defaultServerCredCacheSize),
	}
	a.fastState.Store(a.state)
	a.cleanup = runtime.AddCleanup(a, (*serverState).close, a.state)
	return a.state, nil
}

// Close releases the shared native server SSL_CTX and prevents further use of
// the Acceptor. Existing *Conn instances remain valid because BoringSSL
// reference-counts SSL_CTX.
func (a *Acceptor) Close() error {
	a.mu.Lock()
	if a.closed.Load() {
		a.mu.Unlock()
		return nil
	}
	a.closed.Store(true)
	a.fastState.Store(nil)
	a.cleanup.Stop()
	a.cleanup = runtime.Cleanup{}
	state := a.state
	a.state = nil
	a.mu.Unlock()
	if state != nil {
		state.close()
	}
	return nil
}

// Server wraps an existing net.Conn as a BoringSSL TLS server connection
// without immediately running the handshake (matching crypto/tls.Server).
// If cfg is nil, a.Config is used.
func (a *Acceptor) Server(rawConn net.Conn, cfg *ServerConfig) (*Conn, error) {
	effectiveCfg := cfg
	if effectiveCfg == nil {
		effectiveCfg = a.Config
	}
	if effectiveCfg == nil {
		return nil, errors.New("chrometls: nil ServerConfig")
	}
	if len(effectiveCfg.Certificates) == 0 && effectiveCfg.GetCertificate == nil && effectiveCfg.GetConfigForClient == nil {
		return nil, errors.New("chrometls: ServerConfig must set Certificates, GetCertificate, or GetConfigForClient")
	}
	state, err := a.ensureInit(effectiveCfg.LibraryPath)
	if err != nil {
		return nil, err
	}

	conn, err := newServerConn(rawConn, state, effectiveCfg)
	runtime.KeepAlive(a)
	return conn, err
}

// NewListener creates a Listener that accepts connections from inner and wraps
// each connection using this Acceptor's shared SSL_CTX and Config.
func (a *Acceptor) NewListener(inner net.Listener) (*Listener, error) {
	if inner == nil {
		return nil, errors.New("chrometls: nil inner net.Listener")
	}
	if a.Config == nil {
		return nil, errors.New("chrometls: nil ServerConfig")
	}
	if len(a.Config.Certificates) == 0 && a.Config.GetCertificate == nil && a.Config.GetConfigForClient == nil {
		return nil, errors.New("chrometls: ServerConfig must set Certificates, GetCertificate, or GetConfigForClient")
	}
	if _, err := a.ensureInit(a.Config.LibraryPath); err != nil {
		return nil, err
	}
	return &Listener{
		inner:    inner,
		acceptor: a,
		config:   a.Config,
	}, nil
}

// Listen creates a TLS listener accepting connections on the given network
// address using this Acceptor's shared SSL_CTX and Config.
func (a *Acceptor) Listen(network, laddr string) (*Listener, error) {
	if a.Config == nil {
		return nil, errors.New("chrometls: nil ServerConfig")
	}
	if len(a.Config.Certificates) == 0 && a.Config.GetCertificate == nil && a.Config.GetConfigForClient == nil {
		return nil, errors.New("chrometls: ServerConfig must set Certificates, GetCertificate, or GetConfigForClient")
	}
	if _, err := a.ensureInit(a.Config.LibraryPath); err != nil {
		return nil, err
	}
	ln, err := net.Listen(network, laddr)
	if err != nil {
		return nil, err
	}
	tlsLn, err := a.NewListener(ln)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	return tlsLn, nil
}

// Listener implements net.Listener by wrapping each accepted connection in a
// BoringSSL TLS server *Conn without blocking Accept on the TLS handshake.
type Listener struct {
	inner        net.Listener
	acceptor     *Acceptor
	config       *ServerConfig
	ownsAcceptor bool
}

var _ net.Listener = (*Listener)(nil)

// Accept waits for and returns the next incoming TLS connection.
// The TLS handshake runs lazily on the first Read, Write, or explicit
// Handshake/HandshakeContext call (matching crypto/tls.NewListener).
func (l *Listener) Accept() (net.Conn, error) {
	rawConn, err := l.inner.Accept()
	if err != nil {
		return nil, err
	}
	conn, err := l.acceptor.Server(rawConn, l.config)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return conn, nil
}

// Close closes the underlying listener and releases native resources owned by
// this Listener.
func (l *Listener) Close() error {
	err := l.inner.Close()
	if l.ownsAcceptor && l.acceptor != nil {
		_ = l.acceptor.Close()
	}
	return err
}

// Addr returns the underlying listener's network address.
func (l *Listener) Addr() net.Addr {
	return l.inner.Addr()
}

// Server wraps rawConn as a BoringSSL TLS server connection using a shared
// process-wide server SSL_CTX (preserving session ticket resumption and
// credential caching across calls).
func Server(rawConn net.Conn, config *ServerConfig) (*Conn, error) {
	if config == nil {
		return nil, errors.New("chrometls: nil ServerConfig")
	}
	return sharedAcceptorFor(config).Server(rawConn, config)
}

// NewListener creates a TLS Listener that accepts connections from inner and
// wraps each with BoringSSL using config.
func NewListener(inner net.Listener, config *ServerConfig) (*Listener, error) {
	if inner == nil {
		return nil, errors.New("chrometls: nil inner net.Listener")
	}
	if config == nil {
		return nil, errors.New("chrometls: nil ServerConfig")
	}
	if len(config.Certificates) == 0 && config.GetCertificate == nil && config.GetConfigForClient == nil {
		return nil, errors.New("chrometls: ServerConfig must set Certificates, GetCertificate, or GetConfigForClient")
	}
	a := &Acceptor{Config: config}
	if _, err := a.ensureInit(config.LibraryPath); err != nil {
		return nil, err
	}
	return &Listener{
		inner:        inner,
		acceptor:     a,
		config:       config,
		ownsAcceptor: true,
	}, nil
}

// Listen creates a TLS listener accepting connections on the given network
// address using config.
func Listen(network, laddr string, config *ServerConfig) (net.Listener, error) {
	if config == nil {
		return nil, errors.New("chrometls: nil ServerConfig")
	}
	if len(config.Certificates) == 0 && config.GetCertificate == nil && config.GetConfigForClient == nil {
		return nil, errors.New("chrometls: ServerConfig must set Certificates, GetCertificate, or GetConfigForClient")
	}
	a := &Acceptor{Config: config}
	if _, err := a.ensureInit(config.LibraryPath); err != nil {
		return nil, err
	}
	ln, err := net.Listen(network, laddr)
	if err != nil {
		_ = a.Close()
		return nil, err
	}
	return &Listener{
		inner:        ln,
		acceptor:     a,
		config:       config,
		ownsAcceptor: true,
	}, nil
}
