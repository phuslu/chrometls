package chrometls

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"runtime"
	"strings"
	"sync"
)

var sharedDialers sync.Map

// Dialer dials network connections and establishes a Chrome-fingerprinted TLS
// session using BoringSSL (via purego) while keeping all network I/O in Go.
// Its shape matches crypto/tls.Dialer. The zero value is ready to use.
type Dialer struct {
	// NetDialer is the optional dialer used for underlying TCP connections.
	// If nil, a zero-value net.Dialer is used.
	NetDialer *net.Dialer

	// Config specifies the Chrome TLS parameters. If nil, default Chrome 158
	// parameters are used.
	Config *Config

	mu      sync.Mutex
	state   *dialerState
	closed  bool
	cleanup runtime.Cleanup
}

type dialerState struct {
	mu        sync.Mutex
	lib       *bsslLib
	ctxHandle uintptr
}

func (s *dialerState) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctxHandle != 0 && s.lib != nil {
		s.lib.bsslCtxFree(s.ctxHandle)
		s.ctxHandle = 0
	}
}

// Dial connects to the given network address and performs a Chrome TLS handshake.
func Dial(network, addr string, config *Config) (*Conn, error) {
	return DialWithDialer(nil, network, addr, config)
}

// DialWithDialer connects using dialer and performs a Chrome TLS handshake.
// A nil dialer is equivalent to the zero-value net.Dialer.
func DialWithDialer(dialer *net.Dialer, network, addr string, config *Config) (*Conn, error) {
	d := sharedDialerFor(config)
	conn, err := d.dialContext(
		context.Background(), dialer, network, addr, config,
	)
	if err != nil {
		return nil, err
	}
	return conn.(*Conn), nil
}

func sharedDialerFor(config *Config) *Dialer {
	libPath := ""
	if config != nil {
		libPath = config.LibraryPath
	}
	d, _ := sharedDialers.LoadOrStore(libPath, &Dialer{
		Config: &Config{LibraryPath: libPath},
	})
	return d.(*Dialer)
}

// Init eagerly loads the native BoringSSL library and initializes the Dialer's
// shared SSL_CTX. Callers can invoke Init at startup to verify host
// compatibility before handling live traffic.
func (d *Dialer) Init() error {
	return d.ensureInit()
}

func (d *Dialer) ensureInit() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errors.New("chrometls: dialer closed")
	}
	if d.state != nil {
		return nil
	}
	var libPath string
	if d.Config != nil {
		libPath = d.Config.LibraryPath
	}
	lib, err := bsslLoad(libPath)
	if err != nil {
		return err
	}
	ctx := lib.bsslCtxNew()
	if ctx == 0 {
		return errors.New("chrometls: chrome_tls_ctx_new failed")
	}
	d.state = &dialerState{lib: lib, ctxHandle: ctx}
	d.cleanup = runtime.AddCleanup(d, (*dialerState).close, d.state)
	return nil
}

// Close releases the shared native SSL_CTX and prevents further use of the Dialer.
// Existing *Conn instances remain valid because BoringSSL reference-counts SSL_CTX.
func (d *Dialer) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	d.cleanup.Stop()
	d.cleanup = runtime.Cleanup{}
	state := d.state
	d.state = nil
	d.mu.Unlock()
	if state != nil {
		state.close()
	}
	return nil
}

// Dial connects to the given network address and performs a Chrome TLS handshake.
func (d *Dialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

// DialContext connects to the given network address using ctx and performs a Chrome TLS handshake.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.dialContext(ctx, d.NetDialer, network, addr, d.Config)
}

func (d *Dialer) dialContext(ctx context.Context, nd *net.Dialer, network, addr string, config *Config) (net.Conn, error) {
	if err := d.ensureInit(); err != nil {
		return nil, err
	}

	cfg := config.Clone()
	host, port, splitErr := net.SplitHostPort(addr)
	if cfg.ServerName == "" && splitErr == nil {
		cfg.ServerName = host
	}

	nd = dialerWithTCPFingerprint(nd, cfg.DisableTCPFingerprint)

	for attempt := 0; ; attempt++ {
		rawConn, err := nd.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}

		sessionKey := sessionCacheKey(cfg, port)
		conn, err := d.wrap(rawConn, cfg, sessionKey)
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}

		if err := conn.HandshakeContext(ctx); err != nil {
			nextECHConfig, retry := echRetryConfigList(cfg.ECHConfigList, err, attempt)
			if retry {
				_ = conn.Close()
				cfg.ECHConfigList = nextECHConfig
				continue
			}
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	}
}

func echRetryConfigList(current []byte, err error, attempt int) ([]byte, bool) {
	if attempt != 0 || len(current) == 0 {
		return nil, false
	}
	echErr, ok := errors.AsType[*ECHRejectedError](err)
	if !ok {
		return nil, false
	}
	return bytes.Clone(echErr.RetryConfigList), true
}

// Client wraps an existing net.Conn as a Chrome-fingerprinted TLS client connection
// without immediately running the handshake (matching crypto/tls.Client).
func (d *Dialer) Client(rawConn net.Conn, cfg *Config) (*Conn, error) {
	if err := d.ensureInit(); err != nil {
		return nil, err
	}
	effectiveCfg := cfg
	if effectiveCfg == nil {
		effectiveCfg = d.Config
	}
	sessionKey := ""
	if effectiveCfg != nil && effectiveCfg.ServerName != "" {
		port := ""
		if rawConn != nil && rawConn.RemoteAddr() != nil {
			_, port, _ = net.SplitHostPort(rawConn.RemoteAddr().String())
		}
		sessionKey = sessionCacheKey(effectiveCfg, port)
	}
	return d.wrap(rawConn, effectiveCfg, sessionKey)
}

func sessionCacheKey(cfg *Config, port string) string {
	if cfg == nil || cfg.ServerName == "" {
		return ""
	}
	host := strings.ToLower(cfg.ServerName)
	server := host
	if port != "" {
		server = net.JoinHostPort(host, port)
	}

	h := sha256.New()
	writeHashString := func(s string) {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(s)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(s))
	}
	nextProtos := cfg.NextProtos
	if nextProtos == nil {
		nextProtos = []string{"h2", "http/1.1"}
	}
	for _, proto := range nextProtos {
		writeHashString(proto)
	}
	var flags byte
	if cfg.NoPostQuantum {
		flags |= 1 << 0
	}
	if cfg.DisableALPS {
		flags |= 1 << 1
	}
	if cfg.UseOldALPSCodepoint {
		flags |= 1 << 2
	}
	if cfg.DisableECHGrease {
		flags |= 1 << 3
	}
	if cfg.DisableExtensionPermutation {
		flags |= 1 << 4
	}
	if cfg.TLS13Only {
		flags |= 1 << 5
	}
	if cfg.InsecureSkipVerify {
		flags |= 1 << 6
	}
	if cfg.DisableTrustAnchorIDs {
		flags |= 1 << 7
	}
	_, _ = h.Write([]byte{flags})
	writeHashString(string(cfg.ECHConfigList))
	writeHashString(string(cfg.effectiveTrustAnchorIDs()))
	return server + "#" + hex.EncodeToString(h.Sum(nil)[:16])
}

func (d *Dialer) wrap(rawConn net.Conn, cfg *Config, sessionKey string) (*Conn, error) {
	d.mu.Lock()
	state := d.state
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return nil, errors.New("chrometls: dialer closed")
	}
	if state == nil {
		return nil, errors.New("chrometls: dialer not initialized")
	}

	state.mu.Lock()
	defer state.mu.Unlock()
	if state.ctxHandle == 0 {
		return nil, errors.New("chrometls: dialer closed")
	}
	conn, err := newConn(rawConn, state.lib, state.ctxHandle, cfg, sessionKey)
	runtime.KeepAlive(d)
	return conn, err
}
