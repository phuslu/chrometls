package chrometls

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync"

	"github.com/phuslu/chrometls/internal/bssl"
)

// Dialer dials network connections and establishes a Chrome-fingerprinted TLS
// session using BoringSSL (via purego) while keeping all network I/O in Go.
// Its Dial / DialContext methods match the standard net.Dialer / tls.Dialer shape.
type Dialer struct {
	// NetDialer is the optional dialer used for underlying TCP connections.
	// If nil, a zero-value net.Dialer is used.
	NetDialer *net.Dialer

	// Config specifies the Chrome TLS parameters. If nil, default Chrome 154
	// parameters are used.
	Config *Config

	mu        sync.Mutex
	lib       *bssl.Lib
	ctxHandle uintptr
	closed    bool
}

// NewDialer constructs a Dialer and eagerly loads libchrometls and its shared SSL_CTX.
func NewDialer(cfg *Config) (*Dialer, error) {
	d := &Dialer{Config: cfg.Clone()}
	if err := d.ensureInit(); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *Dialer) ensureInit() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errors.New("chrometls: dialer closed")
	}
	if d.ctxHandle != 0 {
		return nil
	}
	var libPath string
	if d.Config != nil {
		libPath = d.Config.LibraryPath
	}
	lib, err := bssl.Load(libPath)
	if err != nil {
		return err
	}
	ctx := lib.CtxNew()
	if ctx == 0 {
		return errors.New("chrometls: chrome_tls_ctx_new failed")
	}
	d.lib = lib
	d.ctxHandle = ctx
	runtime.SetFinalizer(d, func(dl *Dialer) {
		_ = dl.Close()
	})
	return nil
}

// Close frees the shared native SSL_CTX held by the Dialer.
// Existing *Conn instances remain valid because BoringSSL reference-counts SSL_CTX.
func (d *Dialer) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	if d.ctxHandle != 0 && d.lib != nil {
		d.lib.CtxFree(d.ctxHandle)
		d.ctxHandle = 0
	}
	return nil
}

// Dial connects to the given network address and performs a Chrome TLS handshake.
func (d *Dialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

// DialContext connects to the given network address using ctx and performs a Chrome TLS handshake.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := d.ensureInit(); err != nil {
		return nil, err
	}

	nd := d.NetDialer
	if nd == nil {
		nd = &net.Dialer{}
	}
	rawConn, err := nd.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}

	cfg := d.Config.Clone()
	host, _, splitErr := net.SplitHostPort(addr)
	if cfg.ServerName == "" && splitErr == nil {
		cfg.ServerName = host
	}

	conn, err := d.wrap(rawConn, cfg, addr)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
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
		sessionKey = effectiveCfg.ServerName
	} else if rawConn != nil && rawConn.RemoteAddr() != nil {
		sessionKey = rawConn.RemoteAddr().String()
	}
	return d.wrap(rawConn, effectiveCfg, sessionKey)
}

func (d *Dialer) wrap(rawConn net.Conn, cfg *Config, sessionKey string) (*Conn, error) {
	d.mu.Lock()
	lib := d.lib
	ctxHandle := d.ctxHandle
	closed := d.closed
	d.mu.Unlock()
	if closed || ctxHandle == 0 {
		return nil, errors.New("chrometls: dialer closed")
	}
	return newConn(rawConn, lib, ctxHandle, cfg, sessionKey)
}
