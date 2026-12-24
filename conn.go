package chrometls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

const (
	alertBadCertificate     uint8 = 42
	alertCertificateExpired uint8 = 45
	alertUnknownCA          uint8 = 48

	// Batch up to eight maximum-size TLS records (8 * (16384 + 22) = 131,248 B)
	// on the read side so large reads complete without extra syscalls or cgocalls.
	networkReadBufSize = 132 * 1024
	// Keep the write ciphertext buffer within L1D cache (2 full TLS records plus
	// maximum TLS 1.2 CBC/AEAD overhead) so large writes pipeline cleanly in
	// full-duplex mode without stalling the peer waiting for 128 KiB to seal.
	wireBufSize            = 34 * 1024
	medWireBufSize         = 16*1024 + 128
	smallWireBufSize       = 4*1024 + 128
	inlineWireBufSize      = 512
	inlineWirePlainCutoff  = 384
	directWriteChunkSize   = 32 * 1024
	fallbackWriteChunkSize = 32 * 1024
	handshakeInBufSize     = 8 * 1024
	handshakeWireBufSize   = 16 * 1024
	// H1/H2 readers commonly issue 8 KiB-16 KiB reads. Decrypt up to 8 full TLS
	// records (matching networkReadBufSize) so one native call serves the batch.
	plaintextBufSize     = 128 * 1024
	smallReadCacheCutoff = 16 * 1024

	tlsRecordHeaderLen     = 5
	tlsMaxRecordCipherLen  = 16384 + 256 + 64 // SSL3_RT_MAX_ENCRYPTED_LENGTH
	rawInCompactTailCutoff = 32 * 1024
)

var (
	errConnClosed      = errors.New("chrometls: connection closed")
	errEarlyCloseWrite = errors.New("chrometls: CloseWrite called before handshake complete")
	errShutdown        = errors.New("chrometls: protocol is shut down")
	wireBufPool        = sync.Pool{
		New: func() any { return new([wireBufSize]byte) },
	}
	medWireBufPool = sync.Pool{
		New: func() any { return new([medWireBufSize]byte) },
	}
	smallWireBufPool = sync.Pool{
		New: func() any { return new([smallWireBufSize]byte) },
	}
	rawInBufPool = sync.Pool{
		New: func() any { return new([networkReadBufSize]byte) },
	}
	plainBufPool = sync.Pool{
		New: func() any { return new([plaintextBufSize]byte) },
	}
	handshakeInBufPool = sync.Pool{
		New: func() any { return new([handshakeInBufSize]byte) },
	}
	handshakeWireBufPool = sync.Pool{
		New: func() any { return new([handshakeWireBufSize]byte) },
	}
	closeWireBufPool = sync.Pool{
		New: func() any { return new([512]byte) },
	}
	clientHelloBufPool = sync.Pool{
		New: func() any { return new([4096]byte) },
	}

	alpnWireH2HTTP11 = []byte("\x02h2\x08http/1.1")
	alpnWireHTTP11H2 = []byte("\x08http/1.1\x02h2")
	alpnWireH2       = []byte("\x02h2")
	alpnWireHTTP11   = []byte("\x08http/1.1")
	alpnWireACME     = []byte("\x0aacme-tls/1")
)

type permanentError struct {
	err error
}

func (e *permanentError) Error() string   { return e.err.Error() }
func (e *permanentError) Unwrap() error   { return e.err }
func (e *permanentError) Timeout() bool   { return isTimeout(e.err) }
func (e *permanentError) Temporary() bool { return false }

type timeoutError interface {
	error
	Timeout() bool
}

func isTimeout(err error) bool {
	timeout, ok := errors.AsType[timeoutError](err)
	return ok && timeout.Timeout()
}

func permanentWriteError(err error) error {
	if err == nil {
		return nil
	}
	return &permanentError{err: err}
}

// Conn represents a TLS connection whose handshake and record crypto are backed
// by Chrome's BoringSSL (via purego memory BIO) while all network I/O runs natively
// on the underlying Go net.Conn.
type Conn struct {
	rawConn     net.Conn
	lib         *bsslLib
	cfg         *Config
	sessionKey  string
	isServer    bool
	serverState *serverState
	serverCfg   *ServerConfig

	// sslMu synchronizes in-memory BoringSSL calls. It is NEVER held while
	// performing network I/O on rawConn. When the native library supports the
	// parallel application-data fast path, Read (serialized by readMu) and
	// Write (serialized by writeMu) both take RLock to decrypt and encrypt
	// concurrently; handshake, control records, slow fallbacks, and Close take
	// the exclusive Lock.
	_          [64]byte
	sslMu      sync.RWMutex
	connHandle uintptr
	cleanup    runtime.Cleanup
	closed     bool

	// Read-path state (guarded by readMu), padded onto its own cache lines to
	// avoid false sharing with sslMu and write-path fields during full-duplex I/O.
	_            [64]byte
	readMu       sync.Mutex
	readCallSlot bsslCallSlot // embedded FFI args slot (avoids pool Get/Put)
	// Buffered ciphertext read from rawConn that has not yet been consumed.
	rawInBuf     []byte
	rawInPoolPtr *[networkReadBufSize]byte
	rawInOff     int
	rawEOF       bool
	// Buffered plaintext decrypted ahead of small Read calls.
	plainBuf     []byte
	plainPoolPtr *[plaintextBufSize]byte
	plainOff     int
	sslPlain     bool

	// Write-path state (guarded by writeMu), padded onto its own cache lines.
	_             [64]byte
	writeMu       sync.Mutex
	writeCallSlot bsslCallSlot // embedded FFI args slot (avoids pool Get/Put)
	// werr, closeNotifySent, and closeNotifyErr are protected by writeMu.
	// Once a ciphertext record cannot be written completely, the TLS stream
	// cannot be safely reused.
	werr            error
	closeNotifySent bool
	closeNotifyErr  error
	// Inline ciphertext buffer for tiny writes (HTTP/1 requests, HTTP/2
	// HEADERS/WINDOW_UPDATE/PING frames) to avoid touching wireBufPool.
	inlineWireBuf [inlineWireBufSize]byte

	handshakeMu   sync.Mutex
	handshakeDone atomic.Bool
	handshakeErr  error

	stateMu sync.RWMutex
	state   ConnectionState
}

// ECHRejectedError reports that the server rejected Encrypted ClientHello.
// RetryConfigList is empty when the server did not supply updated configs and
// the connection should be retried without ECH.
type ECHRejectedError struct {
	RetryConfigList []byte
}

func (e *ECHRejectedError) Error() string {
	return "chrometls: ECH rejected by server"
}

type bsslConnCleanupArg struct {
	lib    *bsslLib
	handle uintptr
}

func cleanupBSSLConn(arg bsslConnCleanupArg) {
	arg.lib.bsslConnFree(arg.handle)
}

var _ interface {
	net.Conn
	CloseWrite() error
} = (*Conn)(nil)

func newConn(rawConn net.Conn, lib *bsslLib, ctxHandle uintptr, cfg *Config, sessionKey string) (*Conn, error) {
	if rawConn == nil {
		return nil, errors.New("chrometls: nil underlying net.Conn")
	}
	cfgCopy := cfg.Clone()

	var alpnWire []byte
	nextProtos := cfgCopy.NextProtos
	if nextProtos == nil {
		nextProtos = []string{"h2", "http/1.1"}
	}
	if len(nextProtos) > 0 {
		var err error
		alpnWire, err = encodeALPN(nextProtos)
		if err != nil {
			return nil, err
		}
	}

	var flags uint32
	if cfgCopy.NoPostQuantum {
		flags |= bsslFlagNoPostQuantum
	}
	if cfgCopy.DisableALPS {
		flags |= bsslFlagNoALPS
	}
	if cfgCopy.UseOldALPSCodepoint {
		flags |= bsslFlagUseOldALPS
	}
	if cfgCopy.DisableECHGrease {
		flags |= bsslFlagNoECHGrease
	}
	if cfgCopy.DisableExtensionPermutation {
		flags |= bsslFlagNoPermuteExt
	}
	if cfgCopy.InsecureSkipVerify && cfgCopy.VerifyPeerCertificate == nil {
		flags |= bsslFlagSkipVerify
	}
	if cfgCopy.TLS13Only {
		flags |= bsslFlagTLS13Only
	}

	sni := cfgCopy.ServerName
	if _, err := netip.ParseAddr(sni); err == nil {
		// RFC 6066 §3: literal IP addresses must not be sent in SNI.
		sni = ""
	}

	handle := lib.bsslConnNew(ctxHandle, sni, alpnWire, flags)
	if handle == 0 {
		return nil, errors.New("chrometls: chrome_tls_conn_new failed")
	}

	if len(cfgCopy.ECHConfigList) > 0 {
		if lib.bsslConnSetECHConfig(handle, cfgCopy.ECHConfigList) != bsslOK {
			errMsg := lib.bsslConnLastError(handle)
			lib.bsslConnFree(handle)
			return nil, fmt.Errorf("chrometls: set ECH config: %s", errMsg)
		}
	}
	trustAnchorIDs := cfgCopy.effectiveTrustAnchorIDs()
	if len(trustAnchorIDs) > 0 {
		if lib.bsslConnSetTrustAnchors(handle, trustAnchorIDs) != bsslOK {
			errMsg := lib.bsslConnLastError(handle)
			lib.bsslConnFree(handle)
			return nil, fmt.Errorf("chrometls: set trust anchors: %s", errMsg)
		}
	}
	if cfgCopy.ClientSessionCache != nil && sessionKey != "" {
		sess, ok := sessionForHandshake(cfgCopy.ClientSessionCache, sessionKey)
		if ok && len(sess) > 0 {
			_ = lib.bsslConnSetSession(handle, sess)
		}
	}

	c := &Conn{
		rawConn:    rawConn,
		lib:        lib,
		cfg:        cfgCopy,
		sessionKey: sessionKey,
		connHandle: handle,
		state: ConnectionState{
			ServerName: cfgCopy.ServerName,
		},
	}
	c.cleanup = runtime.AddCleanup(c, cleanupBSSLConn, bsslConnCleanupArg{lib: lib, handle: handle})
	return c, nil
}

func newServerConn(rawConn net.Conn, state *serverState, cfg *ServerConfig) (*Conn, error) {
	if rawConn == nil {
		return nil, errors.New("chrometls: nil underlying net.Conn")
	}
	// Static ServerConfig fast path: compile and apply credentials, ALPN, and
	// options up front (outside state.mu) so BoringSSL completes the handshake
	// without pausing for CHROME_TLS_WANT_CERT or parsing ClientHello in Go.
	var staticCompiled *compiledServerConfig
	if cfg.GetConfigForClient == nil && cfg.GetCertificate == nil && len(cfg.Certificates) > 0 {
		var err error
		staticCompiled, err = compileServerConfig(state, cfg)
		if err != nil {
			return nil, err
		}
	}

	state.mu.RLock()
	if state.ctxHandle == 0 {
		state.mu.RUnlock()
		return nil, errors.New("chrometls: acceptor closed")
	}
	var handle uintptr
	if staticCompiled != nil && state.lib.bsslSupportsServerConnNewParams() {
		handle = state.lib.bsslServerConnNewParams(state.ctxHandle, staticCompiled.alpnWire, staticCompiled.params)
		runtime.KeepAlive(staticCompiled)
		state.mu.RUnlock()
		if handle == 0 {
			return nil, errors.New("chrometls: configure server handshake failed")
		}
	} else {
		handle = state.lib.bsslServerConnNew(state.ctxHandle, 0)
		state.mu.RUnlock()
		if handle == 0 {
			return nil, errors.New("chrometls: chrome_tls_server_conn_new failed")
		}
		if staticCompiled != nil {
			res := state.lib.bsslConnSetServerParams(handle, staticCompiled.alpnWire, staticCompiled.params)
			runtime.KeepAlive(staticCompiled)
			if res != bsslOK {
				errMsg := state.lib.bsslConnLastError(handle)
				state.lib.bsslConnFree(handle)
				return nil, fmt.Errorf("chrometls: configure server handshake: %s", errMsg)
			}
		}
	}
	c := &Conn{
		rawConn:     rawConn,
		lib:         state.lib,
		isServer:    true,
		serverState: state,
		serverCfg:   cfg,
		connHandle:  handle,
	}
	c.cleanup = runtime.AddCleanup(c, cleanupBSSLConn, bsslConnCleanupArg{lib: state.lib, handle: handle})
	return c, nil
}

func sessionForHandshake(cache ClientSessionCache, key string) ([]byte, bool) {
	if cache, ok := cache.(SingleUseSessionCache); ok {
		return cache.Pop(key)
	}
	return cache.Get(key)
}

func encodeALPN(protos []string) ([]byte, error) {
	switch len(protos) {
	case 1:
		switch protos[0] {
		case "h2":
			return alpnWireH2, nil
		case "http/1.1":
			return alpnWireHTTP11, nil
		case "acme-tls/1":
			return alpnWireACME, nil
		}
	case 2:
		if protos[0] == "h2" && protos[1] == "http/1.1" {
			return alpnWireH2HTTP11, nil
		}
		if protos[0] == "http/1.1" && protos[1] == "h2" {
			return alpnWireHTTP11H2, nil
		}
	}
	var total int
	for _, p := range protos {
		if len(p) == 0 || len(p) > 255 {
			return nil, fmt.Errorf("chrometls: invalid ALPN protocol %q", p)
		}
		total += 1 + len(p)
	}
	out := make([]byte, 0, total)
	for _, p := range protos {
		out = append(out, byte(len(p)))
		out = append(out, p...)
	}
	return out, nil
}

// NetConn returns the underlying network connection.
func (c *Conn) NetConn() net.Conn {
	return c.rawConn
}

// ConnectionState returns TLS connection details after the handshake completes.
func (c *Conn) ConnectionState() ConnectionState {
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	return c.state
}

// NegotiatedProtocol returns the ALPN protocol selected by the handshake.
func (c *Conn) NegotiatedProtocol() string {
	return c.ConnectionState().NegotiatedProtocol
}

// TLSConnectionState returns the negotiated state using crypto/tls's public
// state shape. It is identical to ConnectionState and kept for compatibility.
func (c *Conn) TLSConnectionState() tls.ConnectionState {
	return c.ConnectionState()
}

// Handshake runs the Chrome TLS handshake if it has not yet run.
func (c *Conn) Handshake() error {
	return c.HandshakeContext(context.Background())
}

// HandshakeContext runs the Chrome TLS handshake, honoring ctx cancellation/deadline.
// It does not modify the underlying connection's read or write deadline.
//
// The provided Context must be non-nil. If the context is canceled before the
// handshake completes, HandshakeContext closes the underlying network
// connection, returns ctx.Err(), and permanently marks the handshake as failed.
// Callers should still call Close to release native resources. Once the
// handshake has completed, cancellation of the context has no effect.
func (c *Conn) HandshakeContext(ctx context.Context) error {
	if c.handshakeDone.Load() {
		return c.handshakeErr
	}
	c.handshakeMu.Lock()
	defer c.handshakeMu.Unlock()
	if c.handshakeDone.Load() {
		return c.handshakeErr
	}

	var stopCancel func() bool
	var cancelDone chan struct{}
	if ctx.Done() != nil {
		cancelDone = make(chan struct{})
		stopCancel = context.AfterFunc(ctx, func() {
			// net.Conn does not expose existing deadlines, so a temporary
			// deadline cannot be restored reliably. Closing the connection
			// interrupts blocked I/O without overwriting user-set deadlines.
			_ = c.rawConn.Close()
			close(cancelDone)
		})
	}

	err := c.doHandshakeLocked(ctx)

	if stopCancel != nil && !stopCancel() {
		<-cancelDone
		err = ctx.Err()
	}

	c.handshakeErr = err
	c.handshakeDone.Store(true)
	return err
}

func (c *Conn) doHandshakeLocked(ctx context.Context) error {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.lib.bsslSupportsHandshakeIO() {
		return c.doHandshakeIOLocked(ctx)
	}
	return c.doHandshakeLegacyLocked(ctx)
}

func (c *Conn) doHandshakeIOLocked(ctx context.Context) error {
	wireBufPtr := handshakeWireBufPool.Get().(*[handshakeWireBufSize]byte)
	defer handshakeWireBufPool.Put(wireBufPtr)
	inBufPtr := handshakeInBufPool.Get().(*[handshakeInBufSize]byte)
	defer handshakeInBufPool.Put(inBufPtr)
	ioState := bsslHandshakeIOPool.Get().(*bsslHandshakeIO)
	defer bsslHandshakeIOPool.Put(ioState)

	inBuf := inBufPtr[:]
	var inOff, inLen int
	var verifyErr error
	var selectErr error
	var certSelected bool
	var firstHeader [5]byte
	var firstHeaderLen int
	var paramsStack [4]uint64
	var credsStack [3]*compiledCred

	readFlight := func() error {
		if inOff > 0 {
			copy(inBuf, inBuf[inOff:inLen])
			inLen -= inOff
			inOff = 0
		}
		if inLen == cap(inBuf) {
			grown := make([]byte, inLen, 2*cap(inBuf))
			copy(grown, inBuf[:inLen])
			inBuf = grown
		}
		n, err := c.rawConn.Read(inBuf[inLen:cap(inBuf)])
		if n > 0 {
			if c.isServer && firstHeaderLen < len(firstHeader) {
				copied := copy(firstHeader[firstHeaderLen:], inBuf[inLen:inLen+n])
				firstHeaderLen += copied
			}
			inLen += n
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				c.rawEOF = true
				if n > 0 {
					return nil
				}
				return io.ErrUnexpectedEOF
			}
			return err
		}
		return nil
	}

	// A TLS server always receives the client's ClientHello first; skip the
	// wasted initial WANT_READ FFI round-trip.
	if c.isServer {
		if err := readFlight(); err != nil {
			return err
		}
	}

	for {
		c.sslMu.Lock()
		if c.closed || c.connHandle == 0 {
			c.sslMu.Unlock()
			return errConnClosed
		}
		ret := c.lib.bsslConnHandshakeIO(c.connHandle, ioState, inBuf[inOff:inLen], wireBufPtr[:])
		consumed := int(ioState.wireInConsumed)
		outLen := int(ioState.wireOutLen)
		outPending := ioState.outPending != 0
		chLen := int(ioState.clientHelloLen)
		var extraOut []byte
		if outPending {
			extraOut = c.drainBioLocked(nil)
		}
		var lastErr string
		var echRetryConfigs []byte
		if ret == bsslErrFatal || ret == bsslErrECHRejected {
			lastErr = c.lib.bsslConnLastError(c.connHandle)
		}
		if ret == bsslErrECHRejected {
			echRetryConfigs = c.lib.bsslConnGetECHRetryConfigs(c.connHandle)
		}
		var sessions [][]byte
		var extraALPN, extraSNI string
		var peerCerts []*x509.Certificate
		if ret == 1 {
			if ioState.alpnLen == 0xffff {
				extraALPN = c.lib.bsslConnGetALPN(c.connHandle)
			}
			if c.isServer && ioState.serverNameLen == 0xffff {
				extraSNI = c.lib.bsslConnGetServerName(c.connHandle)
			}
			if !c.isServer {
				if ioState.hasSessions != 0 {
					sessions = c.harvestSessionsLocked()
				}
				c.stateMu.RLock()
				needCerts := len(c.state.PeerCertificates) == 0
				c.stateMu.RUnlock()
				if needCerts {
					if rawCerts, err := c.lib.bsslConnGetPeerCerts(c.connHandle); err == nil {
						for _, der := range rawCerts {
							if parsed, perr := x509.ParseCertificate(der); perr == nil {
								peerCerts = append(peerCerts, parsed)
							}
						}
					}
				}
			}
		}
		c.sslMu.Unlock()

		if consumed > 0 {
			inOff += consumed
			if inOff >= inLen {
				inOff = 0
				inLen = 0
			}
		}

		if outLen > 0 {
			if err := writeFull(c.rawConn, wireBufPtr[:outLen]); err != nil {
				if selectErr != nil {
					return selectErr
				}
				if verifyErr != nil {
					return verifyErr
				}
				return err
			}
		}
		if len(extraOut) > 0 {
			if err := writeFull(c.rawConn, extraOut); err != nil {
				if selectErr != nil {
					return selectErr
				}
				if verifyErr != nil {
					return verifyErr
				}
				return err
			}
		}

		switch ret {
		case 1:
			if inOff < inLen {
				// Preserve pipelined post-handshake bytes for the first Read.
				c.stashUnreadRawInput(inBuf[inOff:inLen])
			}
			// Only force the first Read to poll BoringSSL ahead of rawConn.Read
			// when BoringSSL already pulled post-handshake bytes into its buffer.
			c.sslPlain = ioState.hasPendingRead != 0
			c.applyHandshakeIOState(ioState, extraALPN, extraSNI, peerCerts)
			if !c.isServer && len(sessions) > 0 {
				c.storeSessions(sessions, ioState.version >= tls.VersionTLS13)
			}
			return nil

		case bsslWantCert:
			var rawCH []byte
			if chLen > 0 && chLen <= len(wireBufPtr) {
				rawCH = wireBufPtr[:chLen]
			} else {
				chBufPtr := clientHelloBufPool.Get().(*[4096]byte)
				c.sslMu.Lock()
				closed := c.closed || c.connHandle == 0
				if !closed {
					rawCH = c.lib.bsslConnGetClientHello(c.connHandle, chBufPtr[:])
				}
				c.sslMu.Unlock()
				clientHelloBufPool.Put(chBufPtr)
				if closed {
					return errConnClosed
				}
			}

			alpnWire, params, keepAlive, err := c.selectServerParams(ctx, rawCH, &paramsStack, &credsStack)
			if err != nil {
				selectErr = err
				rejectParams := [1]uint64{bsslServerOptReject}
				c.sslMu.Lock()
				closed := c.closed || c.connHandle == 0
				if !closed {
					_ = c.lib.bsslConnSetServerParams(c.connHandle, nil, rejectParams[:])
				}
				c.sslMu.Unlock()
				if closed {
					return errConnClosed
				}
			} else {
				certSelected = true
				c.sslMu.Lock()
				closed := c.closed || c.connHandle == 0
				var setRes int32 = bsslErrFatal
				var setErrMsg string
				if !closed {
					setRes = c.lib.bsslConnSetServerParams(c.connHandle, alpnWire, params)
					if setRes != bsslOK {
						setErrMsg = c.lib.bsslConnLastError(c.connHandle)
						if len(params) == 0 {
							rejectParams := [1]uint64{bsslServerOptReject}
							_ = c.lib.bsslConnSetServerParams(c.connHandle, nil, rejectParams[:])
						}
					}
				}
				c.sslMu.Unlock()
				runtime.KeepAlive(keepAlive)
				runtime.KeepAlive(&credsStack)
				credsStack = [3]*compiledCred{}
				if closed {
					return errConnClosed
				}
				if setRes != bsslOK {
					selectErr = fmt.Errorf("chrometls: configure server handshake: %s", setErrMsg)
				}
			}

		case bsslWantVerify:
			certs, verified, alert, err := c.verifyPeerCertificates()
			c.sslMu.Lock()
			closed := c.closed || c.connHandle == 0
			if !closed {
				c.lib.bsslConnSetVerifyResult(c.connHandle, err == nil, alert)
			}
			c.sslMu.Unlock()
			if closed {
				return errConnClosed
			}
			if err != nil {
				verifyErr = err
			} else {
				c.stateMu.Lock()
				c.state.PeerCertificates = certs
				c.state.VerifiedChains = verified
				c.stateMu.Unlock()
			}

		case bsslWantRead:
			if consumed > 0 && inOff < inLen {
				continue
			}
			if c.rawEOF {
				return io.ErrUnexpectedEOF
			}
			if err := readFlight(); err != nil {
				return err
			}

		case bsslWantWrite:
			// Already flushed above; loop again.

		default:
			if selectErr != nil {
				return selectErr
			}
			if verifyErr != nil {
				return verifyErr
			}
			if ret == bsslErrECHRejected {
				return &ECHRejectedError{RetryConfigList: echRetryConfigs}
			}
			if c.isServer && !certSelected && firstHeaderLen == len(firstHeader) && firstHeader[0] != 0x16 {
				return tls.RecordHeaderError{
					Msg:          "first record does not look like a TLS handshake",
					RecordHeader: firstHeader,
					Conn:         c.rawConn,
				}
			}
			return fmt.Errorf("chrometls: tls handshake failed: %s", lastErr)
		}
	}
}

func (c *Conn) applyHandshakeIOState(ioState *bsslHandshakeIO, extraALPN, extraSNI string, peerCerts []*x509.Certificate) {
	alpn := extraALPN
	if alpn == "" && ioState.alpnLen > 0 && ioState.alpnLen <= uint16(len(ioState.alpn)) {
		alpn = internALPN(ioState.alpn[:ioState.alpnLen])
	}
	var serverName string
	if c.isServer {
		if extraSNI != "" {
			serverName = trimTrailingDotString(extraSNI)
		} else if ioState.serverNameLen > 0 && ioState.serverNameLen <= uint16(len(ioState.serverName)) {
			b := ioState.serverName[:ioState.serverNameLen]
			if b[len(b)-1] == '.' {
				b = b[:len(b)-1]
			}
			serverName = string(b)
		}
	}

	c.stateMu.Lock()
	c.state.HandshakeComplete = true
	c.state.Version = ioState.version
	c.state.CipherSuite = ioState.cipherID
	c.state.CurveID = tls.CurveID(ioState.groupID)
	c.state.NegotiatedProtocol = alpn
	c.state.NegotiatedProtocolIsMutual = true
	c.state.DidResume = ioState.didResume != 0
	c.state.HelloRetryRequest = ioState.usedHRR != 0
	if c.isServer {
		c.state.ServerName = serverName
	}
	if len(peerCerts) > 0 {
		c.state.PeerCertificates = peerCerts
	}
	c.stateMu.Unlock()
}

func trimTrailingDotString(s string) string {
	if len(s) > 0 && s[len(s)-1] == '.' {
		return s[:len(s)-1]
	}
	return s
}

func (c *Conn) doHandshakeLegacyLocked(ctx context.Context) error {
	wireBufPtr := wireBufPool.Get().(*[wireBufSize]byte)
	defer wireBufPool.Put(wireBufPtr)
	var verifyErr error
	var selectErr error
	var certSelected bool
	var firstHeader [5]byte
	var firstHeaderLen int
	var paramsStack [4]uint64
	var credsStack [3]*compiledCred

	for {
		c.sslMu.Lock()
		if c.closed || c.connHandle == 0 {
			c.sslMu.Unlock()
			return errConnClosed
		}
		c.feedBufferedLocked()
		ret := c.lib.bsslConnHandshake(c.connHandle)
		outBytes := c.drainBioLocked(wireBufPtr[:])
		var lastErr string
		var echRetryConfigs []byte
		if ret == bsslErrFatal || ret == bsslErrECHRejected {
			lastErr = c.lib.bsslConnLastError(c.connHandle)
		}
		if ret == bsslErrECHRejected {
			echRetryConfigs = c.lib.bsslConnGetECHRetryConfigs(c.connHandle)
		}
		c.sslMu.Unlock()

		if len(outBytes) > 0 {
			if err := writeFull(c.rawConn, outBytes); err != nil {
				if selectErr != nil {
					return selectErr
				}
				if verifyErr != nil {
					return verifyErr
				}
				return err
			}
		}

		switch ret {
		case 1:
			c.enableDirectIO()
			// Peer application data or post-handshake messages may have
			// arrived in the same TCP segment as Finished and been
			// moved into BoringSSL's read BIO. Force the first Read to poll
			// BoringSSL before blocking on rawConn.Read.
			c.sslPlain = true
			c.captureStateAfterHandshake()
			return nil

		case bsslWantCert:
			chBufPtr := clientHelloBufPool.Get().(*[4096]byte)
			c.sslMu.Lock()
			closed := c.closed || c.connHandle == 0
			var rawCH []byte
			if !closed {
				rawCH = c.lib.bsslConnGetClientHello(c.connHandle, chBufPtr[:])
			}
			c.sslMu.Unlock()
			clientHelloBufPool.Put(chBufPtr)
			if closed {
				return errConnClosed
			}

			alpnWire, params, keepAlive, err := c.selectServerParams(ctx, rawCH, &paramsStack, &credsStack)
			if err != nil {
				selectErr = err
				rejectParams := [1]uint64{bsslServerOptReject}
				c.sslMu.Lock()
				closed := c.closed || c.connHandle == 0
				if !closed {
					_ = c.lib.bsslConnSetServerParams(c.connHandle, nil, rejectParams[:])
				}
				c.sslMu.Unlock()
				if closed {
					return errConnClosed
				}
			} else {
				certSelected = true
				c.sslMu.Lock()
				closed := c.closed || c.connHandle == 0
				var setRes int32 = bsslErrFatal
				var setErrMsg string
				if !closed {
					setRes = c.lib.bsslConnSetServerParams(c.connHandle, alpnWire, params)
					if setRes != bsslOK {
						setErrMsg = c.lib.bsslConnLastError(c.connHandle)
						if len(params) == 0 {
							rejectParams := [1]uint64{bsslServerOptReject}
							_ = c.lib.bsslConnSetServerParams(c.connHandle, nil, rejectParams[:])
						}
					}
				}
				c.sslMu.Unlock()
				runtime.KeepAlive(keepAlive)
				runtime.KeepAlive(&credsStack)
				credsStack = [3]*compiledCred{}
				if closed {
					return errConnClosed
				}
				if setRes != bsslOK {
					selectErr = fmt.Errorf("chrometls: configure server handshake: %s", setErrMsg)
				}
			}

		case bsslWantVerify:
			certs, verified, alert, err := c.verifyPeerCertificates()
			c.sslMu.Lock()
			closed := c.closed || c.connHandle == 0
			if !closed {
				c.lib.bsslConnSetVerifyResult(c.connHandle, err == nil, alert)
			}
			c.sslMu.Unlock()
			if closed {
				return errConnClosed
			}
			if err != nil {
				// Let BoringSSL emit the TLS alert on the next loop iteration,
				// then return the Go x509 verification error.
				verifyErr = err
			} else {
				c.stateMu.Lock()
				c.state.PeerCertificates = certs
				c.state.VerifiedChains = verified
				c.stateMu.Unlock()
			}

		case bsslWantRead:
			if c.hasBufferedInput() {
				continue
			}
			prevLen := len(c.rawInBuf) - c.rawInOff
			n, err := c.readRawInput()
			if c.isServer && firstHeaderLen < len(firstHeader) && n > 0 {
				newlyRead := c.rawInBuf[c.rawInOff+prevLen : c.rawInOff+prevLen+n]
				copied := copy(firstHeader[firstHeaderLen:], newlyRead)
				firstHeaderLen += copied
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					c.rawEOF = true
					if n > 0 {
						continue
					}
					return io.ErrUnexpectedEOF
				}
				return err
			}

		case bsslWantWrite:
			// Already drained and flushed outBytes above; loop again.

		default:
			if selectErr != nil {
				return selectErr
			}
			if verifyErr != nil {
				return verifyErr
			}
			if ret == bsslErrECHRejected {
				return &ECHRejectedError{RetryConfigList: echRetryConfigs}
			}
			if c.isServer && !certSelected && firstHeaderLen == len(firstHeader) && firstHeader[0] != 0x16 {
				return tls.RecordHeaderError{
					Msg:          "first record does not look like a TLS handshake",
					RecordHeader: firstHeader,
					Conn:         c.rawConn,
				}
			}
			return fmt.Errorf("chrometls: tls handshake failed: %s", lastErr)
		}
	}
}

func (c *Conn) selectServerParams(ctx context.Context, rawCH []byte, paramsBuf *[4]uint64, credsBuf *[3]*compiledCred) ([]byte, []uint64, any, error) {
	hello := parseServerClientHello(rawCH, c.rawConn, ctx)

	effCfg := c.serverCfg
	if effCfg.GetConfigForClient != nil {
		dynCfg, err := effCfg.GetConfigForClient(hello)
		if err != nil {
			return nil, nil, nil, err
		}
		if dynCfg != nil {
			effCfg = dynCfg
		}
	}

	if err := validateServerVersionRange(effCfg); err != nil {
		return nil, nil, nil, err
	}

	// Match crypto/tls: GetCertificate takes precedence when non-nil; returning
	// (nil, nil) falls back to effCfg.Certificates.
	if effCfg.GetCertificate != nil {
		cert, err := effCfg.GetCertificate(hello)
		if err != nil {
			return nil, nil, nil, err
		}
		if cert != nil {
			cc, err := c.serverState.creds.getOrCompile(c.lib, cert)
			if err != nil {
				return nil, nil, nil, err
			}
			var alpnWire []byte
			if len(effCfg.NextProtos) > 0 {
				alpnWire, err = encodeALPN(effCfg.NextProtos)
				if err != nil {
					return nil, nil, nil, err
				}
			}
			paramsBuf[0] = effCfg.packedOptions()
			paramsBuf[1] = uint64(cc.handle)
			credsBuf[0] = cc
			return alpnWire, paramsBuf[:2], nil, nil
		}
	}

	if len(effCfg.Certificates) > 0 {
		if cached := effCfg.fastCache.Load(); cached.matches(c.lib, effCfg) {
			return cached.alpnWire, cached.params, cached, nil
		}
		if len(effCfg.Certificates) <= len(credsBuf) {
			var alpnWire []byte
			if len(effCfg.NextProtos) > 0 {
				var err error
				alpnWire, err = encodeALPN(effCfg.NextProtos)
				if err != nil {
					return nil, nil, nil, err
				}
			}
			paramsBuf[0] = effCfg.packedOptions()
			for i := range effCfg.Certificates {
				cc, err := c.serverState.creds.getOrCompile(c.lib, &effCfg.Certificates[i])
				if err != nil {
					return nil, nil, nil, err
				}
				credsBuf[i] = cc
				paramsBuf[1+i] = uint64(cc.handle)
			}
			return alpnWire, paramsBuf[:1+len(effCfg.Certificates)], nil, nil
		}
		compiled, err := compileServerConfig(c.serverState, effCfg)
		if err != nil {
			return nil, nil, nil, err
		}
		return compiled.alpnWire, compiled.params, compiled, nil
	}

	return nil, nil, nil, errors.New("chrometls: server has no certificates configured")
}

func (c *Conn) enableDirectIO() {
	if !c.lib.bsslSupportsDirectIO() {
		return
	}
	c.sslMu.Lock()
	if !c.closed && c.connHandle != 0 {
		_ = c.lib.bsslEnableDirectIO(c.connHandle)
	}
	c.sslMu.Unlock()
}

func (c *Conn) verifyPeerCertificates() ([]*x509.Certificate, [][]*x509.Certificate, uint8, error) {
	c.sslMu.Lock()
	if c.closed || c.connHandle == 0 {
		c.sslMu.Unlock()
		return nil, nil, alertBadCertificate, errConnClosed
	}
	rawCerts, err := c.lib.bsslConnGetPeerCerts(c.connHandle)
	var echNameOverride string
	if len(c.cfg.ECHConfigList) > 0 {
		echNameOverride = c.lib.bsslConnGetECHNameOverride(c.connHandle)
	}
	c.sslMu.Unlock()
	if err != nil {
		return nil, nil, alertBadCertificate, err
	}
	if len(rawCerts) == 0 {
		return nil, nil, alertBadCertificate, errors.New("chrometls: server sent no certificates")
	}

	certs := make([]*x509.Certificate, len(rawCerts))
	for i, der := range rawCerts {
		cert, parseErr := x509.ParseCertificate(der)
		if parseErr != nil {
			return nil, nil, alertBadCertificate, fmt.Errorf("chrometls: parse peer certificate %d: %w", i, parseErr)
		}
		certs[i] = cert
	}

	var verifiedChains [][]*x509.Certificate
	if !c.cfg.InsecureSkipVerify {
		verifyName := c.cfg.ServerName
		if echNameOverride != "" {
			verifyName = echNameOverride
		}
		if verifyName == "" {
			return certs, nil, alertBadCertificate, errors.New("chrometls: either ServerName or InsecureSkipVerify must be specified in Config")
		}
		useChromeTA := !c.cfg.DisableTrustAnchorIDs && c.cfg.TrustAnchorIDs == nil
		var intermediates *x509.CertPool
		if len(certs) > 1 {
			if useChromeTA {
				intermediates = chromeTrustAnchorIntermediatePool().Clone()
			} else {
				intermediates = x509.NewCertPool()
			}
			for _, ic := range certs[1:] {
				intermediates.AddCert(ic)
			}
		} else if useChromeTA {
			intermediates = chromeTrustAnchorIntermediatePool()
		}
		opts := x509.VerifyOptions{
			Roots:         c.cfg.RootCAs,
			DNSName:       verifyName,
			Intermediates: intermediates,
		}
		verifiedChains, err = certs[0].Verify(opts)
		if err != nil {
			return certs, nil, x509AlertCode(err), err
		}
	}

	if c.cfg.VerifyPeerCertificate != nil {
		if err := c.cfg.VerifyPeerCertificate(rawCerts, verifiedChains); err != nil {
			return certs, verifiedChains, alertBadCertificate, err
		}
	}

	return certs, verifiedChains, 0, nil
}

func x509AlertCode(err error) uint8 {
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return alertUnknownCA
	}
	if certInvalid, ok := errors.AsType[x509.CertificateInvalidError](err); ok && certInvalid.Reason == x509.Expired {
		return alertCertificateExpired
	}
	return alertBadCertificate
}

func (c *Conn) captureStateAfterHandshake() {
	c.sslMu.Lock()
	if c.closed || c.connHandle == 0 {
		c.sslMu.Unlock()
		return
	}
	ver := c.lib.bsslConnVersion(c.connHandle)
	cipher := c.lib.bsslConnCipherID(c.connHandle)
	alpn := c.lib.bsslConnGetALPN(c.connHandle)
	resumed := c.lib.bsslConnDidResume(c.connHandle)
	var serverName string
	var sessions [][]byte
	if c.isServer {
		serverName = c.lib.bsslConnGetServerName(c.connHandle)
	} else {
		sessions = c.harvestSessionsLocked()
	}

	// Populate PeerCertificates even if InsecureSkipVerify skipped WANT_VERIFY.
	var certs []*x509.Certificate
	if !c.isServer {
		c.stateMu.RLock()
		needCerts := len(c.state.PeerCertificates) == 0
		c.stateMu.RUnlock()
		if needCerts {
			if rawCerts, err := c.lib.bsslConnGetPeerCerts(c.connHandle); err == nil {
				for _, der := range rawCerts {
					if parsed, perr := x509.ParseCertificate(der); perr == nil {
						certs = append(certs, parsed)
					}
				}
			}
		}
	}

	c.stateMu.Lock()
	c.state.HandshakeComplete = true
	c.state.Version = ver
	c.state.CipherSuite = cipher
	c.state.NegotiatedProtocol = alpn
	c.state.NegotiatedProtocolIsMutual = true
	c.state.DidResume = resumed
	if c.isServer {
		c.state.ServerName = trimTrailingDotString(serverName)
	}
	if len(certs) > 0 {
		c.state.PeerCertificates = certs
	}
	c.stateMu.Unlock()
	c.sslMu.Unlock()

	if !c.isServer {
		c.storeSessions(sessions, ver >= tls.VersionTLS13)
	}
}

func (c *Conn) harvestSessionsLocked() [][]byte {
	if c.isServer || c.connHandle == 0 {
		return nil
	}
	if c.cfg == nil || c.cfg.ClientSessionCache == nil || c.sessionKey == "" {
		// Always drain BoringSSL's pending_sessions queue even without a cache;
		// leaving tickets queued permanently disables the parallel RLock read fast path.
		c.lib.bsslConnDiscardSessions(c.connHandle)
		return nil
	}
	var sessions [][]byte
	for {
		sess := c.lib.bsslConnTakeSession(c.connHandle)
		if len(sess) == 0 {
			return sessions
		}
		sessions = append(sessions, sess)
	}
}

func (c *Conn) storeSessions(sessions [][]byte, singleUse bool) {
	if len(sessions) == 0 || c.cfg == nil || c.cfg.ClientSessionCache == nil || c.sessionKey == "" {
		return
	}
	if cache, ok := c.cfg.ClientSessionCache.(SingleUseSessionCache); ok {
		for _, sess := range sessions {
			if len(sess) > 0 {
				cache.Push(c.sessionKey, sess, singleUse)
			}
		}
		return
	}
	for _, sess := range sessions {
		if len(sess) > 0 {
			c.cfg.ClientSessionCache.Put(c.sessionKey, sess)
		}
	}
}

func (c *Conn) sessionIsSingleUse() bool {
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	return c.state.Version >= tls.VersionTLS13
}

// Read reads decrypted application data from the TLS connection.
func (c *Conn) Read(p []byte) (int, error) {
	if !c.handshakeDone.Load() {
		if err := c.Handshake(); err != nil {
			return 0, err
		}
	} else if c.handshakeErr != nil {
		return 0, c.handshakeErr
	}
	if len(p) == 0 {
		return 0, nil
	}

	c.readMu.Lock()
	if c.plainOff < len(c.plainBuf) {
		n := c.copyBufferedPlaintext(p)
		c.readMu.Unlock()
		return n, nil
	}
	n, err := c.readLocked(p)
	c.readMu.Unlock()
	return n, err
}

func hasCompleteTLSRecord(b []byte) bool {
	if len(b) < tlsRecordHeaderLen {
		return false
	}
	typ := b[0]
	if typ < 20 || typ > 23 {
		return true
	}
	recLen := int(b[3])<<8 | int(b[4])
	if recLen > tlsMaxRecordCipherLen {
		return true
	}
	return len(b) >= tlsRecordHeaderLen+recLen
}

func (c *Conn) readUntilCompleteRecordLocked() error {
	for !hasCompleteTLSRecord(c.rawInBuf[c.rawInOff:]) {
		if c.rawEOF {
			return io.ErrUnexpectedEOF
		}
		n, err := c.readRawInput()
		if err != nil {
			if errors.Is(err, io.EOF) {
				c.rawEOF = true
				if n > 0 && hasCompleteTLSRecord(c.rawInBuf[c.rawInOff:]) {
					return nil
				}
				return io.ErrUnexpectedEOF
			}
			return err
		}
		if n == 0 {
			return nil
		}
	}
	return nil
}

func (c *Conn) readLocked(p []byte) (int, error) {
	useReadIO := c.lib.bsslSupportsConnReadIO()
	if useReadIO && !c.sslPlain {
		if err := c.readUntilCompleteRecordLocked(); err != nil {
			return 0, err
		}
	}

	for {
		var n int32
		var consumed int32
		var sessions [][]byte
		var needDrain bool
		var lastErr string

		readBuf := p
		wireIn := c.rawInBuf[c.rawInOff:]
		useCache := len(p) < smallReadCacheCutoff &&
			(!c.lib.bsslSupportsConnReadIO() || c.sslPlain || len(wireIn) > len(p)+22)
		if useCache {
			c.ensurePlainBufLocked()
			c.plainBuf = c.plainBuf[:cap(c.plainBuf)]
			readBuf = c.plainBuf
		}

		fastHandled := false
		if !c.sslPlain && len(wireIn) > 0 && c.lib.bsslSupportsParallelAppIO() {
			c.sslMu.RLock()
			if c.closed || c.connHandle == 0 {
				c.sslMu.RUnlock()
				if useCache {
					c.releasePlainBufLocked()
				}
				return 0, net.ErrClosed
			}
			var sslPlain bool
			n, consumed, sslPlain = c.lib.bsslConnOpenAppFastSlot(&c.readCallSlot, c.connHandle, wireIn, readBuf)
			c.sslMu.RUnlock()
			c.rawInOff += int(consumed)
			if c.rawInOff >= len(c.rawInBuf) {
				c.releaseRawInBufLocked()
			}
			if n != bsslUnavailable {
				c.sslPlain = sslPlain
				fastHandled = true
			} else {
				wireIn = c.rawInBuf[c.rawInOff:]
			}
		}

		if !fastHandled {
			c.sslMu.Lock()
			if c.closed || c.connHandle == 0 {
				c.sslMu.Unlock()
				if useCache {
					c.releasePlainBufLocked()
				}
				return 0, net.ErrClosed
			}
			if c.lib.bsslSupportsConnReadIO() {
				var sessionReady, sslPlain bool
				var slowConsumed int32
				n, slowConsumed, needDrain, sessionReady, sslPlain = c.lib.bsslConnOpenAppSlot(&c.readCallSlot, c.connHandle, wireIn, readBuf)
				c.sslPlain = sslPlain
				consumed += slowConsumed
				c.rawInOff += int(slowConsumed)
				if c.rawInOff >= len(c.rawInBuf) {
					c.releaseRawInBufLocked()
				}
				if sessionReady {
					sessions = c.harvestSessionsLocked()
				}
			} else {
				prevOff := c.rawInOff
				c.feedBufferedLocked()
				if c.rawInBuf == nil || c.rawInOff != prevOff {
					consumed = 1
				}
				n = c.lib.bsslConnRead(c.connHandle, readBuf)
				sessions = c.harvestSessionsLocked()
				needDrain = c.lib.bsslConnBioPending(c.connHandle) > 0
			}
			if n == bsslErrFatal {
				lastErr = c.lib.bsslConnLastError(c.connHandle)
			}
			c.sslMu.Unlock()
		}

		if len(sessions) > 0 {
			c.storeSessions(sessions, c.sessionIsSingleUse())
		}

		// Flush any control records (e.g. TLS alerts or WANT_WRITE responses)
		// without blocking Read on an active full-duplex Write.
		if needDrain || n == bsslWantWrite {
			if werr := c.flushReadOutput(n == bsslWantWrite); werr != nil && n == bsslWantWrite {
				if useCache {
					c.releasePlainBufLocked()
				}
				return 0, werr
			}
		}

		if n > 0 {
			if useCache {
				c.plainBuf = c.plainBuf[:n]
				c.plainOff = 0
				return c.copyBufferedPlaintext(p), nil
			}
			return int(n), nil
		}
		if useCache {
			c.releasePlainBufLocked()
		}
		if n == 0 {
			return 0, io.EOF
		}

		switch n {
		case bsslWantRead:
			if useReadIO && !c.sslPlain {
				if !hasCompleteTLSRecord(c.rawInBuf[c.rawInOff:]) {
					if err := c.readUntilCompleteRecordLocked(); err != nil {
						return 0, err
					}
					continue
				}
				if consumed > 0 {
					continue
				}
			} else if consumed > 0 && c.hasBufferedInput() {
				continue
			}
			if c.rawEOF {
				return 0, io.ErrUnexpectedEOF
			}
			rn, rerr := c.readRawInput()
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					c.rawEOF = true
					if rn > 0 {
						continue
					}
					return 0, io.ErrUnexpectedEOF
				}
				return 0, rerr
			}

		case bsslWantWrite:
			// Already drained and flushed above; continue loop.

		default:
			return 0, fmt.Errorf("chrometls: tls read failed: %s", lastErr)
		}
	}
}

// Write encrypts and writes application data to the underlying net.Conn.
func (c *Conn) Write(p []byte) (int, error) {
	if !c.handshakeDone.Load() {
		if err := c.Handshake(); err != nil {
			return 0, err
		}
	} else if c.handshakeErr != nil {
		return 0, c.handshakeErr
	}

	c.writeMu.Lock()
	if c.werr != nil {
		err := c.werr
		c.writeMu.Unlock()
		return 0, err
	}
	if c.closeNotifySent {
		c.writeMu.Unlock()
		return 0, errShutdown
	}
	if len(p) == 0 {
		c.writeMu.Unlock()
		return 0, nil
	}
	// Fast path for small single-record writes using the inline ciphertext buffer.
	if len(p) <= inlineWirePlainCutoff && c.lib.bsslSupportsParallelAppIO() {
		c.sslMu.RLock()
		if c.closed || c.connHandle == 0 {
			c.sslMu.RUnlock()
			c.writeMu.Unlock()
			return 0, net.ErrClosed
		}
		n, outBytes, ok := c.lib.bsslConnSealAppSlot(&c.writeCallSlot, c.connHandle, p, c.inlineWireBuf[:])
		c.sslMu.RUnlock()
		if ok && n == int32(len(p)) && len(outBytes) < len(c.inlineWireBuf) {
			if len(outBytes) > 0 {
				if err := writeFull(c.rawConn, outBytes); err != nil {
					c.werr = permanentWriteError(err)
					err = c.werr
					c.writeMu.Unlock()
					return 0, err
				}
			}
			c.writeMu.Unlock()
			return int(n), nil
		}
		if ok && n > 0 {
			if len(outBytes) > 0 {
				if err := writeFull(c.rawConn, outBytes); err != nil {
					c.werr = permanentWriteError(err)
					err = c.werr
					c.writeMu.Unlock()
					return 0, err
				}
			}
			if len(outBytes) == len(c.inlineWireBuf) {
				if err := c.drainPendingWire(c.inlineWireBuf[:]); err != nil {
					c.werr = permanentWriteError(err)
					err = c.werr
					c.writeMu.Unlock()
					return 0, err
				}
			}
			written, err := c.writeLocked(p[n:])
			c.writeMu.Unlock()
			return int(n) + written, err
		}
	}
	n, err := c.writeLocked(p)
	c.writeMu.Unlock()
	return n, err
}

func (c *Conn) writeLocked(p []byte) (int, error) {

	var wireBuf []byte
	var wireBufPtr *[wireBufSize]byte
	var medWireBufPtr *[medWireBufSize]byte
	var smallWireBufPtr *[smallWireBufSize]byte
	switch {
	case len(p) <= inlineWirePlainCutoff:
		wireBuf = c.inlineWireBuf[:]
	case len(p) <= 4*1024:
		smallWireBufPtr = smallWireBufPool.Get().(*[smallWireBufSize]byte)
		defer smallWireBufPool.Put(smallWireBufPtr)
		wireBuf = smallWireBufPtr[:]
	case len(p) <= 16*1024:
		medWireBufPtr = medWireBufPool.Get().(*[medWireBufSize]byte)
		defer medWireBufPool.Put(medWireBufPtr)
		wireBuf = medWireBufPtr[:]
	default:
		wireBufPtr = wireBufPool.Get().(*[wireBufSize]byte)
		defer wireBufPool.Put(wireBufPtr)
		wireBuf = wireBufPtr[:]
	}

	maxChunk := fallbackWriteChunkSize
	if c.lib.connSealAppAddr != 0 {
		maxChunk = directWriteChunkSize
	}

	totalWritten := 0
	for totalWritten < len(p) {
		chunk := p[totalWritten:]
		if len(chunk) > maxChunk {
			chunk = chunk[:maxChunk]
		}

		var n int32
		var outBytes []byte
		var lastErr string
		sealed := false
		if c.lib.bsslSupportsParallelAppIO() {
			c.sslMu.RLock()
			if c.closed || c.connHandle == 0 {
				c.sslMu.RUnlock()
				return totalWritten, net.ErrClosed
			}
			if directN, directOut, ok := c.lib.bsslConnSealAppSlot(&c.writeCallSlot, c.connHandle, chunk, wireBuf); ok {
				n, outBytes = directN, directOut
				sealed = true
			}
			c.sslMu.RUnlock()
		}
		if !sealed {
			c.sslMu.Lock()
			if c.closed || c.connHandle == 0 {
				c.sslMu.Unlock()
				return totalWritten, net.ErrClosed
			}
			if directN, directOut, ok := c.lib.bsslConnSealAppSlot(&c.writeCallSlot, c.connHandle, chunk, wireBuf); ok {
				n, outBytes = directN, directOut
			} else if c.lib.bsslSupportsConnWriteBio() {
				n, outBytes = c.lib.bsslConnWriteBioSlot(&c.writeCallSlot, c.connHandle, chunk, wireBuf)
			} else {
				n = c.lib.bsslConnWrite(c.connHandle, chunk)
				outBytes = c.drainBioLocked(wireBuf)
			}
			if n == bsslErrFatal {
				lastErr = c.lib.bsslConnLastError(c.connHandle)
			}
			c.sslMu.Unlock()
		}
		if sealed && n == bsslErrFatal {
			lastErr = "failed to seal application data"
		}

		if len(outBytes) > 0 {
			if err := writeFull(c.rawConn, outBytes); err != nil {
				c.werr = permanentWriteError(err)
				return totalWritten, c.werr
			}
		}
		if len(outBytes) == len(wireBuf) {
			if err := c.drainPendingWire(wireBuf); err != nil {
				c.werr = permanentWriteError(err)
				return totalWritten, c.werr
			}
		}

		if n > 0 {
			totalWritten += int(n)
			continue
		}
		if n == bsslWantWrite {
			continue
		}
		if n == bsslWantRead {
			// Rare during write unless renegotiation occurs; yield error rather than deadlock.
			return totalWritten, errors.New("chrometls: unexpected WANT_READ during write")
		}
		c.werr = permanentWriteError(fmt.Errorf("chrometls: tls write failed: %s", lastErr))
		return totalWritten, c.werr
	}
	return totalWritten, nil
}

// CloseWrite shuts down the writing side of the connection by sending a TLS
// close_notify alert. It should only be called once the handshake has
// completed and does not call CloseWrite on the underlying net.Conn, matching
// crypto/tls.Conn.CloseWrite. Most callers should just use Close.
func (c *Conn) CloseWrite() error {
	if !c.handshakeDone.Load() || c.handshakeErr != nil {
		return errEarlyCloseWrite
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.closeNotifySent {
		return c.closeNotifyErr
	}
	if c.werr != nil {
		c.closeNotifySent = true
		c.closeNotifyErr = c.werr
		return c.closeNotifyErr
	}

	closeBufPtr := closeWireBufPool.Get().(*[512]byte)
	defer closeWireBufPool.Put(closeBufPtr)

	c.sslMu.Lock()
	if c.closed || c.connHandle == 0 {
		c.sslMu.Unlock()
		return net.ErrClosed
	}
	rc := c.lib.bsslConnShutdown(c.connHandle)
	outBytes := c.drainBioLocked(closeBufPtr[:])
	var lastErr string
	if rc < 0 && rc != bsslWantRead && rc != bsslWantWrite {
		lastErr = c.lib.bsslConnLastError(c.connHandle)
	}
	c.sslMu.Unlock()

	var err error
	if len(outBytes) > 0 {
		// Match crypto/tls: bound close_notify write so CloseWrite cannot
		// block forever on a stalled peer, then expire the write deadline.
		_ = c.rawConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		err = writeFull(c.rawConn, outBytes)
		_ = c.rawConn.SetWriteDeadline(time.Now())
	}
	if err == nil && rc < 0 && rc != bsslWantRead && rc != bsslWantWrite {
		err = fmt.Errorf("chrometls: tls shutdown failed: %s", lastErr)
	}
	c.closeNotifySent = true
	c.closeNotifyErr = err
	if err != nil {
		c.werr = permanentWriteError(err)
	}
	return err
}

// Close sends a best-effort TLS close_notify alert, closes the underlying net.Conn,
// and releases native BoringSSL resources.
func (c *Conn) Close() error {
	// TryLock preserves Close's non-blocking contract. If a Write is already
	// using rawConn, skip close_notify and close rawConn to unblock that Write
	// instead of issuing a concurrent ciphertext write.
	writeLocked := c.writeMu.TryLock()
	if writeLocked {
		defer c.writeMu.Unlock()
	}

	var outBytes []byte
	var closeBufPtr *[512]byte
	var fallbackWirePtr *[wireBufSize]byte

	c.sslMu.Lock()
	alreadyClosed := c.closed
	if !c.closed {
		c.closed = true
		if c.connHandle != 0 {
			sendShutdown := writeLocked && !c.closeNotifySent && c.werr == nil && c.handshakeDone.Load() && c.handshakeErr == nil
			c.cleanup.Stop()
			c.cleanup = runtime.Cleanup{}
			if c.lib.bsslSupportsConnClose() {
				if sendShutdown {
					closeBufPtr = closeWireBufPool.Get().(*[512]byte)
					outBytes = c.lib.bsslConnClose(c.connHandle, closeBufPtr[:])
				} else {
					_ = c.lib.bsslConnClose(c.connHandle, nil)
				}
			} else {
				if sendShutdown {
					_ = c.lib.bsslConnShutdown(c.connHandle)
					fallbackWirePtr = wireBufPool.Get().(*[wireBufSize]byte)
					outBytes = c.drainBioLocked(fallbackWirePtr[:])
				}
				c.lib.bsslConnFree(c.connHandle)
			}
			c.connHandle = 0
		}
	}
	c.sslMu.Unlock()

	if closeBufPtr != nil {
		defer closeWireBufPool.Put(closeBufPtr)
	}
	if fallbackWirePtr != nil {
		defer wireBufPool.Put(fallbackWirePtr)
	}

	if c.readMu.TryLock() {
		c.releaseRawInBufLocked()
		c.releasePlainBufLocked()
		c.readMu.Unlock()
	}

	if alreadyClosed || !writeLocked {
		if alreadyClosed {
			return nil
		}
		return c.rawConn.Close()
	}

	if len(outBytes) > 0 {
		// Best-effort close_notify with a short deadline so Close never hangs.
		_ = c.rawConn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		_ = writeFull(c.rawConn, outBytes)
	}
	return c.rawConn.Close()
}

// flushReadOutput flushes TLS control records queued by SSL_read while
// preserving strict ciphertext ordering on rawConn. When blocking is false,
// TryLock avoids deadlocking Read behind an active full-duplex Write; any
// unflushed control records stay buffered in BoringSSL's write BIO and are
// flushed ahead of the next Write or Close.
func (c *Conn) flushReadOutput(blocking bool) error {
	if blocking {
		c.writeMu.Lock()
	} else if !c.writeMu.TryLock() {
		return nil
	}
	defer c.writeMu.Unlock()
	if c.werr != nil {
		return c.werr
	}
	if c.closeNotifySent {
		if blocking {
			return errShutdown
		}
		return nil
	}
	wireBufPtr := wireBufPool.Get().(*[wireBufSize]byte)
	defer wireBufPool.Put(wireBufPtr)
	if err := c.drainPendingWire(wireBufPtr[:]); err != nil {
		if !errors.Is(err, net.ErrClosed) {
			c.werr = permanentWriteError(err)
			return c.werr
		}
		return err
	}
	return nil
}

// drainPendingWire flushes ciphertext left in the network BIO after the native
// write path filled its output buffer. The caller must hold writeMu.
func (c *Conn) drainPendingWire(wireBuf []byte) error {
	for {
		c.sslMu.Lock()
		if c.closed || c.connHandle == 0 {
			c.sslMu.Unlock()
			return net.ErrClosed
		}
		pending := c.lib.bsslConnBioPending(c.connHandle)
		if pending <= 0 {
			c.sslMu.Unlock()
			return nil
		}
		n := c.lib.bsslConnBioRead(c.connHandle, wireBuf[:min(int(pending), len(wireBuf))])
		c.sslMu.Unlock()
		if n <= 0 {
			return errors.New("chrometls: failed to drain pending TLS output")
		}
		if err := writeFull(c.rawConn, wireBuf[:n]); err != nil {
			return err
		}
	}
}

func (c *Conn) LocalAddr() net.Addr                { return c.rawConn.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.rawConn.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.rawConn.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.rawConn.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.rawConn.SetWriteDeadline(t) }

func (c *Conn) hasBufferedInput() bool {
	return c.rawInOff < len(c.rawInBuf)
}

func (c *Conn) ensurePlainBufLocked() {
	if cap(c.plainBuf) >= plaintextBufSize {
		return
	}
	ptr := plainBufPool.Get().(*[plaintextBufSize]byte)
	c.plainPoolPtr = ptr
	c.plainBuf = ptr[:0]
	c.plainOff = 0
}

func (c *Conn) releasePlainBufLocked() {
	if c.plainPoolPtr != nil {
		plainBufPool.Put(c.plainPoolPtr)
		c.plainPoolPtr = nil
	}
	c.plainBuf = nil
	c.plainOff = 0
}

func (c *Conn) releaseRawInBufLocked() {
	if c.rawInPoolPtr != nil {
		rawInBufPool.Put(c.rawInPoolPtr)
		c.rawInPoolPtr = nil
	}
	c.rawInBuf = nil
	c.rawInOff = 0
}

func (c *Conn) stashUnreadRawInput(data []byte) {
	if len(data) == 0 {
		return
	}
	c.releaseRawInBufLocked()
	if len(data) <= networkReadBufSize {
		ptr := rawInBufPool.Get().(*[networkReadBufSize]byte)
		c.rawInPoolPtr = ptr
		copy(ptr[:len(data)], data)
		c.rawInBuf = ptr[:len(data)]
		c.rawInOff = 0
		return
	}
	buf := make([]byte, len(data))
	copy(buf, data)
	c.rawInBuf = buf
	c.rawInOff = 0
}

func (c *Conn) copyBufferedPlaintext(p []byte) int {
	n := copy(p, c.plainBuf[c.plainOff:])
	c.plainOff += n
	if c.plainOff == len(c.plainBuf) {
		c.releasePlainBufLocked()
	}
	return n
}

// readRawInput reads directly into the connection's pooled input buffer,
// avoiding a second copy through a staging buffer. The caller must hold readMu.
func (c *Conn) readRawInput() (int, error) {
	if c.rawInOff > 0 {
		rem := len(c.rawInBuf) - c.rawInOff
		if rem == 0 {
			c.rawInBuf = c.rawInBuf[:0]
			c.rawInOff = 0
		} else {
			tail := cap(c.rawInBuf) - len(c.rawInBuf)
			need := rawInCompactTailCutoff
			if rem >= tlsRecordHeaderLen {
				recLen := int(c.rawInBuf[c.rawInOff+3])<<8 | int(c.rawInBuf[c.rawInOff+4])
				if recLen <= tlsMaxRecordCipherLen {
					if missing := tlsRecordHeaderLen + recLen - rem; missing > need {
						need = missing
					}
				}
			}
			if tail < need {
				copy(c.rawInBuf, c.rawInBuf[c.rawInOff:])
				c.rawInBuf = c.rawInBuf[:rem]
				c.rawInOff = 0
			}
		}
	}
	if cap(c.rawInBuf) == 0 {
		ptr := rawInBufPool.Get().(*[networkReadBufSize]byte)
		c.rawInPoolPtr = ptr
		c.rawInBuf = ptr[:0]
	} else if len(c.rawInBuf) == cap(c.rawInBuf) {
		size := max(2*cap(c.rawInBuf), networkReadBufSize)
		buf := make([]byte, len(c.rawInBuf), size)
		copy(buf, c.rawInBuf)
		if c.rawInPoolPtr != nil {
			rawInBufPool.Put(c.rawInPoolPtr)
			c.rawInPoolPtr = nil
		}
		c.rawInBuf = buf
	}

	length := len(c.rawInBuf)
	c.rawInBuf = c.rawInBuf[:cap(c.rawInBuf)]
	n, err := c.rawConn.Read(c.rawInBuf[length:])
	c.rawInBuf = c.rawInBuf[:length+n]
	if len(c.rawInBuf) == 0 {
		c.releaseRawInBufLocked()
	}
	return n, err
}

func (c *Conn) feedBufferedLocked() {
	for c.rawInOff < len(c.rawInBuf) {
		written := c.lib.bsslConnBioWrite(c.connHandle, c.rawInBuf[c.rawInOff:])
		if written <= 0 {
			break
		}
		c.rawInOff += int(written)
	}
	if c.rawInOff >= len(c.rawInBuf) {
		c.releaseRawInBufLocked()
	}
}

func (c *Conn) drainBioLocked(out []byte) []byte {
	pending := c.lib.bsslConnBioPending(c.connHandle)
	if pending <= 0 {
		return nil
	}
	if int(pending) > cap(out) {
		out = make([]byte, pending)
	} else {
		out = out[:pending]
	}
	var off int
	for off < len(out) {
		n := c.lib.bsslConnBioRead(c.connHandle, out[off:])
		if n <= 0 {
			break
		}
		off += int(n)
	}
	return out[:off]
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if n > 0 {
			b = b[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
