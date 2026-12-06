package chrometls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

const (
	alertBadCertificate     uint8 = 42
	alertCertificateExpired uint8 = 45
	alertUnknownCA          uint8 = 48

	// Batch enough network input for several TLS records and mirror the native
	// BIO pair capacity so ciphertext can be drained without reallocating.
	networkReadBufSize = 64 * 1024
	wireBufSize        = 64 * 1024
	// H2's framer commonly issues small reads. Decrypt into a larger buffer so
	// one native call can serve several frame fragments.
	plaintextBufSize     = 64 * 1024
	smallReadCacheCutoff = 16 * 1024
)

var (
	errConnClosed = errors.New("chrometls: connection closed")
	wireBufPool   = sync.Pool{
		New: func() any { return new([wireBufSize]byte) },
	}
)

type permanentError struct {
	err error
}

func (e *permanentError) Error() string   { return e.err.Error() }
func (e *permanentError) Unwrap() error   { return e.err }
func (e *permanentError) Timeout() bool   { return isTimeout(e.err) }
func (e *permanentError) Temporary() bool { return false }

func isTimeout(err error) bool {
	var timeout interface{ Timeout() bool }
	return errors.As(err, &timeout) && timeout.Timeout()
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
	rawConn    net.Conn
	lib        *bsslLib
	cfg        *Config
	sessionKey string

	// sslMu serializes short, non-blocking in-memory BoringSSL BIO calls.
	// It is NEVER held while performing network I/O on rawConn.
	sslMu      sync.Mutex
	connHandle uintptr
	cleanup    runtime.Cleanup
	closed     bool

	// readMu and writeMu serialize concurrent Read/Write operations on rawConn
	// while allowing full-duplex simultaneous Read and Write.
	readMu  sync.Mutex
	writeMu sync.Mutex

	// Buffered ciphertext read from rawConn that has not yet fit in network_bio.
	rawInBuf []byte
	rawInOff int
	rawEOF   bool

	// Buffered plaintext decrypted ahead of small Read calls.
	plainBuf []byte
	plainOff int
	sslPlain bool

	handshakeMu   sync.Mutex
	handshakeDone atomic.Bool
	handshakeErr  error

	// werr is protected by writeMu. Once a ciphertext record cannot be
	// written completely, the TLS stream cannot be safely reused.
	werr error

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

var _ net.Conn = (*Conn)(nil)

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
	if ip := net.ParseIP(sni); ip != nil {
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
	c.cleanup = runtime.AddCleanup(c, lib.bsslConnFree, handle)
	return c, nil
}

func sessionForHandshake(cache SessionCache, key string) ([]byte, bool) {
	if cache, ok := cache.(SingleUseSessionCache); ok {
		return cache.Pop(key)
	}
	return cache.Get(key)
}

func encodeALPN(protos []string) ([]byte, error) {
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
// state shape. It lets HTTP/2 clients populate Response.TLS.
func (c *Conn) TLSConnectionState() tls.ConnectionState {
	state := c.ConnectionState()
	return tls.ConnectionState{
		Version:            state.Version,
		HandshakeComplete:  c.handshakeDone.Load() && c.handshakeErr == nil,
		CipherSuite:        state.CipherSuite,
		NegotiatedProtocol: state.NegotiatedProtocol,
		ServerName:         state.ServerName,
		PeerCertificates:   state.PeerCertificates,
		VerifiedChains:     state.VerifiedChains,
		DidResume:          state.DidResume,
	}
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

	err := c.doHandshakeLocked()

	if stopCancel != nil && !stopCancel() {
		<-cancelDone
		err = ctx.Err()
	}

	c.handshakeErr = err
	c.handshakeDone.Store(true)
	return err
}

func (c *Conn) doHandshakeLocked() error {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	wireBufPtr := wireBufPool.Get().(*[wireBufSize]byte)
	defer wireBufPool.Put(wireBufPtr)
	var verifyErr error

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
				if verifyErr != nil {
					return verifyErr
				}
				return err
			}
		}

		switch ret {
		case 1:
			c.enableDirectIO()
			// Server application data or post-handshake messages may have
			// arrived in the same TCP segment as ServerFinished and been
			// moved into BoringSSL's read BIO. Force the first Read to poll
			// BoringSSL before blocking on rawConn.Read.
			c.sslPlain = true
			c.captureStateAfterHandshake()
			return nil

		case bsslWantVerify:
			certs, verified, alert, err := c.verifyPeerCertificates()
			c.sslMu.Lock()
			if !c.closed && c.connHandle != 0 {
				c.lib.bsslConnSetVerifyResult(c.connHandle, err == nil, alert)
			}
			c.sslMu.Unlock()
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
			n, err := c.readRawInput()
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
			if verifyErr != nil {
				return verifyErr
			}
			if ret == bsslErrECHRejected {
				return &ECHRejectedError{RetryConfigList: echRetryConfigs}
			}
			return fmt.Errorf("chrometls: tls handshake failed: %s", lastErr)
		}
	}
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
	echNameOverride := c.lib.bsslConnGetECHNameOverride(c.connHandle)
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
		opts := x509.VerifyOptions{
			Roots:         c.cfg.RootCAs,
			DNSName:       verifyName,
			Intermediates: x509.NewCertPool(),
		}
		for _, ic := range certs[1:] {
			opts.Intermediates.AddCert(ic)
		}
		if !c.cfg.DisableTrustAnchorIDs && c.cfg.TrustAnchorIDs == nil {
			for _, ic := range chromeTrustAnchorIntermediates() {
				opts.Intermediates.AddCert(ic)
			}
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
	var unknownAuth x509.UnknownAuthorityError
	if errors.As(err, &unknownAuth) {
		return alertUnknownCA
	}
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &certInvalid) && certInvalid.Reason == x509.Expired {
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
	sessions := c.harvestSessionsLocked()

	// Populate PeerCertificates even if InsecureSkipVerify skipped WANT_VERIFY.
	var certs []*x509.Certificate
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

	c.stateMu.Lock()
	c.state.Version = ver
	c.state.CipherSuite = cipher
	c.state.NegotiatedProtocol = alpn
	c.state.DidResume = resumed
	if len(certs) > 0 {
		c.state.PeerCertificates = certs
	}
	c.stateMu.Unlock()
	c.sslMu.Unlock()

	c.storeSessions(sessions, ver >= tls.VersionTLS13)
}

func (c *Conn) harvestSessionsLocked() [][]byte {
	if c.cfg.ClientSessionCache == nil || c.sessionKey == "" || c.connHandle == 0 {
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
	if len(sessions) == 0 || c.cfg.ClientSessionCache == nil || c.sessionKey == "" {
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
	if err := c.Handshake(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}

	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.plainOff < len(c.plainBuf) {
		return c.copyBufferedPlaintext(p), nil
	}
	if c.lib.bsslSupportsConnReadIO() && !c.hasBufferedInput() && !c.sslPlain {
		if c.rawEOF {
			return 0, io.ErrUnexpectedEOF
		}
		n, err := c.readRawInput()
		if err != nil {
			if errors.Is(err, io.EOF) {
				c.rawEOF = true
				if n == 0 {
					return 0, io.ErrUnexpectedEOF
				}
			} else {
				return 0, err
			}
		}
	}

	for {
		c.sslMu.Lock()
		if c.closed || c.connHandle == 0 {
			c.sslMu.Unlock()
			return 0, net.ErrClosed
		}
		var n int32
		var sessions [][]byte
		var needDrain bool
		readBuf := p
		useCache := len(p) < smallReadCacheCutoff
		if useCache {
			if cap(c.plainBuf) < plaintextBufSize {
				c.plainBuf = make([]byte, plaintextBufSize)
			}
			c.plainBuf = c.plainBuf[:cap(c.plainBuf)]
			readBuf = c.plainBuf
		}
		if c.lib.bsslSupportsConnReadIO() {
			wireIn := c.rawInBuf[c.rawInOff:]
			var consumed int32
			var sessionReady, sslPlain bool
			n, consumed, needDrain, sessionReady, sslPlain = c.lib.bsslConnReadIO(c.connHandle, wireIn, readBuf)
			c.sslPlain = sslPlain
			c.rawInOff += int(consumed)
			if c.rawInOff >= len(c.rawInBuf) {
				c.rawInBuf = c.rawInBuf[:0]
				c.rawInOff = 0
			}
			if sessionReady {
				sessions = c.harvestSessionsLocked()
			}
		} else {
			c.feedBufferedLocked()
			n = c.lib.bsslConnRead(c.connHandle, readBuf)
			sessions = c.harvestSessionsLocked()
			needDrain = c.lib.bsslConnBioPending(c.connHandle) > 0
		}
		var lastErr string
		if n == bsslErrFatal {
			lastErr = c.lib.bsslConnLastError(c.connHandle)
		}
		c.sslMu.Unlock()

		c.storeSessions(sessions, c.sessionIsSingleUse())

		// Flush any control records (e.g. TLS alerts or WANT_WRITE responses)
		// without blocking Read on an active full-duplex Write.
		if needDrain || n == bsslWantWrite {
			if werr := c.flushReadOutput(n == bsslWantWrite); werr != nil && n == bsslWantWrite {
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
			c.plainBuf = c.plainBuf[:0]
			c.plainOff = 0
		}
		if n == 0 {
			return 0, io.EOF
		}

		switch n {
		case bsslWantRead:
			if c.hasBufferedInput() {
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
	if err := c.Handshake(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.werr != nil {
		return 0, c.werr
	}

	wireBufPtr := wireBufPool.Get().(*[wireBufSize]byte)
	defer wireBufPool.Put(wireBufPtr)

	totalWritten := 0
	for totalWritten < len(p) {
		chunk := p[totalWritten:]
		// Keep three maximum-size TLS records within the 64 KiB network BIO.
		if len(chunk) > 48*1024 {
			chunk = chunk[:48*1024]
		}

		c.sslMu.Lock()
		if c.closed || c.connHandle == 0 {
			c.sslMu.Unlock()
			return totalWritten, net.ErrClosed
		}
		var n int32
		var outBytes []byte
		if directN, directOut, ok := c.lib.bsslConnSealApp(c.connHandle, chunk, wireBufPtr[:]); ok {
			n, outBytes = directN, directOut
		} else if c.lib.bsslSupportsConnWriteBio() {
			n, outBytes = c.lib.bsslConnWriteBio(c.connHandle, chunk, wireBufPtr[:])
		} else {
			n = c.lib.bsslConnWrite(c.connHandle, chunk)
			outBytes = c.drainBioLocked(wireBufPtr[:])
		}
		var lastErr string
		if n == bsslErrFatal {
			lastErr = c.lib.bsslConnLastError(c.connHandle)
		}
		c.sslMu.Unlock()

		if len(outBytes) > 0 {
			if err := writeFull(c.rawConn, outBytes); err != nil {
				c.werr = permanentWriteError(err)
				return totalWritten, c.werr
			}
		}
		if len(outBytes) == len(wireBufPtr) {
			if err := c.drainPendingWire(wireBufPtr[:]); err != nil {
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

	c.sslMu.Lock()
	alreadyClosed := c.closed
	if !c.closed {
		c.closed = true
		if c.connHandle != 0 {
			if writeLocked && c.werr == nil && c.handshakeDone.Load() && c.handshakeErr == nil {
				_ = c.lib.bsslConnShutdown(c.connHandle)
				wireBufPtr := wireBufPool.Get().(*[wireBufSize]byte)
				outBytes = c.drainBioLocked(wireBufPtr[:])
				defer wireBufPool.Put(wireBufPtr)
			}
			c.cleanup.Stop()
			c.cleanup = runtime.Cleanup{}
			c.lib.bsslConnFree(c.connHandle)
			c.connHandle = 0
		}
	}
	c.sslMu.Unlock()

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
		if int(pending) > len(wireBuf) {
			pending = int32(len(wireBuf))
		}
		n := c.lib.bsslConnBioRead(c.connHandle, wireBuf[:pending])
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

func (c *Conn) copyBufferedPlaintext(p []byte) int {
	n := copy(p, c.plainBuf[c.plainOff:])
	c.plainOff += n
	if c.plainOff == len(c.plainBuf) {
		c.plainBuf = c.plainBuf[:0]
		c.plainOff = 0
	}
	return n
}

// readRawInput reads directly into the connection's input buffer, avoiding a
// second copy through a pooled staging buffer. The caller must hold readMu.
func (c *Conn) readRawInput() (int, error) {
	if c.rawInOff > 0 {
		copy(c.rawInBuf, c.rawInBuf[c.rawInOff:])
		c.rawInBuf = c.rawInBuf[:len(c.rawInBuf)-c.rawInOff]
		c.rawInOff = 0
	}
	if len(c.rawInBuf) == cap(c.rawInBuf) {
		size := 2 * cap(c.rawInBuf)
		if size < networkReadBufSize {
			size = networkReadBufSize
		}
		buf := make([]byte, len(c.rawInBuf), size)
		copy(buf, c.rawInBuf)
		c.rawInBuf = buf
	}

	length := len(c.rawInBuf)
	c.rawInBuf = c.rawInBuf[:cap(c.rawInBuf)]
	n, err := c.rawConn.Read(c.rawInBuf[length:])
	c.rawInBuf = c.rawInBuf[:length+n]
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
		c.rawInBuf = c.rawInBuf[:0]
		c.rawInOff = 0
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
