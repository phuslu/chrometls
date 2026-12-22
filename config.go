package chrometls

import (
	"bytes"
	"container/list"
	"crypto/tls"
	"crypto/x509"
	"slices"
	"sync"
)

// ClientSessionCache stores serialized BoringSSL TLS sessions keyed by host/session key
// to enable authentic Chrome TLS 1.3 PSK session resumption.
type ClientSessionCache interface {
	Get(sessionKey string) (session []byte, ok bool)
	Put(sessionKey string, session []byte)
}

// SingleUseSessionCache extends ClientSessionCache with Chromium's two-slot,
// pop-on-use semantics for TLS 1.3 sessions.
type SingleUseSessionCache interface {
	ClientSessionCache
	Push(sessionKey string, session []byte, singleUse bool)
	Pop(sessionKey string) (session []byte, ok bool)
}

// Config configures Chrome-like TLS handshakes performed via BoringSSL.
// All network I/O and application data framing remain fully controlled in Go.
type Config struct {
	// ServerName is used for SNI and certificate hostname verification.
	// When Dial/DialContext is called with a host:port, ServerName defaults to the host.
	ServerName string

	// NextProtos specifies the ALPN protocols to advertise.
	// If nil, defaults to []string{"h2", "http/1.1"} to match Chrome.
	// Set to an empty non-nil slice ([]string{}) to omit ALPN.
	NextProtos []string

	// RootCAs defines the root certificate authorities used to verify server certificates.
	// If nil, Go's system root CAs are used.
	RootCAs *x509.CertPool

	// InsecureSkipVerify disables certificate chain and hostname verification.
	// BoringSSL still verifies the TLS handshake CertificateVerify signature.
	InsecureSkipVerify bool

	// VerifyPeerCertificate, if non-nil, is called during certificate verification
	// before Client Finished is sent (similar to crypto/tls.Config.VerifyPeerCertificate).
	VerifyPeerCertificate func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error

	// NoPostQuantum disables the X25519MLKEM768 hybrid post-quantum key exchange group.
	NoPostQuantum bool

	// DisableALPS disables TLS ALPS (Application-Layer Protocol Settings) for "h2".
	DisableALPS bool

	// UseOldALPSCodepoint switches ALPS from the new codepoint (17613) to the legacy one (17513).
	UseOldALPSCodepoint bool

	// DisableECHGrease disables GREASE Encrypted Client Hello (ECH) extension.
	DisableECHGrease bool

	// DisableExtensionPermutation disables Chrome's TLS ClientHello extension permutation.
	DisableExtensionPermutation bool

	// ECHConfigList optionally sets a real ECHConfigList (overrides ECH GREASE).
	ECHConfigList []byte

	// TrustAnchorIDs overrides the encoded TLS Requested Trust Anchor IDs list.
	// A nil value uses the Chrome 158 compiled-in root store defaults. Use an
	// empty non-nil slice or DisableTrustAnchorIDs to omit the extension.
	TrustAnchorIDs []byte

	// DisableTrustAnchorIDs omits the TLS trust_anchors extension.
	DisableTrustAnchorIDs bool

	// TLS13Only restricts the minimum TLS version to TLS 1.3 (default minimum is TLS 1.2).
	TLS13Only bool

	// DisableTCPFingerprint disables local TCP/IP socket tuning. By default,
	// Dialer applies Chrome-compatible TTL, MSS, and window-scale settings for
	// the current platform before connecting.
	DisableTCPFingerprint bool

	// ClientSessionCache enables TLS session resumption across connections.
	ClientSessionCache ClientSessionCache

	// LibraryPath explicitly specifies the path to the chrometls shared library.
	// If empty, auto-discovery checks CHROMETLS_LIB_PATH, the platform-specific
	// embedded library (Linux memfd, macOS in-memory Mach-O loading, or Windows
	// in-memory PE loading; other platforms validate a file in the executable
	// directory before falling back to the user cache), local build directories,
	// and OS paths.
	LibraryPath string
}

func (c *Config) effectiveTrustAnchorIDs() []byte {
	if c.DisableTrustAnchorIDs {
		return nil
	}
	if c.TrustAnchorIDs != nil {
		return c.TrustAnchorIDs
	}
	return chromeTrustAnchorIDs
}

// Clone returns a shallow copy of Config.
func (c *Config) Clone() *Config {
	if c == nil {
		return &Config{}
	}
	cp := *c
	cp.NextProtos = slices.Clone(c.NextProtos)
	cp.ECHConfigList = bytes.Clone(c.ECHConfigList)
	cp.TrustAnchorIDs = bytes.Clone(c.TrustAnchorIDs)
	return &cp
}

// ConnectionState records TLS details about an established Conn.
// It is an alias for crypto/tls.ConnectionState so *Conn satisfies net/http's
// TLS connection interfaces directly.
type ConnectionState = tls.ConnectionState

type lruSessionCache struct {
	mu       sync.Mutex
	capacity int
	items    map[string]*list.Element
	order    *list.List
}

type lruEntry struct {
	key    string
	slots  [2][]byte
	single [2]bool
}

// NewLRUClientSessionCache returns an in-memory LRU ClientSessionCache with Chromium
// two-slot session entries. Capacity is measured in cache keys.
// If capacity <= 0, a sensible default (64) is used.
func NewLRUClientSessionCache(capacity int) ClientSessionCache {
	if capacity <= 0 {
		capacity = 64
	}
	return &lruSessionCache{
		capacity: capacity,
		items:    make(map[string]*list.Element, capacity),
		order:    list.New(),
	}
}

func (c *lruSessionCache) Get(key string) ([]byte, bool) {
	return c.Pop(key)
}

func (c *lruSessionCache) Pop(key string) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	elem, ok := c.items[key]
	if !ok {
		return nil, false
	}
	c.order.MoveToFront(elem)
	entry := elem.Value.(*lruEntry)
	if entry.slots[0] == nil {
		c.removeLocked(key)
		return nil, false
	}
	out := bytes.Clone(entry.slots[0])
	if entry.single[0] {
		entry.slots[0], entry.single[0] = entry.slots[1], entry.single[1]
		entry.slots[1], entry.single[1] = nil, false
		if entry.slots[0] == nil {
			c.removeLocked(key)
		}
	}
	return out, true
}

func (c *lruSessionCache) Put(key string, session []byte) {
	c.Push(key, session, false)
}

func (c *lruSessionCache) Push(key string, session []byte, singleUse bool) {
	if len(session) == 0 {
		return
	}
	cp := bytes.Clone(session)

	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.items[key]; ok {
		entry := elem.Value.(*lruEntry)
		if entry.slots[0] != nil && entry.single[0] {
			entry.slots[1], entry.single[1] = entry.slots[0], entry.single[0]
		}
		entry.slots[0], entry.single[0] = cp, singleUse
		c.order.MoveToFront(elem)
		return
	}
	if c.order.Len() >= c.capacity {
		oldest := c.order.Back()
		if oldest != nil {
			c.order.Remove(oldest)
			delete(c.items, oldest.Value.(*lruEntry).key)
		}
	}
	elem := c.order.PushFront(&lruEntry{
		key:    key,
		slots:  [2][]byte{cp, nil},
		single: [2]bool{singleUse, false},
	})
	c.items[key] = elem
}

func (c *lruSessionCache) removeLocked(key string) {
	elem, ok := c.items[key]
	if !ok {
		return
	}
	c.order.Remove(elem)
	delete(c.items, key)
}
