package chrometls

import (
	"strings"
	"testing"
	"unsafe"
)

func TestCombinePackedResult(t *testing.T) {
	tests := []struct {
		name        string
		r1          uintptr
		r2          uintptr
		pointerSize uintptr
		want        uint64
	}{
		{
			name:        "32-bit split return",
			r1:          0x89abcdef,
			r2:          0x00123456,
			pointerSize: 4,
			want:        0x0012345689abcdef,
		},
		{
			name:        "64-bit single return",
			r1:          0x89abcdef,
			r2:          0x00123456,
			pointerSize: 8,
			want:        0x89abcdef,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := bsslCombinePackedResult(tt.r1, tt.r2, tt.pointerSize); got != tt.want {
				t.Fatalf("bsslCombinePackedResult() = %#x, want %#x", got, tt.want)
			}
		})
	}
}

func TestBsslControlCallPaths(t *testing.T) {
	lib, err := bsslLoad("")
	if err != nil {
		t.Fatalf("bsslLoad: %v", err)
	}

	ctx := lib.bsslCtxNew()
	if ctx == 0 {
		t.Fatal("bsslCtxNew returned 0")
	}
	defer lib.bsslCtxFree(ctx)

	alpnWire := []byte("\x02h2\x08http/1.1")
	conn := lib.bsslConnNew(ctx, "example.com", alpnWire, bsslFlagNoPostQuantum)
	if conn == 0 {
		t.Fatal("bsslConnNew returned 0")
	}
	defer lib.bsslConnFree(conn)

	if rc := lib.bsslConnSetECHConfig(conn, []byte{0x01, 0x02}); rc != bsslErrFatal {
		t.Fatalf("bsslConnSetECHConfig(invalid) = %d, want %d", rc, bsslErrFatal)
	}
	if msg := lib.bsslConnLastError(conn); !strings.Contains(msg, "ECH") && !strings.Contains(msg, "ech") {
		t.Fatalf("bsslConnLastError() = %q, want ECH error detail", msg)
	}
	if got := lib.bsslConnGetECHNameOverride(conn); got != "" {
		t.Fatalf("bsslConnGetECHNameOverride() = %q, want empty", got)
	}
	// Passing 0 exercises the FFI wrapper without violating BoringSSL's debug
	// assert(0) precondition on SSL_get0_ech_retry_configs before ECH rejection.
	if got := lib.bsslConnGetECHRetryConfigs(0); len(got) != 0 {
		t.Fatalf("bsslConnGetECHRetryConfigs(0) = %x, want empty", got)
	}
	if rc := lib.bsslConnSetSession(conn, []byte{0xff}); rc != bsslErrFatal {
		t.Fatalf("bsslConnSetSession(invalid) = %d, want %d", rc, bsslErrFatal)
	}
	if rc := lib.bsslConnSetTrustAnchors(conn, []byte{0x01, 0x02}); rc != bsslOK {
		t.Fatalf("bsslConnSetTrustAnchors() = %d, want %d", rc, bsslOK)
	}
	lib.bsslConnSetVerifyResult(conn, false, 48)
	lib.bsslConnSetVerifyResult(conn, true, 0)

	certs, err := lib.bsslConnGetPeerCerts(conn)
	if err != nil || len(certs) != 0 {
		t.Fatalf("bsslConnGetPeerCerts() = (%d certs, %v), want (0, nil)", len(certs), err)
	}
	if got := lib.bsslConnGetALPN(conn); got != "" {
		t.Fatalf("bsslConnGetALPN() = %q, want empty before handshake", got)
	}
	if lib.bsslConnDidResume(conn) {
		t.Fatal("bsslConnDidResume() = true before handshake")
	}
	_ = lib.bsslConnVersion(conn)
	_ = lib.bsslConnCipherID(conn)
	_ = lib.bsslConnShutdown(conn)
}

func TestBsslServerControlCallPaths(t *testing.T) {
	lib, err := bsslLoad("")
	if err != nil {
		t.Fatalf("bsslLoad: %v", err)
	}
	if !lib.bsslSupportsServer() {
		t.Fatal("bsslSupportsServer() = false, want true")
	}

	ctx := lib.bsslServerCtxNew()
	if ctx == 0 {
		t.Fatal("bsslServerCtxNew returned 0")
	}
	defer lib.bsslCtxFree(ctx)

	// Invalid credential inputs must fail cleanly and return 0.
	if cred := lib.bsslCredNew([]byte{1, 2, 3}, []byte{4, 5, 6}); cred != 0 {
		lib.bsslCredFree(cred)
		t.Fatal("bsslCredNew(invalid) succeeded unexpectedly")
	}

	conn := lib.bsslServerConnNew(ctx, 0)
	if conn == 0 {
		t.Fatal("bsslServerConnNew returned 0")
	}
	defer lib.bsslConnFree(conn)

	if got := lib.bsslConnGetServerName(conn); got != "" {
		t.Fatalf("bsslConnGetServerName() = %q, want empty before handshake", got)
	}
	var scratch [64]byte
	if got := lib.bsslConnGetClientHello(conn, scratch[:]); len(got) != 0 {
		t.Fatalf("bsslConnGetClientHello() = %x, want empty before handshake", got)
	}
	reject := [1]uint64{bsslServerOptReject}
	if rc := lib.bsslConnSetServerParams(conn, nil, reject[:]); rc != bsslOK {
		t.Fatalf("bsslConnSetServerParams(reject) = %d, want %d", rc, bsslOK)
	}

	if !lib.bsslSupportsServerConnNewParams() {
		t.Fatal("bsslSupportsServerConnNewParams() = false, want true")
	}
	if !lib.bsslSupportsHandshakeIO() {
		t.Fatal("bsslSupportsHandshakeIO() = false, want true")
	}
	if !lib.bsslSupportsConnClose() {
		t.Fatal("bsslSupportsConnClose() = false, want true")
	}
	if lib.connOpenAppAddr == 0 {
		t.Fatal("connOpenAppAddr == 0, want chrome_tls_conn_open_app_data")
	}

	// Invalid version range (min > max) must be rejected by both entry points.
	badRange := [1]uint64{uint64(0x0304) | (uint64(0x0303) << 16)}
	if badConn := lib.bsslServerConnNewParams(ctx, nil, badRange[:]); badConn != 0 {
		lib.bsslConnFree(badConn)
		t.Fatal("bsslServerConnNewParams(min > max) succeeded unexpectedly")
	}
	if rc := lib.bsslConnSetServerParams(conn, nil, badRange[:]); rc != bsslErrFatal {
		t.Fatalf("bsslConnSetServerParams(min > max) = %d, want %d", rc, bsslErrFatal)
	}

	// bsslConnClose must cleanly destroy the connection without panicking.
	conn2 := lib.bsslServerConnNew(ctx, 0)
	if conn2 == 0 {
		t.Fatal("bsslServerConnNew(2) returned 0")
	}
	var closeWire [64]byte
	_ = lib.bsslConnClose(conn2, closeWire[:])
}

func TestBsslHandshakeIOABI(t *testing.T) {
	var io bsslHandshakeIO
	ptrSize := unsafe.Sizeof(uintptr(0))
	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"wireIn", unsafe.Offsetof(io.wireIn), 0},
		{"wireOut", unsafe.Offsetof(io.wireOut), ptrSize},
		{"wireInLen", unsafe.Offsetof(io.wireInLen), 2 * ptrSize},
		{"wireInConsumed", unsafe.Offsetof(io.wireInConsumed), 2*ptrSize + 4},
		{"wireOutCap", unsafe.Offsetof(io.wireOutCap), 2*ptrSize + 8},
		{"wireOutLen", unsafe.Offsetof(io.wireOutLen), 2*ptrSize + 12},
		{"outPending", unsafe.Offsetof(io.outPending), 2*ptrSize + 16},
		{"clientHelloLen", unsafe.Offsetof(io.clientHelloLen), 2*ptrSize + 20},
		{"version", unsafe.Offsetof(io.version), 2*ptrSize + 24},
		{"cipherID", unsafe.Offsetof(io.cipherID), 2*ptrSize + 26},
		{"groupID", unsafe.Offsetof(io.groupID), 2*ptrSize + 28},
		{"alpnLen", unsafe.Offsetof(io.alpnLen), 2*ptrSize + 30},
		{"serverNameLen", unsafe.Offsetof(io.serverNameLen), 2*ptrSize + 32},
		{"pad0", unsafe.Offsetof(io.pad0), 2*ptrSize + 34},
		{"didResume", unsafe.Offsetof(io.didResume), 2*ptrSize + 36},
		{"usedHRR", unsafe.Offsetof(io.usedHRR), 2*ptrSize + 37},
		{"hasSessions", unsafe.Offsetof(io.hasSessions), 2*ptrSize + 38},
		{"hasPendingRead", unsafe.Offsetof(io.hasPendingRead), 2*ptrSize + 39},
		{"alpn", unsafe.Offsetof(io.alpn), 2*ptrSize + 40},
		{"serverName", unsafe.Offsetof(io.serverName), 2*ptrSize + 40 + 256},
		{"wireInRef", unsafe.Offsetof(io.wireInRef), 2*ptrSize + 40 + 512},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("offsetof(bsslHandshakeIO.%s) = %d, want %d", c.name, c.got, c.want)
		}
	}
}
