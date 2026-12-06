package chrometls

import (
	"strings"
	"testing"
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
