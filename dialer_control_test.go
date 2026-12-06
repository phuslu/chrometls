package chrometls

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"slices"
	"syscall"
	"testing"
	"time"
)

type stubRawConn struct {
	control func(func(fd uintptr)) error
}

func (c stubRawConn) Control(f func(fd uintptr)) error {
	if c.control != nil {
		return c.control(f)
	}
	f(^uintptr(0))
	return nil
}

func (stubRawConn) Read(func(uintptr) bool) error {
	return errors.New("unexpected Read")
}

func (stubRawConn) Write(func(uintptr) bool) error {
	return errors.New("unexpected Write")
}

var _ syscall.RawConn = stubRawConn{}

func hasLocalTCPFingerprintProfile() bool {
	switch runtime.GOOS {
	case "linux", "android", "darwin", "ios", "windows":
		return true
	default:
		return false
	}
}

func TestTCPFingerprintProfileValidate(t *testing.T) {
	valid := []tcpFingerprintProfile{
		{ttl: 1, mtu: 0, windowScale: 0},
		{ttl: 64, mtu: 148, windowScale: 7},
		{ttl: 128, mtu: 1500, windowScale: 8},
		{ttl: 255, mtu: 9000, windowScale: 14},
	}
	for _, p := range valid {
		if err := p.validate(); err != nil {
			t.Errorf("validate(%+v) = %v, want nil", p, err)
		}
	}

	invalid := []tcpFingerprintProfile{
		{ttl: 0, mtu: 1500, windowScale: 7},
		{ttl: -1, mtu: 1500, windowScale: 7},
		{ttl: 256, mtu: 1500, windowScale: 7},
		{ttl: 64, mtu: 60, windowScale: 7},
		{ttl: 64, mtu: 147, windowScale: 7},
		{ttl: 64, mtu: 1500, windowScale: 15},
	}
	for _, p := range invalid {
		if err := p.validate(); err == nil {
			t.Errorf("validate(%+v) = nil, want error", p)
		}
	}
}

func TestTCPFingerprintIPVersion(t *testing.T) {
	cases := []struct {
		network string
		address string
		ipv6    bool
		ok      bool
	}{
		{"tcp4", "127.0.0.1:443", false, true},
		{"tcp4", "", false, true},
		{"tcp6", "[::1]:443", true, true},
		{"tcp6", "[fe80::1%eth0]:443", true, true},
		{"tcp6", "", true, true},
		{"tcp6", "127.0.0.1:443", false, true},
		{"tcp6", "[::ffff:127.0.0.1]:443", false, true},
		{"tcp", "127.0.0.1:443", false, false},
		{"udp4", "127.0.0.1:53", false, false},
		{"udp6", "[::1]:53", false, false},
		{"unix", "/tmp/socket", false, false},
		{"", "", false, false},
	}
	for _, tc := range cases {
		ipv6, ok := tcpFingerprintIPVersion(tc.network, tc.address)
		if ipv6 != tc.ipv6 || ok != tc.ok {
			t.Errorf("tcpFingerprintIPVersion(%q, %q) = (%v, %v), want (%v, %v)",
				tc.network, tc.address, ipv6, ok, tc.ipv6, tc.ok)
		}
	}
}

func TestControlTCPFingerprintNilRawConn(t *testing.T) {
	if err := controlTCPFingerprint("udp4", "127.0.0.1:53", nil); err != nil {
		t.Fatalf("controlTCPFingerprint(udp4, nil) = %v, want nil", err)
	}
	if !hasLocalTCPFingerprintProfile() {
		return
	}
	for _, network := range []string{"tcp4", "tcp6"} {
		if err := controlTCPFingerprint(network, "127.0.0.1:443", nil); err == nil {
			t.Errorf("controlTCPFingerprint(%q, nil) = nil, want error", network)
		}
	}
}

func TestDialerWithTCPFingerprintNilDialer(t *testing.T) {
	enabled := dialerWithTCPFingerprint(nil, false)
	if enabled.Control == nil {
		t.Fatal("enabled dialer from nil has nil Control")
	}
	if enabled.ControlContext != nil {
		t.Fatal("enabled dialer from nil unexpectedly set ControlContext")
	}

	disabled := dialerWithTCPFingerprint(nil, true)
	if disabled.Control != nil || disabled.ControlContext != nil {
		t.Fatalf("disabled dialer has controls: %+v", disabled)
	}
}

func TestDialerWithTCPFingerprintChainsUserControl(t *testing.T) {
	var order []string
	userErr := errors.New("user control failed")
	returnUserErr := false

	original := &net.Dialer{
		Timeout: 3 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			order = append(order, "user:"+network+":"+address)
			if returnUserErr {
				return userErr
			}
			return nil
		},
	}

	got := dialerWithTCPFingerprint(original, false)
	if got == original {
		t.Fatal("dialerWithTCPFingerprint mutated the caller's dialer")
	}
	if got.Timeout != original.Timeout {
		t.Fatalf("cloned Timeout = %v, want %v", got.Timeout, original.Timeout)
	}

	raw := stubRawConn{
		control: func(f func(fd uintptr)) error {
			order = append(order, "builtin")
			f(^uintptr(0))
			return nil
		},
	}
	if err := got.Control("tcp4", "127.0.0.1:443", raw); err != nil {
		t.Fatal(err)
	}
	if hasLocalTCPFingerprintProfile() {
		want := []string{"builtin", "user:tcp4:127.0.0.1:443"}
		if !slices.Equal(order, want) {
			t.Fatalf("callback order = %v, want %v", order, want)
		}
	} else if !slices.Equal(order, []string{"user:tcp4:127.0.0.1:443"}) {
		t.Fatalf("callback order = %v", order)
	}

	// User callback error is propagated.
	returnUserErr = true
	if err := got.Control("tcp4", "127.0.0.1:443", raw); !errors.Is(err, userErr) {
		t.Fatalf("got err = %v, want %v", err, userErr)
	}

	// Structural RawConn.Control error aborts before invoking user Control.
	if hasLocalTCPFingerprintProfile() {
		order = nil
		returnUserErr = false
		rawErr := errors.New("raw control failed")
		failingRaw := stubRawConn{
			control: func(func(fd uintptr)) error { return rawErr },
		}
		if err := got.Control("tcp4", "127.0.0.1:443", failingRaw); !errors.Is(err, rawErr) {
			t.Fatalf("got err = %v, want %v", err, rawErr)
		}
		if len(order) != 0 {
			t.Fatalf("user Control ran after built-in error: %v", order)
		}
	}
}

func TestDialerWithTCPFingerprintControlContextPrecedence(t *testing.T) {
	type ctxKey struct{}
	var order []string
	var gotCtxVal any

	original := &net.Dialer{
		Control: func(_, _ string, _ syscall.RawConn) error {
			order = append(order, "control")
			return errors.New("Control should not run when ControlContext is set")
		},
		ControlContext: func(ctx context.Context, network, address string, _ syscall.RawConn) error {
			gotCtxVal = ctx.Value(ctxKey{})
			order = append(order, "controlContext:"+network+":"+address)
			return nil
		},
	}

	got := dialerWithTCPFingerprint(original, false)
	if got == original {
		t.Fatal("dialerWithTCPFingerprint mutated the caller's dialer")
	}
	if got.ControlContext == nil {
		t.Fatal("expected wrapped ControlContext")
	}

	raw := stubRawConn{
		control: func(f func(fd uintptr)) error {
			order = append(order, "builtin")
			f(^uintptr(0))
			return nil
		},
	}
	ctx := context.WithValue(context.Background(), ctxKey{}, "token")
	if err := got.ControlContext(ctx, "tcp6", "[::1]:443", raw); err != nil {
		t.Fatal(err)
	}
	if gotCtxVal != "token" {
		t.Fatalf("ControlContext ctx value = %v, want %q", gotCtxVal, "token")
	}
	if hasLocalTCPFingerprintProfile() {
		want := []string{"builtin", "controlContext:tcp6:[::1]:443"}
		if !slices.Equal(order, want) {
			t.Fatalf("callback order = %v, want %v", order, want)
		}
	} else if !slices.Equal(order, []string{"controlContext:tcp6:[::1]:443"}) {
		t.Fatalf("callback order = %v", order)
	}
}

func TestDialerWithTCPFingerprintDisabledPreservesUserCallbacks(t *testing.T) {
	userControl := func(_, _ string, _ syscall.RawConn) error { return nil }
	userControlCtx := func(context.Context, string, string, syscall.RawConn) error { return nil }

	original := &net.Dialer{
		Control:        userControl,
		ControlContext: userControlCtx,
	}
	got := dialerWithTCPFingerprint(original, true)
	if got != original {
		t.Fatal("disabled dialerWithTCPFingerprint should return caller dialer unmodified")
	}

	var builtinRan bool
	raw := stubRawConn{
		control: func(func(fd uintptr)) error {
			builtinRan = true
			return nil
		},
	}
	if err := got.ControlContext(context.Background(), "tcp4", "127.0.0.1:443", raw); err != nil {
		t.Fatal(err)
	}
	if builtinRan {
		t.Fatal("built-in TCP fingerprint control ran when disabled")
	}
}

func TestDialerTCPFingerprintEndToEnd(t *testing.T) {
	pki := newTestPKI(t, "localhost")
	addr, shutdown := startEchoTLSServer(t, pki, []string{"http/1.1"})
	defer shutdown()

	for _, disable := range []bool{false, true} {
		name := "enabled"
		if disable {
			name = "disabled"
		}
		t.Run(name, func(t *testing.T) {
			var controlCalls int
			nd := &net.Dialer{
				Timeout: 5 * time.Second,
				ControlContext: func(_ context.Context, _, _ string, _ syscall.RawConn) error {
					controlCalls++
					return nil
				},
			}
			dialer := Dialer{
				NetDialer: nd,
				Config: &Config{
					ServerName:            "localhost",
					RootCAs:               pki.caPool,
					NextProtos:            []string{"http/1.1"},
					DisableTCPFingerprint: disable,
				},
			}
			defer dialer.Close()

			conn, err := dialer.DialContext(context.Background(), "tcp", addr)
			if err != nil {
				t.Fatalf("DialContext failed: %v", err)
			}
			defer conn.Close()

			if controlCalls != 1 {
				t.Fatalf("ControlContext calls = %d, want 1", controlCalls)
			}

			msg := []byte("ping")
			if _, err := conn.Write(msg); err != nil {
				t.Fatalf("Write: %v", err)
			}
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, buf); err != nil {
				t.Fatalf("ReadFull: %v", err)
			}
			if string(buf) != "ping" {
				t.Fatalf("echo = %q, want %q", buf, "ping")
			}
		})
	}
}
