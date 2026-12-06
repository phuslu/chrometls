//go:build linux && (amd64 || arm64 || arm)

package chrometls

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

type tcpFingerprintRawConn struct {
	fd int
}

func (c tcpFingerprintRawConn) Control(f func(fd uintptr)) error {
	f(uintptr(c.fd))
	return nil
}

func (tcpFingerprintRawConn) Read(func(uintptr) bool) error {
	return errors.New("unexpected Read")
}

func (tcpFingerprintRawConn) Write(func(uintptr) bool) error {
	return errors.New("unexpected Write")
}

func newTCPFingerprintSocket(t *testing.T, family int) int {
	t.Helper()
	fd, err := syscall.Socket(family, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	return fd
}

func TestTCPFingerprintControlIPv4(t *testing.T) {
	fd := newTCPFingerprintSocket(t, syscall.AF_INET)
	if err := controlTCPFingerprint(
		"tcp4", "127.0.0.1:443", tcpFingerprintRawConn{fd: fd},
	); err != nil {
		t.Fatal(err)
	}
	assertTCPFingerprintSocketOption(t, fd, syscall.IPPROTO_IP, syscall.IP_TTL, 64)
	assertTCPFingerprintSocketOption(t, fd, syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, 1460)
	assertTCPFingerprintSocketOption(
		t, fd, syscall.IPPROTO_TCP, syscall.TCP_WINDOW_CLAMP, 65535<<7,
	)
}

func TestTCPFingerprintControlIPv6(t *testing.T) {
	fd := newTCPFingerprintSocket(t, syscall.AF_INET6)
	if err := controlTCPFingerprint(
		"tcp6", "[::1]:443", tcpFingerprintRawConn{fd: fd},
	); err != nil {
		t.Fatal(err)
	}
	assertTCPFingerprintSocketOption(
		t, fd, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, 64,
	)
	assertTCPFingerprintSocketOption(t, fd, syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, 1440)
	assertTCPFingerprintSocketOption(
		t, fd, syscall.IPPROTO_TCP, syscall.TCP_WINDOW_CLAMP, 65535<<7,
	)
}

func assertTCPFingerprintSocketOption(t *testing.T, fd, level, option, want int) {
	t.Helper()
	got, err := syscall.GetsockoptInt(fd, level, option)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("option level=%d option=%d = %d, want %d", level, option, got, want)
	}
}

func TestTCPFingerprintControlIgnoresNonTCP(t *testing.T) {
	fd := newTCPFingerprintSocket(t, syscall.AF_INET)
	if err := controlTCPFingerprint(
		"udp4", "127.0.0.1:53", tcpFingerprintRawConn{fd: fd},
	); err != nil {
		t.Fatalf("controlTCPFingerprint(udp4) = %v, want nil", err)
	}
}

func TestDialerWithTCPFingerprintChainsUserControl(t *testing.T) {
	var userCalled bool
	userControl := func(_, _ string, _ syscall.RawConn) error {
		userCalled = true
		return nil
	}
	original := &net.Dialer{Control: userControl}
	got := dialerWithTCPFingerprint(original, false)
	if got == original {
		t.Fatal("dialerWithTCPFingerprint mutated the caller's dialer")
	}

	fd := newTCPFingerprintSocket(t, syscall.AF_INET)
	if err := got.Control("tcp4", "127.0.0.1:443", tcpFingerprintRawConn{fd: fd}); err != nil {
		t.Fatal(err)
	}
	if !userCalled {
		t.Fatal("user Control callback was not called")
	}
	assertTCPFingerprintSocketOption(t, fd, syscall.IPPROTO_IP, syscall.IP_TTL, 64)
}

func TestDialerWithTCPFingerprintCanBeDisabled(t *testing.T) {
	got := dialerWithTCPFingerprint(nil, true)
	if got.Control != nil || got.ControlContext != nil {
		t.Fatalf("disabled dialer has controls: %+v", got)
	}
}

func TestTCPFingerprintControlAffectsSYN(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	type observation struct {
		sndMSS    uint32
		options   uint8
		sndWScale uint8
		rcvWScale uint8
		err       error
	}
	observed := make(chan observation, 1)
	go func() {
		conn, err := ln.(*net.TCPListener).AcceptTCP()
		if err != nil {
			observed <- observation{err: err}
			return
		}
		defer conn.Close()

		var info tcpInfoSnapshot
		raw, err := conn.SyscallConn()
		if err == nil {
			err = raw.Control(func(fd uintptr) {
				info, err = getsockoptTCPInfo(int(fd))
			})
		}
		if err != nil {
			observed <- observation{err: err}
			return
		}
		observed <- observation{
			sndMSS:    info.sndMSS,
			options:   info.options,
			sndWScale: info.sndWScale,
			rcvWScale: info.rcvWScale,
		}
	}()

	client, err := (&net.Dialer{
		Timeout: 5 * time.Second,
		Control: controlTCPFingerprint,
	}).Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	select {
	case got := <-observed:
		if got.err != nil {
			t.Fatal(got.err)
		}
		synMSS := got.sndMSS
		if got.options&1 != 0 {
			synMSS += 12 // SYN MSS includes the timestamp option bytes.
		}
		if synMSS != 1460 {
			t.Errorf("SYN MSS = %d, want 1460", synMSS)
		}
		if got.sndWScale > 7 {
			t.Errorf("peer window scale = %d, want at most 7", got.sndWScale)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for accepted connection")
	}
}

type tcpInfoSnapshot struct {
	sndMSS    uint32
	options   uint8
	sndWScale uint8
	rcvWScale uint8
}

func getsockoptTCPInfo(fd int) (tcpInfoSnapshot, error) {
	var buf [256]byte
	length := uint32(len(buf))
	_, _, errno := syscall.Syscall6(
		syscall.SYS_GETSOCKOPT,
		uintptr(fd),
		uintptr(syscall.IPPROTO_TCP),
		uintptr(syscall.TCP_INFO),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&length)),
		0,
	)
	if errno != 0 {
		return tcpInfoSnapshot{}, errno
	}
	if length < 20 {
		return tcpInfoSnapshot{}, errors.New("short TCP_INFO response")
	}
	scale := buf[6]
	return tcpInfoSnapshot{
		sndMSS:    binary.NativeEndian.Uint32(buf[16:20]),
		options:   buf[5],
		sndWScale: scale & 0x0f,
		rcvWScale: scale >> 4,
	}, nil
}

var _ syscall.RawConn = tcpFingerprintRawConn{}
