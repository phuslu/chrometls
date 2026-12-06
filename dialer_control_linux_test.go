//go:build linux && (amd64 || arm64 || arm)

package chrometls

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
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
		if family == syscall.AF_INET6 &&
			(errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT)) {
			t.Skipf("IPv6 unavailable: %v", err)
		}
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

func TestTCPFingerprintControlDualStackIPv4(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:443", "[::ffff:127.0.0.1]:443"} {
		t.Run(addr, func(t *testing.T) {
			fd := newTCPFingerprintSocket(t, syscall.AF_INET6)
			if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 0); err != nil {
				t.Skipf("dual-stack IPv6 unavailable: %v", err)
			}

			if err := controlTCPFingerprint("tcp6", addr, tcpFingerprintRawConn{fd: fd}); err != nil {
				t.Fatal(err)
			}
			assertTCPFingerprintSocketOption(t, fd, syscall.IPPROTO_IP, syscall.IP_TTL, 64)
			assertTCPFingerprintSocketOption(t, fd, syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, 1460)
			assertTCPFingerprintSocketOption(
				t, fd, syscall.IPPROTO_TCP, syscall.TCP_WINDOW_CLAMP, 65535<<7,
			)
		})
	}
}

func TestTCPFingerprintControlDualStackDialSYN(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	probeFD, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Skipf("IPv6 unavailable: %v", err)
	}
	v6Err := syscall.SetsockoptInt(probeFD, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 0)
	_ = syscall.Close(probeFD)
	if v6Err != nil {
		t.Skipf("dual-stack IPv6 unavailable: %v", v6Err)
	}

	got := dialAndObserveSYN(t, ln.(*net.TCPListener), &net.Dialer{
		Timeout:   5 * time.Second,
		LocalAddr: &net.TCPAddr{IP: net.IPv6zero},
		Control:   controlTCPFingerprint,
	}, "tcp")
	if got.synMSS() != 1460 {
		t.Errorf("dual-stack IPv4 SYN MSS = %d, want 1460", got.synMSS())
	}
}

func TestTCPFingerprintControlBestEffort(t *testing.T) {
	// AF_UNIX sockets reject IP_TTL, TCP_MAXSEG, and TCP_WINDOW_CLAMP.
	unixFD := newTCPFingerprintSocket(t, syscall.AF_UNIX)
	if err := controlTCPFingerprint("tcp4", "127.0.0.1:443", tcpFingerprintRawConn{fd: unixFD}); err != nil {
		t.Fatalf("controlTCPFingerprint on unsupported socket = %v, want nil", err)
	}

	// MPTCP sockets on Linux also reject IP_TTL/TCP_MAXSEG/TCP_WINDOW_CLAMP.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()

	d := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: controlTCPFingerprint,
	}
	d.SetMultipathTCP(true)
	client, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("MPTCP dial with controlTCPFingerprint failed: %v", err)
	}
	_ = client.Close()
	<-done
}

func TestTCPFingerprintControlIgnoresNonTCP(t *testing.T) {
	fd := newTCPFingerprintSocket(t, syscall.AF_INET)
	if err := controlTCPFingerprint(
		"udp4", "127.0.0.1:53", tcpFingerprintRawConn{fd: fd},
	); err != nil {
		t.Fatalf("controlTCPFingerprint(udp4) = %v, want nil", err)
	}
}

func TestDialerWithTCPFingerprintUserOverrideLinux(t *testing.T) {
	original := &net.Dialer{
		Control: func(_, _ string, c syscall.RawConn) error {
			var setErr error
			if err := c.Control(func(fd uintptr) {
				setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, 32)
			}); err != nil {
				return err
			}
			return setErr
		},
	}
	got := dialerWithTCPFingerprint(original, false)

	fd := newTCPFingerprintSocket(t, syscall.AF_INET)
	if err := got.Control("tcp4", "127.0.0.1:443", tcpFingerprintRawConn{fd: fd}); err != nil {
		t.Fatal(err)
	}
	assertTCPFingerprintSocketOption(t, fd, syscall.IPPROTO_IP, syscall.IP_TTL, 32)
	assertTCPFingerprintSocketOption(t, fd, syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, 1460)
	assertTCPFingerprintSocketOption(
		t, fd, syscall.IPPROTO_TCP, syscall.TCP_WINDOW_CLAMP, 65535<<7,
	)
}

func TestTCPFingerprintControlAffectsSYN(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	const tcpiOptWScale = 4

	got := dialAndObserveSYN(t, ln.(*net.TCPListener), &net.Dialer{
		Timeout: 5 * time.Second,
		Control: controlTCPFingerprint,
	}, "tcp4")
	if got.synMSS() != 1460 {
		t.Errorf("SYN MSS = %d, want 1460", got.synMSS())
	}
	if got.sndWScale > 7 {
		t.Errorf("peer window scale = %d, want at most 7", got.sndWScale)
	}
	if wscaleSysctl, err := os.ReadFile("/proc/sys/net/ipv4/tcp_window_scaling"); err == nil &&
		bytes.Equal(bytes.TrimSpace(wscaleSysctl), []byte("1")) {
		if got.options&tcpiOptWScale == 0 {
			t.Errorf("TCP_INFO options = 0x%x, want TCPI_OPT_WSCALE set", got.options)
		}
		if got.sndWScale == 0 {
			t.Errorf("peer window scale = 0, want 1..7 when tcp_window_scaling=1")
		}
	}

	// Verify TCP_WINDOW_CLAMP actively lowers the advertised SYN window scale
	// and that mtu == 0 omits TCP_MAXSEG instead of setting a negative MSS.
	baseline := dialAndObserveSYN(t, ln.(*net.TCPListener), &net.Dialer{
		Timeout: 5 * time.Second,
	}, "tcp4")
	clamped := dialAndObserveSYN(t, ln.(*net.TCPListener), &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			return applyTCPFingerprintLinux(
				network, address, c, tcpFingerprintProfile{ttl: 64, mtu: 0, windowScale: 5},
			)
		},
	}, "tcp4")
	if baseline.synMSS() > 1460 && clamped.synMSS() <= 1460 {
		t.Errorf("mtu=0 unexpectedly clamped SYN MSS to %d (baseline %d)", clamped.synMSS(), baseline.synMSS())
	}
	if baseline.options&tcpiOptWScale != 0 && baseline.sndWScale > 5 {
		if clamped.sndWScale != 5 {
			t.Errorf("clamped peer window scale = %d, want 5 (baseline %d)", clamped.sndWScale, baseline.sndWScale)
		}
	}
}

func dialAndObserveSYN(t *testing.T, ln *net.TCPListener, dialer *net.Dialer, network string) tcpInfoSnapshot {
	t.Helper()

	type observation struct {
		info tcpInfoSnapshot
		err  error
	}
	observed := make(chan observation, 1)
	go func() {
		conn, err := ln.AcceptTCP()
		if err != nil {
			observed <- observation{err: err}
			return
		}
		defer conn.Close()

		var info tcpInfoSnapshot
		raw, err := conn.SyscallConn()
		if err == nil {
			var infoErr error
			err = raw.Control(func(fd uintptr) {
				info, infoErr = getsockoptTCPInfo(int(fd))
			})
			if err == nil {
				err = infoErr
			}
		}
		observed <- observation{info: info, err: err}
	}()

	client, err := dialer.Dial(network, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	select {
	case got := <-observed:
		if got.err != nil {
			t.Fatal(got.err)
		}
		return got.info
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for accepted connection")
		return tcpInfoSnapshot{}
	}
}

type tcpInfoSnapshot struct {
	sndMSS    uint32
	options   uint8
	sndWScale uint8
	rcvWScale uint8
}

func (s tcpInfoSnapshot) synMSS() uint32 {
	mss := s.sndMSS
	if s.options&1 != 0 {
		mss += 12 // SYN MSS includes the timestamp option bytes.
	}
	return mss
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
