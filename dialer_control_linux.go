//go:build linux

package chrometls

import (
	"errors"
	"fmt"
	"syscall"
)

// controlTCPFingerprint adjusts the local Linux stack before connect.
//
// Review gates:
//   - Keep this implementation Linux-only. A Linux socket cannot acquire the
//     Windows or macOS option order, IP ID policy, or SYN retransmit behaviour;
//     exposing a cross-platform target selector would overstate the guarantee.
//   - This callback must run before connect. Linux TCP_MAXSEG changes the
//     advertised SYN MSS only when set before connection establishment.
//   - Treat profile.mtu as the path MTU used to derive payload MSS
//     (IPv4: MTU-40, IPv6: MTU-60). Do not pass the MTU itself to TCP_MAXSEG.
//     Linux may still select a smaller effective MSS when the route MTU is
//     smaller; a socket option cannot enlarge the path MSS.
//   - TCP_WINDOW_CLAMP requests a scale through
//     ilog2(65535<<n)-15 == n, but max(tcp_rmem[2], rmem_max) must be at least
//     65535<<n or Linux chooses a smaller scale. Do not document the requested
//     scale as guaranteed without checking those sysctls or capturing the SYN.
//   - Do not depend on CAP_NET_ADMIN, SO_RCVBUFFORCE, sysctl writes, raw
//     sockets, or eBPF. The default Dialer path must remain unprivileged.
//   - Attempt all independent socket options and return their errors joined.
//     The socket is still unconnected, so net.Dialer will discard it on error.
//   - The Linux TCP option order and non-tunable SYN fields are expected to
//     match local Chrome because both use this same kernel. Do not emulate a
//     different OS here.
func controlTCPFingerprint(network, _ string, c syscall.RawConn) error {
	ipv6, ok := tcpFingerprintIPVersion(network)
	if !ok {
		return nil
	}
	if c == nil {
		return errors.New("chrometls: nil syscall.RawConn")
	}

	profile := tcpFingerprintProfile{ttl: 64, mtu: 1500, windowScale: 7}
	if err := profile.validate(); err != nil {
		return err
	}

	headerLen := 40
	if ipv6 {
		headerLen = 60
	}

	var optionErrs []error
	controlErr := c.Control(func(fd uintptr) {
		s := int(fd)
		note := func(op string, err error) {
			if err != nil {
				optionErrs = append(optionErrs, fmt.Errorf("chrometls: %s: %w", op, err))
			}
		}

		if ipv6 {
			note("set IPv6 unicast hop limit", syscall.SetsockoptInt(
				s, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, profile.ttl,
			))
		} else {
			note("set IPv4 TTL", syscall.SetsockoptInt(
				s, syscall.IPPROTO_IP, syscall.IP_TTL, profile.ttl,
			))
		}

		note("set TCP MSS", syscall.SetsockoptInt(
			s, syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, profile.mtu-headerLen,
		))

		// Linux derives the advertised scale from the maximum window:
		// ilog2(65535<<n)-15 == n. The kernel also considers tcp_rmem[2]
		// and rmem_max, so it can choose a smaller scale than requested.
		note("set TCP window clamp", syscall.SetsockoptInt(
			s, syscall.IPPROTO_TCP, syscall.TCP_WINDOW_CLAMP,
			65535<<profile.windowScale,
		))
	})
	return errors.Join(append([]error{controlErr}, optionErrs...)...)
}
